package huawei

import (
	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/basic"
	ccemodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/cce/v3/model"
	vpc "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v3"
	vpcmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v3/model"
	vpcregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v3/region"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"sort"
)

func collectCCEKey(e shared.ControlPlaneEvidence, target shared.GroupRuleTarget, spec *ccemodel.ClusterSpec, cred *basic.Credentials) {
	const field = "secrets_encryption_key_manager"
	e.State[field] = "unavailable"
	cfg := spec.EncryptionConfig
	if cfg == nil || (cfg.Mode != nil && cfg.Mode.Value() == "Default" && shared.Deref(cfg.KmsKeyID) == "") {
		shared.SetPosture(e.Row, field, "platform")
		e.State[field] = "collected"
		return
	}
	if cfg.Mode != nil && cfg.Mode.Value() == "KMS" && shared.CloudKMSUUID.MatchString(shared.Deref(cfg.KmsKeyID)) {
		e.CollectManager(1, func() (string, int, error) { return huaweiKeyManager(e.Ctx, target, cred, *cfg.KmsKeyID) })
	}
}

func (a *huaweiAdapter) collectCCESources(e shared.ControlPlaneEvidence, target shared.GroupRuleTarget, spec *ccemodel.ClusterSpec, cred *basic.Credentials) {
	const field = "control_plane_source_rules"
	e.State[field] = "unavailable"
	if spec.HostNetwork == nil || spec.HostNetwork.ControlPlaneSecurityGroup == nil {
		return
	}
	group := *spec.HostNetwork.ControlPlaneSecurityGroup
	if !shared.CloudRegionPattern.MatchString(group) {
		return
	}
	if err := e.Available(1); err != nil {
		e.Fail(field, err)
		return
	}
	region, err := vpcregion.SafeValueOf(target.Region)
	if err != nil {
		e.Fail(field, target.InvalidResponse("unknown VPC region"))
		return
	}
	httpConfig := huaweiHTTPConfig(e.Ctx).WithHttpRoundTripper(huaweiRDSRequestTransport{e.Ctx})
	client, err := vpc.VpcClientBuilder().WithRegion(region).WithCredential(cred).WithHttpConfig(httpConfig).SafeBuild()
	if err != nil {
		e.Fail(field, err)
		return
	}
	def := vpc.GenReqDefForShowSecurityGroup()
	// The generated Enabled bool loses the distinction between an omitted and a disabled rule.
	type response struct {
		SecurityGroup *struct {
			Id        string               `json:"id"`
			ProjectId string               `json:"project_id"`
			Rules     *[]huaweiNetworkRule `json:"security_group_rules"`
		} `json:"security_group"`
		HttpStatusCode int `json:"-"`
	}
	def.Response = new(response)
	e.Page.Requests++
	raw, err := client.Sync(&vpcmodel.ShowSecurityGroupRequest{SecurityGroupId: group}, def)
	if err != nil {
		e.Fail(field, huaweiScopedReadError(e.Ctx, target.Op, "control plane security group", err))
		return
	}
	sg := raw.(*response).SecurityGroup
	if sg == nil || sg.Id != group || sg.ProjectId != target.Account || sg.Rules == nil {
		e.Fail(field, target.InvalidResponse("VPC did not confirm the control plane group and its rules"))
		return
	}
	rules := make([]map[string]any, 0)
	for _, rule := range *sg.Rules {
		if rule.ProjectId != target.Account || rule.SecurityGroupId != group {
			e.Fail(field, target.InvalidResponse("VPC returned a rule outside the control plane group"))
			return
		}
		if rule.Direction == "egress" {
			continue
		}
		rows := a.huaweiSecurityGroupRuleRows(rule, target.Region, target.Account)
		if len(rows) == 0 {
			e.Fail(field, target.InvalidResponse("invalid control plane security group rule"))
			return
		}
		for _, r := range rows {
			attrs := r["attributes"].(map[string]any)
			if attrs["protocol"] != "tcp" && attrs["protocol"] != "all" {
				continue
			}
			if attrs["port_from"].(int) > 5443 || attrs["port_to"].(int) < 5443 {
				continue
			}
			if rule.Enabled == nil {
				e.Fail(field, target.InvalidResponse("missing control plane rule state"))
				return
			}
			if peer, ok := attrs["peer_cidr"].(string); ok {
				cidrs, valid := shared.NetworkCIDRs(peer)
				if !valid || len(cidrs) != 1 {
					e.Fail(field, target.InvalidResponse("invalid source CIDR"))
					return
				}
				attrs["peer_cidr"] = cidrs[0]
			}
			rules = append(rules, attrs)
		}
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i]["priority"].(int32) < rules[j]["priority"].(int32) })
	shared.SetPosture(e.Row, field, rules)
	e.State[field] = "collected"
}
