package providers

import (
	"sort"

	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/basic"
	ccemodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/cce/v3/model"
	vpc "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v3"
	vpcmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v3/model"
	vpcregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v3/region"
)

func collectCCEKey(e controlPlaneEvidence, target groupRuleTarget, spec *ccemodel.ClusterSpec, cred *basic.Credentials) {
	const field = "secrets_encryption_key_manager"
	e.state[field] = "unavailable"
	cfg := spec.EncryptionConfig
	if cfg == nil || (cfg.Mode != nil && cfg.Mode.Value() == "Default" && deref(cfg.KmsKeyID) == "") {
		setPosture(e.row, field, "platform")
		e.state[field] = "collected"
		return
	}
	if cfg.Mode != nil && cfg.Mode.Value() == "KMS" && cloudKMSUUID.MatchString(deref(cfg.KmsKeyID)) {
		e.collectManager(1, func() (string, int, error) { return target.huaweiKeyManager(e.ctx, cred, *cfg.KmsKeyID) })
	}
}

func (a *huaweiAdapter) collectCCESources(e controlPlaneEvidence, target groupRuleTarget, spec *ccemodel.ClusterSpec, cred *basic.Credentials) {
	const field = "control_plane_source_rules"
	e.state[field] = "unavailable"
	if spec.HostNetwork == nil || spec.HostNetwork.ControlPlaneSecurityGroup == nil {
		return
	}
	group := *spec.HostNetwork.ControlPlaneSecurityGroup
	if !cloudRegionPattern.MatchString(group) {
		return
	}
	if err := e.available(1); err != nil {
		e.fail(field, err)
		return
	}
	region, err := vpcregion.SafeValueOf(target.region)
	if err != nil {
		e.fail(field, target.invalidResponse("unknown VPC region"))
		return
	}
	httpConfig := huaweiHTTPConfig(e.ctx).WithHttpRoundTripper(huaweiRDSRequestTransport{e.ctx})
	client, err := vpc.VpcClientBuilder().WithRegion(region).WithCredential(cred).WithHttpConfig(httpConfig).SafeBuild()
	if err != nil {
		e.fail(field, err)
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
	e.page.Requests++
	raw, err := client.Sync(&vpcmodel.ShowSecurityGroupRequest{SecurityGroupId: group}, def)
	if err != nil {
		e.fail(field, huaweiScopedReadError(e.ctx, target.op, "control plane security group", err))
		return
	}
	sg := raw.(*response).SecurityGroup
	if sg == nil || sg.Id != group || sg.ProjectId != target.account || sg.Rules == nil {
		e.fail(field, target.invalidResponse("VPC did not confirm the control plane group and its rules"))
		return
	}
	rules := make([]map[string]any, 0)
	for _, rule := range *sg.Rules {
		if rule.ProjectId != target.account || rule.SecurityGroupId != group {
			e.fail(field, target.invalidResponse("VPC returned a rule outside the control plane group"))
			return
		}
		if rule.Direction == "egress" {
			continue
		}
		rows := a.huaweiSecurityGroupRuleRows(rule, target.region, target.account)
		if len(rows) == 0 {
			e.fail(field, target.invalidResponse("invalid control plane security group rule"))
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
				e.fail(field, target.invalidResponse("missing control plane rule state"))
				return
			}
			if peer, ok := attrs["peer_cidr"].(string); ok {
				cidrs, valid := networkCIDRs(peer)
				if !valid || len(cidrs) != 1 {
					e.fail(field, target.invalidResponse("invalid source CIDR"))
					return
				}
				attrs["peer_cidr"] = cidrs[0]
			}
			rules = append(rules, attrs)
		}
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i]["priority"].(int32) < rules[j]["priority"].(int32) })
	setPosture(e.row, field, rules)
	e.state[field] = "collected"
}
