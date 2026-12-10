package alibaba

import (
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	"net/netip"
	"net/url"
	"strings"
)

func alibabaControlPlaneOperation() provider.Operation {
	op := shared.Operation(provider.AlibabaACKControlPlaneOperation, model.ProviderAlibaba, "cs", "Read source controls, audit configuration and bound key ownership for one ACK API server", shared.DetailParameters("cluster_id"))
	op.RequestsPerRead, op.CollectsProviderPages = 2, true
	for _, spec := range provider.ResourcePostureCoverage(model.ProviderAlibaba) {
		if spec.Operation == op.Name {
			op.Permissions = spec.Permissions
			for _, field := range spec.Fields {
				op.ResultFields = append(op.ResultFields, "attributes."+field)
			}
			op.ResultFields = append(op.ResultFields, "attributes.evidence")
		}
	}
	return op
}

func collectACKKey(e shared.ControlPlaneEvidence, signed alibabaGroupRuleClient, metadata json.RawMessage) {
	const manager, enabled = "secrets_encryption_key_manager", "secrets_kms_encryption_enabled"
	e.State[enabled], e.State[manager] = "unavailable", "unavailable"
	var encoded string
	var meta struct {
		Capabilities struct {
			DisableEncryption  json.RawMessage
			EncryptionKMSKeyId string
		}
	}
	if json.Unmarshal(metadata, &encoded) != nil || json.Unmarshal([]byte(encoded), &meta) != nil {
		return
	}
	c := meta.Capabilities
	switch string(c.DisableEncryption) {
	case "true", `"true"`:
		if c.EncryptionKMSKeyId != "" {
			return
		}
		shared.SetPosture(e.Row, enabled, false)
		e.State[enabled], e.State[manager] = "collected", "not_applicable"
		return
	case "false", `"false"`, "", "null":
	default:
		return
	}
	if !shared.CloudKMSUUID.MatchString(c.EncryptionKMSKeyId) && !(shared.CloudRegionPattern.MatchString(c.EncryptionKMSKeyId) && strings.HasPrefix(c.EncryptionKMSKeyId, "key-")) {
		return
	}
	shared.SetPosture(e.Row, enabled, true)
	e.State[enabled] = "collected"
	e.CollectManager(2, func() (string, int, error) { return signed.keyManager(e.Ctx, c.EncryptionKMSKeyId) })
}

// Decode only the explicitly selected product fields. ACK metadata, ACL comments and endpoint addresses stay local.
func ackRead(e shared.ControlPlaneEvidence, signed alibabaGroupRuleClient, service, version, action string, query map[string]string, result any) error {
	if err := e.Available(1); err != nil {
		return err
	}
	req := requests.NewCommonRequest()
	req.Method, req.Scheme, req.Domain = "GET", "https", service+"."+signed.target.Region+".aliyuncs.com"
	req.Product, req.Version, req.ApiName = strings.ToUpper(service), version, action
	if service == "cs" {
		req.PathPattern = "/clusters/" + e.Id + "/resources"
	} else {
		req.QueryParams["RegionId"] = signed.target.Region
	}
	for k, v := range query {
		req.QueryParams[k] = v
	}
	setAlibabaROATimeout(e.Ctx, req.SetReadTimeout, req.SetConnectTimeout)
	e.Page.Requests++
	response, err := signed.client.ProcessCommonRequest(req)
	if err != nil {
		return signed.apiError(e.Ctx, err)
	}
	if response == nil || response.BaseResponse == nil || json.Unmarshal(response.GetHttpContentBytes(), result) != nil {
		return signed.target.InvalidResponse("invalid control plane dependency response")
	}
	return nil
}

func collectACKEndpointAccess(e shared.ControlPlaneEvidence, signed alibabaGroupRuleClient, cluster alibabaACKDetailResponse) error {
	const field = "control_plane_endpoint_access"
	e.State[field] = "unavailable"
	access := make([]map[string]any, 0)
	if cluster.ControlPlaneEndpoints != nil && len(cluster.ControlPlaneEndpoints.LoadBalancers) > 0 {
		var firstErr error
		for _, ref := range cluster.ControlPlaneEndpoints.LoadBalancers {
			if (ref.Type != "public" && ref.Type != "private") || !shared.CloudRegionPattern.MatchString(ref.ID) {
				if firstErr == nil {
					firstErr = signed.target.InvalidResponse("ACK returned an unknown endpoint binding")
				}
				continue
			}
			var row map[string]any
			var err error
			switch {
			case strings.HasPrefix(ref.ID, "nlb-"):
				row, err = ackNLBAccess(e, signed, ref.ID)
			case strings.HasPrefix(ref.ID, "lb-"):
				row, err = ackCLBAccess(e, signed, ref.ID)
			default:
				err = signed.target.InvalidResponse("ACK returned an unsupported load balancer type")
			}
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				if e.Available(1) != nil {
					break
				}
				continue
			}
			row["endpoint_type"] = ref.Type
			access = append(access, row)
		}
		if firstErr != nil {
			if len(access) > 0 {
				shared.SetPosture(e.Row, "observed_control_plane_endpoint_access", access)
			}
			return firstErr
		}
	} else {
		// A legacy CLB may share an EIP. Match its private address to master_url before following its listener.
		var encoded string
		var master struct {
			Internal string `json:"intranet_api_server_endpoint"`
		}
		if json.Unmarshal(cluster.MasterURL, &encoded) != nil || json.Unmarshal([]byte(encoded), &master) != nil {
			return nil
		}
		u, err := url.Parse(master.Internal)
		if err != nil || u.Scheme != "https" || u.Port() != "6443" {
			return nil
		}
		address, err := netip.ParseAddr(u.Hostname())
		if err != nil {
			return nil
		}
		var resources []struct {
			Cluster string `json:"cluster_id"`
			Type    string `json:"resource_type"`
			ID      string `json:"instance_id"`
		}
		if err := ackRead(e, signed, "cs", "2015-12-15", "DescribeClusterResources", map[string]string{"with_addon_resources": "false"}, &resources); err != nil {
			return err
		}
		matched := ""
		for _, r := range resources {
			if r.Type != "SLB" && r.Type != "ALIYUN::SLB::LoadBalancer" {
				continue
			}
			if r.Cluster != e.Id || !shared.CloudRegionPattern.MatchString(r.ID) || !strings.HasPrefix(r.ID, "lb-") {
				return signed.target.InvalidResponse("ACK returned an unverified CLB binding")
			}
			if r.ID == cluster.IngressLoadBalancerID {
				continue
			}
			var lb struct{ LoadBalancerId, RegionId, Address string }
			if err := ackRead(e, signed, "slb", "2014-05-15", "DescribeLoadBalancerAttribute", map[string]string{"LoadBalancerId": r.ID}, &lb); err != nil {
				return err
			}
			if lb.RegionId != signed.target.Region || lb.LoadBalancerId != r.ID {
				return signed.target.InvalidResponse("CLB identity mismatch")
			}
			if ip, err := netip.ParseAddr(lb.Address); err == nil && ip == address {
				if matched != "" && matched != r.ID {
					return signed.target.InvalidResponse("ambiguous control plane CLB")
				}
				matched = r.ID
			}
		}
		if matched == "" {
			return signed.target.InvalidResponse("could not match the legacy API server endpoint to a CLB")
		}
		row, err := ackCLBAccess(e, signed, matched)
		if err != nil {
			return err
		}
		row["endpoint_type"] = "legacy"
		access = append(access, row)
	}
	shared.SetPosture(e.Row, field, access)
	e.State[field] = "collected"
	return nil
}
