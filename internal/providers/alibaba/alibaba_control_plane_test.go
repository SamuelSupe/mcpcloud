package alibaba

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/engine"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"strings"
	"testing"
)

func TestACKControlPlaneReadsBoundEndpointsAndKey(t *testing.T) {
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_ID", "fixture")
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "fixture")
	const region = "cn-hangzhou"
	const key = "12345678-1234-1234-1234-123456789012"
	var legacy, foreign, disabled, keyDenied, mixed bool
	var calls int
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		if err := r.ParseForm(); err != nil {
			return nil, err
		}
		f := r.Form
		if f.Get("Signature") == "" && r.Header.Get("Authorization") == "" {
			return nil, fmt.Errorf("unsigned ACK evidence request")
		}
		host := r.URL.Host
		if host == "cs.cn-hangzhou.aliyuncs.com" && r.Method == "GET" {
			switch r.URL.Path {
			case "/clusters/c-test":
				metadata := fmt.Sprintf(`{"Capabilities":{"EncryptionKMSKeyId":%q,"DisableEncryption":%t},"debug":"must-not-leak"}`, key, disabled)
				if disabled {
					metadata = `{"Capabilities":{"DisableEncryption":true}}`
				}
				lb := `"control_plane_endpoints_config":{"load_balancers_config":[{"endpoint_type":"public","load_balancer_id":"nlb-test"}]}`
				if mixed {
					lb = `"control_plane_endpoints_config":{"load_balancers_config":[{"endpoint_type":"public","load_balancer_id":"nlb-test"},{"endpoint_type":"new","load_balancer_id":"unknown"}]}`
				}
				if legacy {
					lb = `"master_url":"{\"intranet_api_server_endpoint\":\"https://10.1.1.9:6443\"}"`
				}
				return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"cluster_id":"c-test","region_id":"cn-hangzhou","external_loadbalancer_id":"lb-ingress","meta_data":%q,%s}`, metadata, lb)), nil
			case "/clusters/c-test/audit":
				return shared.ProviderTestHTTPResponse(r, `{"audit_enabled":true,"sls_project_name":"audit-fixture"}`), nil
			case "/clusters/c-test/resources":
				if !legacy || f.Get("with_addon_resources") != "false" {
					return nil, fmt.Errorf("unexpected ACK resource lookup")
				}
				return shared.ProviderTestHTTPResponse(r, `[{"cluster_id":"c-test","resource_type":"SLB","instance_id":"lb-ingress"},{"cluster_id":"c-test","resource_type":"ALIYUN::SLB::LoadBalancer","instance_id":"lb-control"}]`), nil
			}
		}
		switch f.Get("Action") {
		case "SearchResources":
			if host == "resourcecenter.aliyuncs.com" {
				return shared.ProviderTestHTTPResponse(r, `{"Resources":[{"ResourceId":"c-test","ResourceName":"fixture","ResourceType":"ACS::ACK::Cluster","RegionId":"cn-hangzhou","AccountId":"123"}]}`), nil
			}
		case "GetCallerIdentity":
			if host == "sts.cn-hangzhou.aliyuncs.com" {
				return shared.ProviderTestHTTPResponse(r, `{"AccountId":"123"}`), nil
			}
		case "DescribeKey":
			if host == "kms.cn-hangzhou.aliyuncs.com" && f.Get("KeyId") == key {
				if keyDenied {
					out := shared.ProviderTestHTTPResponse(r, `{"Code":"Forbidden","Message":"must-not-leak"}`)
					out.StatusCode = 403
					return out, nil
				}
				return shared.ProviderTestHTTPResponse(r, `{"KeyMetadata":{"KeyId":"`+key+`","Arn":"acs:kms:cn-hangzhou:123:key/`+key+`"}}`), nil
			}
		case "ListAliasesByKeyId":
			if host == "kms.cn-hangzhou.aliyuncs.com" && f.Get("KeyId") == key {
				return shared.ProviderTestHTTPResponse(r, `{"PageNumber":1,"TotalCount":0,"Aliases":{"Alias":[]}}`), nil
			}
		case "GetLoadBalancerAttribute":
			if host == "nlb.cn-hangzhou.aliyuncs.com" && f.Get("LoadBalancerId") == "nlb-test" && f.Get("RegionId") == region {
				return shared.ProviderTestHTTPResponse(r, `{"LoadBalancerId":"nlb-test","RegionId":"cn-hangzhou","SecurityGroupIds":["sg-bound"]}`), nil
			}
		case "ListListeners":
			if host == "nlb.cn-hangzhou.aliyuncs.com" && f.Get("LoadBalancerIds.1") == "nlb-test" && f.Get("RegionId") == region {
				return shared.ProviderTestHTTPResponse(r, `{"Listeners":[{"ListenerId":"lsn-bound","LoadBalancerId":"nlb-test","RegionId":"cn-hangzhou","ListenerProtocol":"TCP","ListenerStatus":"Running","ListenerPort":6443}]}`), nil
			}
		case "DescribeSecurityGroupAttribute":
			if f.Get("SecurityGroupId") == "sg-bound" && f.Get("RegionId") == region {
				id := "sg-bound"
				if foreign {
					id = "sg-foreign"
				}
				if f.Get("NextToken") == "" {
					return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"SecurityGroupId":%q,"RegionId":"cn-hangzhou","NextToken":"next","Permissions":{"Permission":[{"Direction":"ingress","Policy":"Drop","IpProtocol":"tcp","Priority":"1","PortRange":"6443/6443","Ipv6SourceCidrIp":"2001:db8::/64"}]}}`, id)), nil
				}
				if f.Get("NextToken") == "next" {
					return shared.ProviderTestHTTPResponse(r, `{"SecurityGroupId":"sg-bound","RegionId":"cn-hangzhou","Permissions":{"Permission":[{"Direction":"ingress","Policy":"Accept","IpProtocol":"all","Priority":"10","PortRange":"-1/-1","SourceCidrIp":"192.0.2.0/24"}]}}`), nil
				}
			}
		case "DescribeLoadBalancerAttribute":
			if host == "slb.cn-hangzhou.aliyuncs.com" && f.Get("LoadBalancerId") == "lb-control" {
				return shared.ProviderTestHTTPResponse(r, `{"LoadBalancerId":"lb-control","RegionId":"cn-hangzhou","Address":"10.1.1.9"}`), nil
			}
		case "DescribeLoadBalancerTCPListenerAttribute":
			if host == "slb.cn-hangzhou.aliyuncs.com" && f.Get("ListenerPort") == "6443" && f.Get("LoadBalancerId") == "lb-control" {
				return shared.ProviderTestHTTPResponse(r, `{"LoadBalancerId":"lb-control","ListenerPort":6443,"AclStatus":"on","AclType":"black","AclIds":{"AclId":["acl-bound"]}}`), nil
			}
		case "DescribeAccessControlListAttribute":
			if host == "slb.cn-hangzhou.aliyuncs.com" && f.Get("AclId") == "acl-bound" && f.Get("PageSize") == "50" {
				switch f.Get("Page") {
				case "1":
					return shared.ProviderTestHTTPResponse(r, `{"AclId":"acl-bound","TotalAclEntry":2,"AclEntrys":{"AclEntry":[{"AclEntryIP":"192.0.2.4","AclEntryComment":"must-not-leak"}]}}`), nil
				case "2":
					return shared.ProviderTestHTTPResponse(r, `{"AclId":"acl-bound","TotalAclEntry":2,"AclEntrys":{"AclEntry":[{"AclEntryIP":"198.51.100.1/24"}]}}`), nil
				}
			}
		}
		return nil, fmt.Errorf("unexpected ACK host %s path %s action %s", host, r.URL.Path, f.Get("Action"))
	})
	profile := config.Profile{Provider: model.ProviderAlibaba, Credential: config.Credential{Source: "env"}, Scopes: config.Scopes{Accounts: []string{"123"}}, Regions: []string{region}}
	a := alibabaAdapter{name: "fixture", profile: profile}
	req := provider.NativeRequest{Operation: provider.AlibabaACKControlPlaneOperation, Region: region, Params: map[string]any{"cluster_id": "c-test"}}
	for _, tc := range []struct {
		name, issue           string
		budget, expectedCalls int
	}{
		{"NLB groups and customer key", "", 15, 9},
		{"partially supported endpoints", "invalid_provider_response", 15, 9},
		{"legacy listener ACL", "", 15, 10},
		{"unrelated group", "scope_not_allowed", 15, 8},
		{"budget during ACL", "query_budget_exceeded", 9, 9},
		{"key denied", "permission_denied", 15, 8},
		{"disabled", "", 15, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			legacy, foreign, disabled, keyDenied = tc.name == "legacy listener ACL" || tc.name == "budget during ACL", tc.name == "unrelated group", tc.name == "disabled", tc.name == "key denied"
			mixed = tc.name == "partially supported endpoints"
			req.RequestBudget, calls = tc.budget, 0
			page, err := a.NativeRead(context.Background(), req)
			if err != nil || len(page.Rows) != 1 || calls != page.Requests || calls != tc.expectedCalls || (page.Incomplete == nil) != (tc.issue == "") || (tc.issue != "" && page.Incomplete.Code != tc.issue) {
				t.Fatalf("ACK evidence: calls=%d, page=%+v, err=%v", calls, page, err)
			}
			at := page.Rows[0]["attributes"].(map[string]any)
			p := at["posture"].(map[string]any)
			if p["audit_enabled"] != true || p["secrets_kms_encryption_enabled"] != !disabled || strings.Contains(fmt.Sprint(at), "must-not-leak") || strings.Contains(fmt.Sprint(at), key) {
				t.Fatalf("incorrect cluster evidence: %+v", at)
			}
			if !disabled && !keyDenied && p["secrets_encryption_key_manager"] != "customer" {
				t.Fatal(p)
			}
			if (disabled || keyDenied) && p["secrets_encryption_key_manager"] != nil {
				t.Fatal(p)
			}
			access, _ := json.Marshal(p["control_plane_endpoint_access"])
			switch {
			case mixed:
				if string(access) != "null" || !strings.Contains(fmt.Sprint(p["observed_control_plane_endpoint_access"]), "nlb-test") {
					t.Fatalf("lost observed endpoint: %+v", p)
				}
			case foreign || tc.name == "budget during ACL":
				if string(access) != "null" {
					t.Fatalf("incomplete restrictions exposed: %s", access)
				}
			case legacy:
				if !strings.Contains(string(access), `"acl_type":"black"`) || !strings.Contains(string(access), `["192.0.2.4/32","198.51.100.0/24"]`) || strings.Contains(string(access), "10.1.1.9") {
					t.Fatalf("wrong CLB restrictions: %s", access)
				}
			default:
				if !strings.Contains(string(access), `"action":"deny"`) || !strings.Contains(string(access), `"peer_cidr":"192.0.2.0/24"`) {
					t.Fatalf("missing NLB rule: %s", access)
				}
			}
		})
	}
	legacy, foreign, disabled, keyDenied = false, false, false, true
	cfg := config.Default()
	cfg.Profiles = map[string]config.Profile{"fixture": profile}
	reg, err := provider.FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	qe := engine.New(reg, cfg.Limits)
	q, err := qe.Parse(`resources | scope profile in ("fixture") | include posture | where attributes.posture.audit_enabled == true | fields id, attributes.posture.control_plane_endpoint_access, attributes.evidence.posture.secrets_encryption_key_manager`)
	if err != nil {
		t.Fatal(err)
	}
	res, err := qe.QueryAll(context.Background(), q)
	if err != nil || res.Status != "partial" || len(res.Rows) != 1 || res.Rows[0]["attributes.evidence.posture.secrets_encryption_key_manager"] != "permission_denied" || len(res.Errors) != 1 || res.Errors[0].ResourceID != "c-test" || res.Rows[0]["attributes.posture.control_plane_endpoint_access"] == nil {
		t.Fatalf("ACK DSL result: %+v %v", res, err)
	}
}
