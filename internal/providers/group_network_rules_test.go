//go:build !no_aws && !no_gcp && !no_azure && !no_alibaba && !no_huawei && !no_tencent && !no_volcengine

package providers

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
	"reflect"
	"testing"
)

const ruleTestAccount = "123456789012"

func TestGroupNetworkRulesScanAcrossInventoryAndRulesPages(t *testing.T) {
	for _, tt := range []struct {
		cloud             model.Provider
		region, operation string
		credentials       [2]string
	}{
		{model.ProviderAlibaba, "cn-hangzhou", provider.AlibabaSecurityGroupRulesOperation, [2]string{"ALIBABA_CLOUD_ACCESS_KEY_ID", "ALIBABA_CLOUD_ACCESS_KEY_SECRET"}},
		{model.ProviderTencent, "ap-guangzhou", provider.TencentSecurityGroupRulesOperation, [2]string{"TENCENTCLOUD_SECRET_ID", "TENCENTCLOUD_SECRET_KEY"}},
		{model.ProviderVolcengine, "cn-beijing", provider.VolcengineSecurityGroupRulesOperation, [2]string{"VOLCENGINE_ACCESS_KEY_ID", "VOLCENGINE_SECRET_ACCESS_KEY"}},
	} {
		t.Run(string(tt.cloud), func(t *testing.T) {
			for _, name := range tt.credentials {
				t.Setenv(name, "synthetic")
			}
			original := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = original })
			fixture := &groupRulesFixture{cloud: tt.cloud, region: tt.region, account: ruleTestAccount}
			http.DefaultTransport = fixture

			cfg := config.Default()
			cfg.Profiles = map[string]config.Profile{"rules": {
				Provider: tt.cloud, Credential: config.Credential{Source: "env"},
				Scopes: config.Scopes{Accounts: []string{ruleTestAccount}}, Regions: []string{tt.region}, Services: []string{"network"},
			}}
			registry, err := provider.FromConfig(cfg)
			if err != nil {
				t.Fatal(err)
			}
			exec := engine.New(registry, cfg.Limits)
			query, err := exec.Parse(`network_rules | where attributes.direction == "ingress" and attributes.action == "allow" and attributes.enabled == true and attributes.any_source_address == true and attributes.port_from <= 22 and attributes.port_to >= 22 | fields attributes.group_id, attributes.rule_id, attributes.peer_cidr, attributes.port_to`)
			if err != nil {
				t.Fatal(err)
			}
			result, err := exec.QueryAll(context.Background(), query)
			if err != nil || result.Status != "partial" || result.Coverage.Incomplete != 1 || !result.Stats.Truncated || len(result.Rows) != 2 || len(result.Errors) != 2 {
				t.Fatalf("expected usable rules after two failed groups, got %+v, %v (calls: %v)", result, err, fixture.calls)
			}
			for i, want := range []struct{ group, code string }{{"sg-denied", "permission_denied"}, {"sg-removed", "not_found"}} {
				got := result.Errors[i]
				if got.ResourceID != want.group || got.Code != want.code || got.Scope != ruleTestAccount || got.Region != tt.region {
					t.Fatalf("unexpected group issue: %+v", got)
				}
			}
			for i, group := range []string{"sg-one", "sg-two"} {
				row := result.Rows[i]
				if row["attributes.group_id"] != group || row["attributes.peer_cidr"] != "::/0" {
					t.Fatalf("unexpected matched rule: %+v", row)
				}
				if tt.cloud != model.ProviderTencent && row["attributes.rule_id"] != "sgr-"+group {
					t.Fatalf("provider rule ID was lost: %+v", row)
				}
			}
			if result.Stats.Requests != len(fixture.calls) || len(fixture.calls)%2 != 0 {
				t.Fatalf("budget counted %d provider requests for calls %v", result.Stats.Requests, fixture.calls)
			}
			for i := 0; i < len(fixture.calls); i += 2 {
				if fixture.calls[i] != "GetCallerIdentity" || fixture.calls[i+1] == "GetCallerIdentity" {
					t.Fatalf("provider call was not preceded by account verification: %v", fixture.calls)
				}
			}

			request := provider.NativeRequest{Operation: tt.operation, Region: tt.region, Params: map[string]any{"security_group_id": "sg-one"}, Limit: 10}
			page, err := exec.NativeRead(context.Background(), "rules", request)
			if err != nil || len(page.Rows) == 0 || page.Requests != 2 {
				t.Fatalf("native read failed: %+v, %v", page, err)
			}
			if tt.cloud == model.ProviderAlibaba {
				request.PageToken = page.NextToken
				if request.PageToken == "" {
					t.Fatal("Alibaba native rules lost the next token")
				}
				request.Params = map[string]any{"security_group_id": "sg-two"}
				before := len(fixture.calls)
				if _, err := exec.NativeRead(context.Background(), "rules", request); !shared.HasProviderErrorCode(err, "invalid_cursor") || len(fixture.calls) != before {
					t.Fatalf("cross-group cursor accepted or contacted cloud: %v", err)
				}
				request.Params["security_group_id"] = "sg-one"
				page, err = exec.NativeRead(context.Background(), "rules", request)
				if err != nil || len(page.Rows) != 1 || page.NextToken != "" || page.Rows[0]["id"] != "sgr-extra" {
					t.Fatalf("Alibaba native rules did not follow the cursor: %+v, %v", page, err)
				}
				attrs := page.Rows[0]["attributes"].(map[string]any)
				if attrs["direction"] != "egress" || attrs["action"] != "deny" || attrs["peer_cidr"] != "2001:db8:2::/48" || !reflect.DeepEqual(attrs["local_cidrs"], []string{"2001:db8:1::/48"}) {
					t.Fatalf("Alibaba outbound source and destination selectors were reversed: %+v", attrs)
				}
			}
			if tt.cloud == model.ProviderVolcengine {
				attrs := page.Rows[0]["attributes"].(map[string]any)
				if attrs["local_cidr"] != "192.0.2.0/24" || attrs["source_port_from"] != int64(1024) || attrs["source_port_to"] != int64(65535) {
					t.Fatalf("Volcengine local address and source ports were lost: %+v", attrs)
				}
			}
			if tt.cloud == model.ProviderTencent && (len(page.Rows) != 2 || page.Rows[0]["id"] == page.Rows[1]["id"] || page.Rows[0]["attributes"].(map[string]any)["rule_id"] != page.Rows[1]["attributes"].(map[string]any)["rule_id"]) {
				t.Fatalf("Tencent port spans did not preserve their shared logical rule: %+v", page.Rows)
			}

			fixture.calls = nil
			limited := cfg.Limits
			limited.MaxProviderRequests = 2
			result, err = engine.New(registry, limited).QueryAll(context.Background(), query)
			if err != nil || result.Status != "partial" || result.Coverage.Incomplete != 1 || !result.Stats.Truncated || len(result.Rows) != 0 || len(result.Errors) != 1 || result.Errors[0].Code != "query_budget_exceeded" || len(fixture.calls) != 2 {
				t.Fatalf("budget exhaustion looked like a clean scan: %+v, %v (calls: %v)", result, err, fixture.calls)
			}

			fixture.emptyInventory = true
			result, err = exec.QueryAll(context.Background(), query)
			if err != nil || result.Status != "ok" || result.Coverage.Succeeded != 1 || result.Stats.Truncated || len(result.Rows) != 0 {
				t.Fatalf("empty account should produce a complete result: %+v, %v", result, err)
			}

			fixture.account = "111111111111"
			fixture.calls = nil
			result, err = exec.QueryAll(context.Background(), query)
			if err != nil || result.Status != "failed" || len(result.Errors) != 1 || result.Errors[0].Code != "scope_not_allowed" || !reflect.DeepEqual(fixture.calls, []string{"GetCallerIdentity"}) {
				t.Fatalf("mismatched caller reached the product API: %+v, %v (calls: %v)", result, err, fixture.calls)
			}
		})
	}
}

type groupRulesFixture struct {
	cloud           model.Provider
	region, account string
	calls           []string
	emptyInventory  bool
}

func (f *groupRulesFixture) RoundTrip(r *http.Request) (*http.Response, error) {
	params := map[string]any{}
	action := r.Header.Get("X-TC-Action")
	if action != "" {
		if r.Body != nil {
			if err := json.NewDecoder(r.Body).Decode(&params); err != nil {
				return nil, err
			}
		}
	} else {
		if err := r.ParseForm(); err != nil {
			return nil, err
		}
		action = r.Form.Get("Action")
		for k, values := range r.Form {
			params[k] = values[0]
		}
	}
	f.calls = append(f.calls, action)
	group, _ := params["SecurityGroupId"].(string)
	var payload string
	status := http.StatusOK
	switch action {
	case "GetCallerIdentity":
		payload = fmt.Sprintf(`{"AccountId":%q}`, f.account)
		if f.cloud == model.ProviderVolcengine {
			payload = fmt.Sprintf(`{"AccountId":%s}`, f.account)
		}
	case "DescribeSecurityGroups":
		second := params["NextToken"] == "second" || params["Offset"] == float64(3)
		ids := `[{"SecurityGroupId":"sg-denied"},{"SecurityGroupId":"sg-removed"},{"SecurityGroupId":"sg-one"}]`
		total := 4
		if second {
			ids = `[{"SecurityGroupId":"sg-two"}]`
		}
		next := "second"
		if second {
			next = ""
		}
		if f.emptyInventory {
			ids, next, total = "[]", "", 0
		}
		switch f.cloud {
		case model.ProviderAlibaba:
			payload = fmt.Sprintf(`{"RegionId":%q,"NextToken":%q,"SecurityGroups":{"SecurityGroup":%s}}`, f.region, next, ids)
		case model.ProviderTencent:
			payload = fmt.Sprintf(`{"TotalCount":%d,"SecurityGroupSet":%s}`, total, ids)
		case model.ProviderVolcengine:
			payload = fmt.Sprintf(`{"NextToken":%q,"SecurityGroups":%s}`, next, ids)
		}
	case "DescribeSecurityGroupAttribute", "DescribeSecurityGroupPolicies", "DescribeSecurityGroupAttributes":
		if group == "sg-denied" || group == "sg-removed" {
			code := "UnauthorizedOperation"
			status = http.StatusForbidden
			if group == "sg-removed" {
				code, status = "InvalidSecurityGroup.NotFound", http.StatusBadRequest
			}
			switch f.cloud {
			case model.ProviderAlibaba:
				payload = fmt.Sprintf(`{"Code":%q,"Message":"provider diagnostic"}`, code)
			case model.ProviderTencent:
				payload, status = fmt.Sprintf(`{"Error":{"Code":%q,"Message":"provider diagnostic"}}`, code), http.StatusOK
			case model.ProviderVolcengine:
				return groupRuleTestResponse(r, status, fmt.Sprintf(`{"ResponseMetadata":{"Error":{"Code":%q,"Message":"provider diagnostic"}}}`, code)), nil
			}
		} else {
			switch f.cloud {
			case model.ProviderAlibaba:
				id, port, next := "sgr-"+group, "22/22", ""
				if group == "sg-one" {
					if params["NextToken"] == "more-rules" {
						id, port = "sgr-extra", "443/443"
					} else {
						next = "more-rules"
					}
				}
				payload = fmt.Sprintf(`{"RegionId":%q,"SecurityGroupId":%q,"NextToken":%q,"Permissions":{"Permission":[{"SecurityGroupRuleId":%q,"Direction":"ingress","Policy":"Accept","IpProtocol":"TCP","Priority":"1","Ipv6SourceCidrIp":"::/0","PortRange":%q}]}}`, f.region, group, next, id, port)
				if id == "sgr-extra" {
					payload = fmt.Sprintf(`{"RegionId":%q,"SecurityGroupId":%q,"Permissions":{"Permission":[{"SecurityGroupRuleId":"sgr-extra","Direction":"egress","Policy":"Drop","IpProtocol":"TCP","Priority":"1","Ipv6SourceCidrIp":"2001:db8:1::/48","Ipv6DestCidrIp":"2001:db8:2::/48","PortRange":"443/443"}]}}`, f.region, group)
				}
			case model.ProviderTencent:
				payload = `{"SecurityGroupPolicySet":{"Version":"60","Egress":[],"Ingress":[{"PolicyIndex":0,"Port":"20-22,443","Ipv6CidrBlock":"::/0","Action":"ACCEPT","Protocol":"TCP"}]}}`
			case model.ProviderVolcengine:
				payload = fmt.Sprintf(`{"AccountId":%q,"SecurityGroupId":%q,"Permissions":[{"SecurityGroupRuleId":%q,"Direction":"ingress","Policy":"accept","Protocol":"TCP","Priority":1,"PortStart":22,"PortEnd":22,"CidrIp":"::/0","LocalCidrIp":"192.0.2.0/24","SourcePortStart":1024,"SourcePortEnd":65535}]}`, f.account, group, "sgr-"+group)
			}
		}
	default:
		return nil, fmt.Errorf("unexpected test API action %q", action)
	}
	if f.cloud == model.ProviderTencent {
		payload = `{"Response":` + payload + `}`
	}
	if f.cloud == model.ProviderVolcengine {
		payload = `{"ResponseMetadata":{"RequestId":"fixture"},"Result":` + payload + `}`
	}
	return groupRuleTestResponse(r, status, payload), nil
}

func groupRuleTestResponse(r *http.Request, status int, payload string) *http.Response {
	response := shared.ProviderTestHTTPResponse(r, payload)
	response.StatusCode = status
	response.Status = fmt.Sprintf("%d %s", status, http.StatusText(status))
	return response
}
