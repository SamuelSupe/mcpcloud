package tencent

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"strings"
	"testing"
)

func TestTencentCAMPolicyPaginationAndScope(t *testing.T) {
	t.Setenv("TENCENTCLOUD_SECRET_ID", "fixture")
	t.Setenv("TENCENTCLOUD_SECRET_KEY", "fixture")
	const account = "123456789012"
	const role = "4611686018427397905"
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	caller, changed := account, false
	calls := 0
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Host == "sts.tencentcloudapi.com" && r.Header.Get("X-TC-Action") == "GetCallerIdentity" {
			return shared.ProviderTestHTTPResponse(r, `{"Response":{"AccountId":"`+caller+`"}}`), nil
		}
		if r.URL.Host != "cam.tencentcloudapi.com" || r.Header.Get("X-TC-Version") != "2019-01-16" || !strings.Contains(r.Header.Get("Authorization"), "Credential=fixture") {
			return nil, fmt.Errorf("unexpected Tencent CAM request: %s", r.URL.Host)
		}
		var in struct {
			RoleId                        string
			Page, Rp, PolicyId, VersionId int64
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			return nil, err
		}
		switch action := r.Header.Get("X-TC-Action"); {
		case action == "ListAttachedRolePolicies" && in.RoleId == role && in.Rp == 1 && (in.Page == 1 || in.Page == 2):
			total := 2
			if changed && in.Page == 2 {
				total = 3
			}
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"Response":{"TotalNum":%d,"List":[{"PolicyId":%d,"PolicyName":"ReadOnly","PolicyType":"QCS","Deactived":0,"Description":"private-description"}]}}`, total, 10+in.Page)), nil
		case action == "GetPolicy" && in.PolicyId == 11:
			return shared.ProviderTestHTTPResponse(r, `{"Response":{"PolicyName":"ReadOnly","Type":2,"PolicyDocument":"{\"statement\":[{\"effect\":\"allow\",\"action\":[\"name/cos:GetBucket\"],\"resource\":[\"*\"],\"condition\":{\"string_equal\":{\"qcs:tag\":\"private-condition\"}}}]}"}}`), nil
		case action == "GetPolicyVersion" && in.PolicyId == 11 && in.VersionId == 2:
			return shared.ProviderTestHTTPResponse(r, `{"Response":{"PolicyVersion":{"VersionId":2,"IsDefaultVersion":0,"Document":"{\"statement\":[{\"effect\":\"deny\",\"action\":[\"name/cos:GetBucket\"],\"resource\":[\"*\"]}]}"}}}`), nil
		default:
			return nil, fmt.Errorf("unexpected Tencent CAM action or scope: %s %+v", action, in)
		}
	})
	a := &tencentAdapter{name: "tencent-test", profile: config.Profile{
		Credential: config.Credential{Source: "env"}, Scopes: config.Scopes{Accounts: []string{account}}, Services: []string{"cam"},
	}}
	ctx := context.Background()
	req := provider.NativeRequest{Operation: tencentCAMRolePoliciesOperation, Limit: 1, Params: map[string]any{"role_id": role}}
	first, err := a.NativeRead(ctx, req)
	attrs := shared.IAMTestAttrs(t, first, err)
	item := attrs["attached_policies"].([]map[string]any)[0]
	if first.NextToken == "" || item["policy_id"] != "11" || item["deactivated"] != false || first.Requests != 2 {
		t.Fatalf("unexpected CAM first page: %+v", first)
	}
	req.PageToken = first.NextToken
	second, err := a.NativeRead(ctx, req)
	attrs = shared.IAMTestAttrs(t, second, err)
	if second.NextToken != "" || attrs["attached_policies"].([]map[string]any)[0]["policy_id"] != "12" {
		t.Fatalf("unexpected CAM continuation: %+v", second)
	}
	before := calls
	req.Params["role_id"] = "5"
	if _, err := a.NativeRead(ctx, req); !shared.HasProviderErrorCode(err, "invalid_cursor") || calls != before {
		t.Fatalf("CAM cursor crossed the role boundary: %v", err)
	}
	req.Params["role_id"], changed = role, true
	if _, err := a.NativeRead(ctx, req); !shared.HasProviderErrorCode(err, "inventory_changed") {
		t.Fatalf("CAM accepted a changed attachment total: %v", err)
	}

	req = provider.NativeRequest{Operation: tencentCAMPolicyOperation, Params: map[string]any{"policy_id": "11"}}
	page, err := a.NativeRead(ctx, req)
	attrs = shared.IAMTestAttrs(t, page, err)
	statements := attrs["statements"].([]map[string]any)
	if attrs["policy_type"] != "QCS" || statements[0]["effect"] != "allow" ||
		fmt.Sprint(statements[0]["condition_keys"]) != "map[string_equal:[qcs:tag]]" {
		t.Fatalf("unexpected CAM policy statements: %+v", attrs)
	}
	req.Params["version_id"] = "2"
	page, err = a.NativeRead(ctx, req)
	attrs = shared.IAMTestAttrs(t, page, err)
	if attrs["version_id"] != "2" || attrs["is_default_version"] != false || attrs["statements"].([]map[string]any)[0]["effect"] != "deny" {
		t.Fatalf("unexpected CAM policy version: %+v", attrs)
	}
	caller, before = "999", calls
	if _, err := a.NativeRead(ctx, req); !shared.HasProviderErrorCode(err, "scope_not_allowed") || calls != before+1 {
		t.Fatalf("CAM ran after an STS account mismatch: %v", err)
	}
}
