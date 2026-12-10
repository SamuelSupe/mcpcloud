package huawei

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"strings"
	"testing"
)

func TestHuaweiIAMPolicyVersionAndServiceAuthorizationSchema(t *testing.T) {
	t.Setenv("HUAWEICLOUD_SDK_AK", "fixture")
	t.Setenv("HUAWEICLOUD_SDK_SK", "fixture")
	t.Setenv("HUAWEICLOUD_DOMAIN_ID", "")
	const account = "27680d67da6b47eb82d00a1a118be145"
	const region = "cn-north-4"
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	owner, mode := account, "ok"
	versionReads := 0
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || !strings.Contains(r.Header.Get("Authorization"), "Access=fixture") {
			return nil, fmt.Errorf("unexpected Huawei IAM request: %s %s", r.Method, r.URL)
		}
		switch r.URL.Host + r.URL.Path {
		case "sts.cn-north-4.myhuaweicloud.com/v5/caller-identity":
			return shared.ProviderTestHTTPResponse(r, `{"account_id":"`+account+`","principal_id":"private-principal"}`), nil
		case "iam.myhuaweicloud.com/v5/policies/policy-x":
			return shared.ProviderTestHTTPResponse(r, `{"policy":{"policy_id":"policy-x","policy_type":"custom","policy_name":"reader","urn":"iam::`+owner+`:policy:reader","default_version_id":"v3","description":"private-description"}}`), nil
		case "iam.myhuaweicloud.com/v5/policies/policy-x/versions/v3":
			versionReads++
			if mode == "deny" {
				response := shared.ProviderTestHTTPResponse(r, `{"error_msg":"private-condition"}`)
				response.StatusCode = http.StatusForbidden
				return response, nil
			}
			return shared.ProviderTestHTTPResponse(r, `{"policy_version":{"version_id":"v3","is_default":true,"document":"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"vpc:subnets:list\"]}]}"}}`), nil
		case "iam.myhuaweicloud.com/v5/authorization-schemas/services/vpc":
			return shared.ProviderTestHTTPResponse(r, `{"version":"v1","actions":[{"name":"vpc:subnets:get","access_level":"read","permission_only":false,"resources":[{"urn_template":"vpc:<region>:<account>:subnet:<id>","required":true,"condition_keys":["g:ResourceTag"]}],"description":{"en_US":"private-description"}}],"resources":[{"type_name":"subnet","urn_template":"vpc:<region>:<account>:subnet:<id>"}],"conditions":[{"key":"g:ResourceTag","value_type":"string","multi_valued":true}],"operations":[{"operation_id":"ShowSubnet","operation_action":"vpc:subnets:get","dependent_actions":["vpc:vpcs:get"]}]}`), nil
		default:
			return nil, fmt.Errorf("unexpected Huawei IAM route: %s", r.URL)
		}
	})
	a := &huaweiAdapter{name: "huawei-test", profile: config.Profile{
		Credential: config.Credential{Source: "env"}, Scopes: config.Scopes{Accounts: []string{account}}, Regions: []string{region}, Services: []string{"iam"},
	}}
	ctx := context.Background()
	req := provider.NativeRequest{Operation: huaweiIAMPolicyOperation, Params: map[string]any{"policy_id": "policy-x"}}
	page, err := a.NativeRead(ctx, req)
	attrs := shared.IAMTestAttrs(t, page, err)
	statement := attrs["statements"].([]map[string]any)[0]
	if page.Requests != 3 || attrs["version_id"] != "v3" || attrs["is_default_version"] != true || statement["resources"] != nil {
		t.Fatalf("unexpected Huawei policy, version selection or optional resource selector: %+v", attrs)
	}
	mode = "deny"
	page, err = a.NativeRead(ctx, req)
	attrs = shared.IAMTestAttrs(t, page, err)
	if page.Incomplete == nil || page.Incomplete.Code != "permission_denied" || attrs["statements"] != nil ||
		attrs["evidence"].(map[string]any)["statements"] != "permission_denied" {
		t.Fatalf("Huawei denied version read did not preserve metadata: %+v", page)
	}
	owner, versionReads = "other-account", 0
	if _, err := a.NativeRead(ctx, req); !shared.HasProviderErrorCode(err, "invalid_provider_response") || versionReads != 0 {
		t.Fatalf("Huawei loaded the version of an out-of-scope policy: %v", err)
	}
	req = provider.NativeRequest{Operation: huaweiIAMAuthorizationSchemaOperation, Params: map[string]any{"service_code": "vpc"}}
	page, err = a.NativeRead(ctx, req)
	attrs = shared.IAMTestAttrs(t, page, err)
	if page.Requests != 2 || attrs["actions"].([]map[string]any)[0]["name"] != "vpc:subnets:get" ||
		attrs["condition_keys"].([]map[string]any)[0]["multi_valued"] != true || attrs["operations"] == nil || attrs["resource_types"] == nil {
		t.Fatalf("unexpected Huawei authorization catalog: %+v", attrs)
	}
}
