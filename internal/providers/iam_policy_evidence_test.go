package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"mcpcloud/internal/config"
	"mcpcloud/internal/provider"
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
	http.DefaultTransport = providerTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Host == "sts.tencentcloudapi.com" && r.Header.Get("X-TC-Action") == "GetCallerIdentity" {
			return providerTestHTTPResponse(r, `{"Response":{"AccountId":"`+caller+`"}}`), nil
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
			return providerTestHTTPResponse(r, fmt.Sprintf(`{"Response":{"TotalNum":%d,"List":[{"PolicyId":%d,"PolicyName":"ReadOnly","PolicyType":"QCS","Deactived":0,"Description":"private-description"}]}}`, total, 10+in.Page)), nil
		case action == "GetPolicy" && in.PolicyId == 11:
			return providerTestHTTPResponse(r, `{"Response":{"PolicyName":"ReadOnly","Type":2,"PolicyDocument":"{\"statement\":[{\"effect\":\"allow\",\"action\":[\"name/cos:GetBucket\"],\"resource\":[\"*\"],\"condition\":{\"string_equal\":{\"qcs:tag\":\"private-condition\"}}}]}"}}`), nil
		case action == "GetPolicyVersion" && in.PolicyId == 11 && in.VersionId == 2:
			return providerTestHTTPResponse(r, `{"Response":{"PolicyVersion":{"VersionId":2,"IsDefaultVersion":0,"Document":"{\"statement\":[{\"effect\":\"deny\",\"action\":[\"name/cos:GetBucket\"],\"resource\":[\"*\"]}]}"}}}`), nil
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
	attrs := iamTestAttrs(t, first, err)
	item := attrs["attached_policies"].([]map[string]any)[0]
	if first.NextToken == "" || item["policy_id"] != "11" || item["deactivated"] != false || first.Requests != 2 {
		t.Fatalf("unexpected CAM first page: %+v", first)
	}
	req.PageToken = first.NextToken
	second, err := a.NativeRead(ctx, req)
	attrs = iamTestAttrs(t, second, err)
	if second.NextToken != "" || attrs["attached_policies"].([]map[string]any)[0]["policy_id"] != "12" {
		t.Fatalf("unexpected CAM continuation: %+v", second)
	}
	before := calls
	req.Params["role_id"] = "5"
	if _, err := a.NativeRead(ctx, req); !hasProviderErrorCode(err, "invalid_cursor") || calls != before {
		t.Fatalf("CAM cursor crossed the role boundary: %v", err)
	}
	req.Params["role_id"], changed = role, true
	if _, err := a.NativeRead(ctx, req); !hasProviderErrorCode(err, "inventory_changed") {
		t.Fatalf("CAM accepted a changed attachment total: %v", err)
	}

	req = provider.NativeRequest{Operation: tencentCAMPolicyOperation, Params: map[string]any{"policy_id": "11"}}
	page, err := a.NativeRead(ctx, req)
	attrs = iamTestAttrs(t, page, err)
	statements := attrs["statements"].([]map[string]any)
	if attrs["policy_type"] != "QCS" || statements[0]["effect"] != "allow" ||
		fmt.Sprint(statements[0]["condition_keys"]) != "map[string_equal:[qcs:tag]]" {
		t.Fatalf("unexpected CAM policy statements: %+v", attrs)
	}
	req.Params["version_id"] = "2"
	page, err = a.NativeRead(ctx, req)
	attrs = iamTestAttrs(t, page, err)
	if attrs["version_id"] != "2" || attrs["is_default_version"] != false || attrs["statements"].([]map[string]any)[0]["effect"] != "deny" {
		t.Fatalf("unexpected CAM policy version: %+v", attrs)
	}
	caller, before = "999", calls
	if _, err := a.NativeRead(ctx, req); !hasProviderErrorCode(err, "scope_not_allowed") || calls != before+1 {
		t.Fatalf("CAM ran after an STS account mismatch: %v", err)
	}
}

func TestVolcengineIAMRoleScopesAndPolicyOwner(t *testing.T) {
	t.Setenv("VOLCENGINE_ACCESS_KEY_ID", "fixture")
	t.Setenv("VOLCENGINE_SECRET_ACCESS_KEY", "fixture")
	const account = "200000000001"
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	owner := account
	http.DefaultTransport = providerTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		params := r.URL.Query()
		if !strings.HasSuffix(r.URL.Host, ".volcengineapi.com") || r.Header.Get("Authorization") == "" {
			return nil, fmt.Errorf("unexpected Volcengine request: %s", r.URL)
		}
		switch params.Get("Action") {
		case "GetCallerIdentity":
			return providerTestHTTPResponse(r, `{"Result":{"AccountId":`+account+`}}`), nil
		case "ListAttachedRolePolicies":
			if r.Method != http.MethodGet || params.Get("RoleName") != "reader" {
				return nil, fmt.Errorf("unexpected Volcengine role attachment request: %s", r.URL)
			}
			return providerTestHTTPResponse(r, `{"Result":{"AttachedPolicyMetadata":[{"PolicyName":"read","PolicyType":"Custom","PolicyTrn":"trn:iam::`+account+`:policy/read","PolicyScope":[{"PolicyScopeType":"Global"},{"PolicyScopeType":"Project","ProjectName":"production"}],"Description":"private-description"}]}}`), nil
		case "GetPolicy":
			if r.Method != http.MethodGet || params.Get("PolicyName") != "read" || params.Get("PolicyType") != "Custom" {
				return nil, fmt.Errorf("unexpected Volcengine policy request: %s", r.URL)
			}
			return providerTestHTTPResponse(r, `{"Result":{"Policy":{"PolicyName":"read","PolicyType":"Custom","PolicyTrn":"trn:iam::`+owner+`:policy/read","AttachmentCount":"10","PolicyDocument":"{\"Statement\":[{\"Effect\":\"Deny\",\"NotAction\":[\"ecs:DescribeInstances\"],\"Resource\":[\"*\"],\"Condition\":{\"StringEquals\":{\"project:name\":\"private-condition\"}}}]}"}}}`), nil
		}
		return nil, fmt.Errorf("unexpected Volcengine IAM action: %s", r.URL)
	})
	a := &volcengineAdapter{name: "volc-test", profile: config.Profile{
		Credential: config.Credential{Source: "env"}, Scopes: config.Scopes{Accounts: []string{account}}, Services: []string{"iam"},
	}}
	ctx := context.Background()
	req := provider.NativeRequest{Operation: volcengineIAMRolePoliciesOperation, Params: map[string]any{"role_name": "reader"}}
	page, err := a.NativeRead(ctx, req)
	attrs := iamTestAttrs(t, page, err)
	scopes := attrs["attached_policies"].([]map[string]any)[0]["assignment_scopes"].([]map[string]string)
	if len(scopes) != 2 || scopes[0]["scope_type"] != "Global" || scopes[1]["scope_type"] != "Project" || scopes[1]["project_name"] != "production" {
		t.Fatalf("Volcengine assignment scopes were lost: %+v", attrs)
	}
	req = provider.NativeRequest{Operation: volcengineIAMPolicyOperation, Params: map[string]any{"policy_name": "read", "policy_type": "Custom"}}
	page, err = a.NativeRead(ctx, req)
	attrs = iamTestAttrs(t, page, err)
	statement := attrs["statements"].([]map[string]any)[0]
	if statement["effect"] != "deny" || statement["actions_excluded"] != true {
		t.Fatalf("Volcengine lost the policy exclusion: %+v", statement)
	}
	owner = "200000000099"
	if page, err := a.NativeRead(ctx, req); !hasProviderErrorCode(err, "invalid_provider_response") || len(page.Rows) != 0 {
		t.Fatalf("Volcengine returned a different account's policy: %+v %v", page, err)
	}
}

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
	http.DefaultTransport = providerTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || !strings.Contains(r.Header.Get("Authorization"), "Access=fixture") {
			return nil, fmt.Errorf("unexpected Huawei IAM request: %s %s", r.Method, r.URL)
		}
		switch r.URL.Host + r.URL.Path {
		case "sts.cn-north-4.myhuaweicloud.com/v5/caller-identity":
			return providerTestHTTPResponse(r, `{"account_id":"`+account+`","principal_id":"private-principal"}`), nil
		case "iam.myhuaweicloud.com/v5/policies/policy-x":
			return providerTestHTTPResponse(r, `{"policy":{"policy_id":"policy-x","policy_type":"custom","policy_name":"reader","urn":"iam::`+owner+`:policy:reader","default_version_id":"v3","description":"private-description"}}`), nil
		case "iam.myhuaweicloud.com/v5/policies/policy-x/versions/v3":
			versionReads++
			if mode == "deny" {
				response := providerTestHTTPResponse(r, `{"error_msg":"private-condition"}`)
				response.StatusCode = http.StatusForbidden
				return response, nil
			}
			return providerTestHTTPResponse(r, `{"policy_version":{"version_id":"v3","is_default":true,"document":"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"vpc:subnets:list\"]}]}"}}`), nil
		case "iam.myhuaweicloud.com/v5/authorization-schemas/services/vpc":
			return providerTestHTTPResponse(r, `{"version":"v1","actions":[{"name":"vpc:subnets:get","access_level":"read","permission_only":false,"resources":[{"urn_template":"vpc:<region>:<account>:subnet:<id>","required":true,"condition_keys":["g:ResourceTag"]}],"description":{"en_US":"private-description"}}],"resources":[{"type_name":"subnet","urn_template":"vpc:<region>:<account>:subnet:<id>"}],"conditions":[{"key":"g:ResourceTag","value_type":"string","multi_valued":true}],"operations":[{"operation_id":"ShowSubnet","operation_action":"vpc:subnets:get","dependent_actions":["vpc:vpcs:get"]}]}`), nil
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
	attrs := iamTestAttrs(t, page, err)
	statement := attrs["statements"].([]map[string]any)[0]
	if page.Requests != 3 || attrs["version_id"] != "v3" || attrs["is_default_version"] != true || statement["resources"] != nil {
		t.Fatalf("unexpected Huawei policy, version selection or optional resource selector: %+v", attrs)
	}
	mode = "deny"
	page, err = a.NativeRead(ctx, req)
	attrs = iamTestAttrs(t, page, err)
	if page.Incomplete == nil || page.Incomplete.Code != "permission_denied" || attrs["statements"] != nil ||
		attrs["evidence"].(map[string]any)["statements"] != "permission_denied" {
		t.Fatalf("Huawei denied version read did not preserve metadata: %+v", page)
	}
	owner, versionReads = "other-account", 0
	if _, err := a.NativeRead(ctx, req); !hasProviderErrorCode(err, "invalid_provider_response") || versionReads != 0 {
		t.Fatalf("Huawei loaded the version of an out-of-scope policy: %v", err)
	}
	req = provider.NativeRequest{Operation: huaweiIAMAuthorizationSchemaOperation, Params: map[string]any{"service_code": "vpc"}}
	page, err = a.NativeRead(ctx, req)
	attrs = iamTestAttrs(t, page, err)
	if page.Requests != 2 || attrs["actions"].([]map[string]any)[0]["name"] != "vpc:subnets:get" ||
		attrs["condition_keys"].([]map[string]any)[0]["multi_valued"] != true || attrs["operations"] == nil || attrs["resource_types"] == nil {
		t.Fatalf("unexpected Huawei authorization catalog: %+v", attrs)
	}
}

func iamTestAttrs(t *testing.T, page provider.Page, err error) map[string]any {
	t.Helper()
	if err != nil || len(page.Rows) != 1 {
		t.Fatalf("unexpected IAM read: %+v %v", page, err)
	}
	encoded, _ := json.Marshal(page.Rows)
	if strings.Contains(string(encoded), "private-") {
		t.Fatalf("unfiltered IAM response: %s", encoded)
	}
	attrs := page.Rows[0]["attributes"].(map[string]any)
	if attrs["evidence"].(map[string]any)["effective_access"] != "not_collected" {
		t.Fatalf("unexpected effective permission evidence: %+v", attrs)
	}
	return attrs
}
