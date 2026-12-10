package volcengine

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

func TestVolcengineIAMRoleScopesAndPolicyOwner(t *testing.T) {
	t.Setenv("VOLCENGINE_ACCESS_KEY_ID", "fixture")
	t.Setenv("VOLCENGINE_SECRET_ACCESS_KEY", "fixture")
	const account = "200000000001"
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	owner := account
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		params := r.URL.Query()
		if !strings.HasSuffix(r.URL.Host, ".volcengineapi.com") || r.Header.Get("Authorization") == "" {
			return nil, fmt.Errorf("unexpected Volcengine request: %s", r.URL)
		}
		switch params.Get("Action") {
		case "GetCallerIdentity":
			return shared.ProviderTestHTTPResponse(r, `{"Result":{"AccountId":`+account+`}}`), nil
		case "ListAttachedRolePolicies":
			if r.Method != http.MethodGet || params.Get("RoleName") != "reader" {
				return nil, fmt.Errorf("unexpected Volcengine role attachment request: %s", r.URL)
			}
			return shared.ProviderTestHTTPResponse(r, `{"Result":{"AttachedPolicyMetadata":[{"PolicyName":"read","PolicyType":"Custom","PolicyTrn":"trn:iam::`+account+`:policy/read","PolicyScope":[{"PolicyScopeType":"Global"},{"PolicyScopeType":"Project","ProjectName":"production"}],"Description":"private-description"}]}}`), nil
		case "GetPolicy":
			if r.Method != http.MethodGet || params.Get("PolicyName") != "read" || params.Get("PolicyType") != "Custom" {
				return nil, fmt.Errorf("unexpected Volcengine policy request: %s", r.URL)
			}
			return shared.ProviderTestHTTPResponse(r, `{"Result":{"Policy":{"PolicyName":"read","PolicyType":"Custom","PolicyTrn":"trn:iam::`+owner+`:policy/read","AttachmentCount":"10","PolicyDocument":"{\"Statement\":[{\"Effect\":\"Deny\",\"NotAction\":[\"ecs:DescribeInstances\"],\"Resource\":[\"*\"],\"Condition\":{\"StringEquals\":{\"project:name\":\"private-condition\"}}}]}"}}}`), nil
		}
		return nil, fmt.Errorf("unexpected Volcengine IAM action: %s", r.URL)
	})
	a := &volcengineAdapter{name: "volc-test", profile: config.Profile{
		Credential: config.Credential{Source: "env"}, Scopes: config.Scopes{Accounts: []string{account}}, Services: []string{"iam"},
	}}
	ctx := context.Background()
	req := provider.NativeRequest{Operation: volcengineIAMRolePoliciesOperation, Params: map[string]any{"role_name": "reader"}}
	page, err := a.NativeRead(ctx, req)
	attrs := shared.IAMTestAttrs(t, page, err)
	scopes := attrs["attached_policies"].([]map[string]any)[0]["assignment_scopes"].([]map[string]string)
	if len(scopes) != 2 || scopes[0]["scope_type"] != "Global" || scopes[1]["scope_type"] != "Project" || scopes[1]["project_name"] != "production" {
		t.Fatalf("Volcengine assignment scopes were lost: %+v", attrs)
	}
	req = provider.NativeRequest{Operation: volcengineIAMPolicyOperation, Params: map[string]any{"policy_name": "read", "policy_type": "Custom"}}
	page, err = a.NativeRead(ctx, req)
	attrs = shared.IAMTestAttrs(t, page, err)
	statement := attrs["statements"].([]map[string]any)[0]
	if statement["effect"] != "deny" || statement["actions_excluded"] != true {
		t.Fatalf("Volcengine lost the policy exclusion: %+v", statement)
	}
	owner = "200000000099"
	if page, err := a.NativeRead(ctx, req); !shared.HasProviderErrorCode(err, "invalid_provider_response") || len(page.Rows) != 0 {
		t.Fatalf("Volcengine returned a different account's policy: %+v %v", page, err)
	}
}
