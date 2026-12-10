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

func TestAlibabaRAMReadsAttachmentsAndExactPolicyVersion(t *testing.T) {
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_ID", "fixture")
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "fixture")
	const account = "123456789012"
	caller := account
	policyReads := 0
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if err := r.ParseForm(); err != nil {
			return nil, err
		}
		switch r.URL.Hostname() + "/" + r.Form.Get("Action") {
		case "sts.cn-hangzhou.aliyuncs.com/GetCallerIdentity":
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"AccountId":%q}`, caller)), nil
		case "ram.aliyuncs.com/ListPoliciesForRole":
			if r.Form.Get("RoleName") != "audit-reader" {
				return nil, fmt.Errorf("unexpected RAM role name")
			}
			return shared.ProviderTestHTTPResponse(r, `{"Policies":{"Policy":[{"PolicyName":"guard","PolicyType":"Custom","DefaultVersion":"v2","Description":"private-description"}]}}`), nil
		case "ram.aliyuncs.com/GetPolicyVersion":
			policyReads++
			if r.Form.Get("PolicyName") != "guard" || r.Form.Get("PolicyType") != "Custom" || r.Form.Get("VersionId") != "v2" {
				return nil, fmt.Errorf("unexpected RAM policy version request")
			}
			const policy = `{"Statement":[{"Effect":"Deny","Action":["oss:GetObject"],"Resource":"acs:oss:*:*:sensitive-bucket/*","Condition":{"IpAddress":{"acs:SourceIp":["private-condition"]}}}]}`
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"PolicyVersion":{"VersionId":"v2","IsDefaultVersion":true,"PolicyDocument":%q}}`, policy)), nil
		default:
			return nil, fmt.Errorf("unexpected RAM request to %s", r.URL.Hostname())
		}
	})
	cfg := config.Default()
	cfg.Profiles = map[string]config.Profile{"ram-audit": {
		Provider: model.ProviderAlibaba, Credential: config.Credential{Source: "env"}, Services: []string{"iam"},
		Scopes: config.Scopes{Accounts: []string{account}}, Regions: []string{"cn-shanghai", "cn-hangzhou"},
	}}
	registry, err := provider.FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	runner := engine.New(registry, cfg.Limits)
	page, err := runner.NativeRead(context.Background(), "ram-audit", provider.NativeRequest{
		Operation: alibabaRolePoliciesOperation, Params: map[string]any{"role_name": "audit-reader"},
	})
	if err != nil || len(page.Rows) != 1 || page.Requests != 2 {
		t.Fatalf("unexpected RAM attachments: %+v %v", page, err)
	}
	attachments := page.Rows[0]["attributes"].(map[string]any)["attached_policies"].([]map[string]string)
	if len(attachments) != 1 || attachments[0]["version_id"] != "v2" || strings.Contains(fmt.Sprint(page.Rows), "private-description") {
		t.Fatalf("unexpected attachment evidence: %+v", attachments)
	}
	policyRequest := provider.NativeRequest{Operation: alibabaPolicyVersionOperation, Params: map[string]any{
		"policy_name": attachments[0]["policy_name"], "policy_type": attachments[0]["policy_type"], "version_id": attachments[0]["version_id"],
	}}
	page, err = runner.NativeRead(context.Background(), "ram-audit", policyRequest)
	if err != nil || len(page.Rows) != 1 || page.Requests != 2 {
		t.Fatalf("unexpected RAM version: %+v %v", page, err)
	}
	attrs := page.Rows[0]["attributes"].(map[string]any)
	statements := attrs["statements"].([]map[string]any)
	encoded, _ := json.Marshal(attrs)
	if len(statements) != 1 || statements[0]["effect"] != "deny" || attrs["is_default_version"] != true ||
		attrs["evidence"].(map[string]any)["effective_access"] != "not_collected" ||
		!strings.Contains(string(encoded), "acs:SourceIp") || strings.Contains(string(encoded), "private-condition") {
		t.Fatalf("wrong normalized RAM policy evidence: %s", encoded)
	}
	caller = "987654321098"
	_, err = runner.NativeRead(context.Background(), "ram-audit", policyRequest)
	if !shared.HasProviderErrorCode(err, "scope_not_allowed") || policyReads != 1 {
		t.Fatalf("RAM read continued after account mismatch: %v", err)
	}
}
