package tencent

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

func TestTKEControlPlanePosturePreservesIndependentEvidence(t *testing.T) {
	t.Setenv("TENCENTCLOUD_SECRET_ID", "fixture")
	t.Setenv("TENCENTCLOUD_SECRET_KEY", "fixture")
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	denied := false
	var audit, encryption, phase, keyRegion, owner string
	const key = "12345678-1234-1234-1234-123456789012"
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		action := r.Header.Get("X-TC-Action")
		if action == "SearchResources" && r.URL.Host == "cloudrc.tencentcloudapi.com" {
			return shared.ProviderTestHTTPResponse(r, `{"Response":{"Resources":[{"ResourceId":"cls-demo","ResourceType":"qcs::tke::cluster","RegionCode":"ap-singapore","Uin":123456789}]}}`), nil
		}
		if action == "GetCallerIdentity" && r.URL.Host == "sts.tencentcloudapi.com" {
			return shared.ProviderTestHTTPResponse(r, `{"Response":{"AccountId":"123456789"}}`), nil
		}
		if action == "DescribeKey" && r.URL.Host == "kms.tencentcloudapi.com" {
			var body struct{ KeyId string }
			if r.Header.Get("Authorization") == "" || r.Header.Get("X-TC-Region") != keyRegion || json.NewDecoder(r.Body).Decode(&body) != nil || body.KeyId != key {
				return nil, fmt.Errorf("wrong bound KMS key")
			}
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"Response":{"KeyMetadata":{"KeyId":%q,"Owner":%q}}}`, key, owner)), nil
		}
		var input struct {
			AddonName   string
			ClusterId   string
			ClusterIds  []string
			ClusterType string
			IsExtranet  *bool
		}
		if r.Method != http.MethodPost || r.Header.Get("Authorization") == "" || r.URL.Host != "tke.tencentcloudapi.com" || json.NewDecoder(r.Body).Decode(&input) != nil {
			return nil, fmt.Errorf("unexpected TKE %s request", action)
		}
		if action == "DescribeLogSwitches" {
			if len(input.ClusterIds) != 1 || input.ClusterIds[0] != "cls-demo" || input.ClusterType != "tke" {
				return nil, fmt.Errorf("TKE audit request did not target the exact cluster")
			}
			return shared.ProviderTestHTTPResponse(r, audit), nil
		}
		if input.ClusterId != "cls-demo" {
			return nil, fmt.Errorf("TKE %s request did not target the exact cluster", action)
		}
		switch action {
		case "DescribeClusterEndpointStatus":
			if input.IsExtranet == nil {
				return nil, fmt.Errorf("endpoint read omitted its explicit scope")
			}
			if *input.IsExtranet {
				return shared.ProviderTestHTTPResponse(r, `{"Response":{"Status":"Created"}}`), nil
			}
			return shared.ProviderTestHTTPResponse(r, `{"Response":{"Status":"NotFound"}}`), nil
		case "DescribeClusterEndpoints":
			if denied {
				return shared.ProviderTestHTTPResponse(r, `{"Response":{"Error":{"Code":"UnauthorizedOperation.CamNoAuth","Message":"private-diagnostic"}}}`), nil
			}
			return shared.ProviderTestHTTPResponse(r, `{"Response":{"ClusterExternalACL":["192.0.2.5","2001:db8::1/64"],"SecurityGroup":"sg-demo","CertificationAuthority":"private-ca"}}`), nil
		case "DescribeAddon", "DescribeAddonValues":
			if input.AddonName != "tke-kms-plugin" {
				return nil, fmt.Errorf("incorrect addon scope")
			}
			if action == "DescribeAddon" {
				return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"Response":{"Addons":[{"AddonName":"tke-kms-plugin","Phase":%q}]}}`, phase)), nil
			}
			v := fmt.Sprintf(`{"keyId":%q,"region":%q,"resource":"secrets","note":"private-config","global":{"cluster":{"id":"cls-demo","uin":123456789,"longregion":"ap-singapore"}}}`, key, keyRegion)
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"Response":{"Values":%q,"DefaultValues":"private-default"}}`, v)), nil
		case "DescribeEncryptionStatus":
			return shared.ProviderTestHTTPResponse(r, encryption), nil
		default:
			return nil, fmt.Errorf("unexpected TKE action %s", action)
		}
	})
	adapter := &tencentAdapter{name: "test", profile: config.Profile{Credential: config.Credential{Source: "env"}, Regions: []string{"ap-singapore", "ap-guangzhou"}, Scopes: config.Scopes{Accounts: []string{"123456789"}}}}
	request := provider.NativeRequest{Operation: provider.TencentTKEEndpointStatusOperation, Region: "ap-singapore", Params: map[string]any{"cluster_id": "cls-demo"}}
	const enabledAudit = `{"Response":{"SwitchSet":[{"ClusterId":"cls-demo","Audit":{"Enable":true,"Status":"opened","LogsetId":"logs-audit","TopicId":"topic-audit","TopicRegion":"ap-guangzhou"},"MasterLog":{"TopicId":"private-unrelated"}}]}}`
	const openedEncryption = `{"Response":{"Status":"Opened","ErrorMsg":" "}}`
	for _, test := range []struct {
		name, audit, encryption, issue string
		aclDenied                      bool
		budget, calls                  int
		wantAudit, wantKMS             any
	}{
		{name: "complete", audit: enabledAudit, encryption: openedEncryption, calls: 9, wantAudit: true, wantKMS: true},
		{name: "ACL denied", audit: enabledAudit, encryption: openedEncryption, aclDenied: true, issue: "permission_denied", calls: 9, wantAudit: true, wantKMS: true},
		{name: "explicit disabled and in progress", audit: `{"Response":{"SwitchSet":[{"ClusterId":"cls-demo","Audit":{"Enable":false,"Status":"closed"},"Log":{"Enable":true}}]}}`, encryption: `{"Response":{"Status":"Opening"}}`, calls: 6, wantAudit: false},
		{name: "audit denied", audit: `{"Response":{"Error":{"Code":"UnauthorizedOperation.CamNoAuth","Message":"private-audit-error"}}}`, encryption: openedEncryption, issue: "permission_denied", calls: 9, wantKMS: true},
		{name: "foreign audit row", audit: `{"Response":{"SwitchSet":[{"ClusterId":"cls-foreign","Audit":{"Enable":true}}]}}`, encryption: openedEncryption, issue: "invalid_provider_response", calls: 9, wantKMS: true},
		{name: "inactive KMS", audit: enabledAudit, encryption: `{"Response":{"Status":"Closed"}}`, calls: 6, wantAudit: true, wantKMS: false},
		{name: "upgrading", audit: enabledAudit, encryption: openedEncryption, calls: 7, wantAudit: true, wantKMS: true},
		{name: "foreign key region", audit: enabledAudit, encryption: openedEncryption, calls: 8, wantAudit: true, wantKMS: true, issue: "scope_not_allowed"},
		{name: "budget retains endpoint data", budget: 4, calls: 4, issue: "query_budget_exceeded"},
	} {
		t.Run(test.name, func(t *testing.T) {
			denied, audit, encryption = test.aclDenied, test.audit, test.encryption
			phase, keyRegion, owner = "Succeeded", "ap-guangzhou", "user"
			if test.name == "upgrading" {
				phase = "Upgrading"
			}
			if test.name == "foreign key region" {
				keyRegion = "ap-tokyo"
			}
			if test.name == "ACL denied" {
				owner = "TKE"
			}
			request.RequestBudget = test.budget
			page, err := adapter.NativeRead(context.Background(), request)
			if err != nil || len(page.Rows) != 1 || page.Requests != test.calls || (page.Incomplete == nil) != (test.issue == "") ||
				(test.issue != "" && page.Incomplete.Code != test.issue) {
				t.Fatalf("unexpected TKE result: %+v, %v", page, err)
			}
			attrs := page.Rows[0]["attributes"].(map[string]any)
			posture := attrs["posture"].(map[string]any)
			if posture["public_endpoint_enabled"] != true || posture["private_endpoint_enabled"] != false || strings.Contains(fmt.Sprint(attrs), "private-") {
				t.Fatalf("incorrect TKE endpoint evidence: %+v", attrs)
			}
			if denied {
				if posture["authorized_source_cidrs"] != nil {
					t.Fatalf("TKE ACL permission failure was not scoped: %+v", page)
				}
			} else if fmt.Sprint(posture["authorized_source_cidrs"]) != "[192.0.2.5/32 2001:db8::/64]" {
				t.Fatalf("incorrect TKE source ACL evidence: %+v", page)
			}
			evidence := attrs["evidence"].(map[string]any)
			if posture["audit_enabled"] != test.wantAudit || posture["secrets_kms_encryption_enabled"] != test.wantKMS || evidence["delivery_status"] != "not_collected" {
				t.Fatalf("incorrect TKE control plane evidence: %+v", attrs)
			}
			var manager any
			if test.calls == 9 {
				manager = "customer"
				if owner == "TKE" {
					manager = "platform"
				}
			}
			if posture["secrets_encryption_key_manager"] != manager || (test.name == "inactive KMS" && evidence["secrets_encryption_key_manager"] != "not_applicable") || strings.Contains(fmt.Sprint(posture), key) {
				t.Fatalf("incorrect TKE key ownership: %+v", attrs)
			}
			if test.audit == enabledAudit {
				related := attrs["related"].(map[string]any)
				if fmt.Sprint(related["audit_log_topic_ids"]) != "[topic-audit]" || fmt.Sprint(related["audit_logset_ids"]) != "[logs-audit]" || posture["audit_log_topic_region"] != "ap-guangzhou" {
					t.Fatalf("TKE audit destination was not preserved: %+v", attrs)
				}
			}
		})
	}

	denied, audit, encryption = true, enabledAudit, openedEncryption
	cfg := config.Default()
	profile := adapter.profile
	profile.Provider, profile.Regions = model.ProviderTencent, []string{"ap-singapore"}
	phase, keyRegion, owner = "Succeeded", "ap-singapore", "user"
	cfg.Profiles = map[string]config.Profile{"fixture": profile}
	registry, err := provider.FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	queryEngine := engine.New(registry, cfg.Limits)
	query, err := queryEngine.Parse(`resources | scope profile in ("fixture") | include posture | where attributes.posture.audit_enabled == true | fields id, attributes.posture.secrets_encryption_key_manager, attributes.posture.secrets_kms_encryption_enabled, attributes.related.audit_log_topic_ids, attributes.evidence.posture.authorized_source_cidrs`)
	if err != nil {
		t.Fatal(err)
	}
	result, err := queryEngine.QueryAll(context.Background(), query)
	if err != nil || result.Status != "partial" || len(result.Rows) != 1 || len(result.Errors) != 1 || result.Errors[0].Code != "permission_denied" {
		t.Fatalf("TKE DSL did not retain independently collected evidence: %+v %v", result, err)
	}
	row := result.Rows[0]
	if row["id"] != "cls-demo" || row["attributes.posture.secrets_encryption_key_manager"] != "customer" || row["attributes.posture.secrets_kms_encryption_enabled"] != true ||
		fmt.Sprint(row["attributes.related.audit_log_topic_ids"]) != "[topic-audit]" || row["attributes.evidence.posture.authorized_source_cidrs"] != "permission_denied" {
		t.Fatalf("TKE DSL projected incorrect audit or failure evidence: %+v", row)
	}
}
