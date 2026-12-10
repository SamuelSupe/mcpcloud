package gcp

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
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestGCPSecurityEvidenceStaysWithinVerifiedScopes(t *testing.T) {
	path := t.TempDir() + "/credentials.json"
	if err := os.WriteFile(path, []byte(`{"type":"authorized_user","client_id":"test","client_secret":"test","refresh_token":"test"}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MCP_GCP_SECURITY_CREDENTIALS", path)
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	parent := "organizations/456"
	var organizationReads, securityReads atomic.Int32
	const role = "projects/project-a/roles/securityReader"
	const predefinedRole = "roles/storage.objectViewer"
	const connectivityTest = "projects/project-a/locations/global/connectivityTests/test-fixture"
	const computeResource = "//compute.googleapis.com/projects/project-a/zones/us-central1-a/instances/owned-vm"
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "oauth2.googleapis.com" {
			return shared.ProviderTestHTTPResponse(r, `{"access_token":"test","token_type":"Bearer","expires_in":3600}`), nil
		}
		securityReads.Add(1)
		switch r.Method + " " + r.URL.Host + r.URL.Path {
		case "GET cloudresourcemanager.googleapis.com/v1/projects/project-a":
			return shared.ProviderTestHTTPResponse(r, `{"projectNumber":"123","projectId":"project-a","parent":{"type":"folder","id":"234"}}`), nil
		case "GET cloudresourcemanager.googleapis.com/v3/folders/234":
			return shared.ProviderTestHTTPResponse(r, `{"name":"folders/234","parent":"folders/345"}`), nil
		case "GET cloudresourcemanager.googleapis.com/v3/folders/345":
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"name":"folders/345","parent":%q}`, parent)), nil
		case "POST cloudresourcemanager.googleapis.com/v3/projects/123:getIamPolicy":
			return shared.ProviderTestHTTPResponse(r, `{"auditConfigs":[{"service":"storage.googleapis.com","auditLogConfigs":[{"logType":"DATA_READ","exemptedMembers":["serviceAccount:private-a"]}]},{"service":"k8s.io","auditLogConfigs":[{"logType":"ADMIN_READ"}]},{"service":"compute.googleapis.com","auditLogConfigs":[{"logType":"ADMIN_READ"}]}]}`), nil
		case "POST cloudresourcemanager.googleapis.com/v3/folders/234:getIamPolicy":
			return shared.ProviderTestHTTPResponse(r, `{"auditConfigs":[{"service":"storage.googleapis.com","auditLogConfigs":[{"logType":"DATA_READ","exemptedMembers":["serviceAccount:private-b","serviceAccount:private-a"]}]}]}`), nil
		case "POST cloudresourcemanager.googleapis.com/v3/folders/345:getIamPolicy":
			return shared.ProviderTestHTTPResponse(r, `{}`), nil
		case "POST cloudresourcemanager.googleapis.com/v3/organizations/456:getIamPolicy":
			organizationReads.Add(1)
			return shared.ProviderTestHTTPResponse(r, `{"auditConfigs":[{"service":"allServices","auditLogConfigs":[{"logType":"DATA_READ","exemptedMembers":["serviceAccount:private-b"]},{"logType":"DATA_WRITE"}]}]}`), nil
		case "GET iam.googleapis.com/v1/" + role:
			return shared.ProviderTestHTTPResponse(r, `{"name":"`+role+`","stage":"GA","includedPermissions":["storage.buckets.get"],"description":"private-description"}`), nil
		case "GET iam.googleapis.com/v1/" + predefinedRole:
			return shared.ProviderTestHTTPResponse(r, `{"name":"`+predefinedRole+`","includedPermissions":["storage.objects.get","storage.objects.list"],"stage":"GA"}`), nil
		case "POST iam.googleapis.com/v1/permissions:queryTestablePermissions":
			var body struct {
				FullResourceName, PageToken string
				PageSize                    int
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.FullResourceName != computeResource || body.PageSize != 1 {
				return nil, fmt.Errorf("unexpected permission catalog target or page size")
			}
			switch body.PageToken {
			case "":
				return shared.ProviderTestHTTPResponse(r, `{"permissions":[{"name":"compute.instances.get","stage":"GA","customRolesSupportLevel":"SUPPORTED","apiDisabled":false}],"nextPageToken":"second"}`), nil
			case "second":
				return shared.ProviderTestHTTPResponse(r, `{"permissions":[{"name":"compute.instances.osLogin","apiDisabled":true,"description":"private-description"}]}`), nil
			}
			return nil, fmt.Errorf("unexpected permission catalog token")
		case "POST policytroubleshooter.googleapis.com/v3/iam:troubleshoot":
			var body struct {
				AccessTuple struct {
					Principal, FullResourceName, Permission string
					ConditionContext                        struct{ Request struct{ ReceiveTime string } }
				}
			}
			err := json.NewDecoder(r.Body).Decode(&body)
			tuple := body.AccessTuple
			projectCheck := tuple.FullResourceName == "//cloudresourcemanager.googleapis.com/projects/project-a" && tuple.Permission == "compute.instances.create"
			resourceCheck := tuple.FullResourceName == computeResource && tuple.Permission == "compute.instances.get"
			if err != nil || tuple.Principal != "reader@example.com" || (!projectCheck && !resourceCheck) {
				return nil, fmt.Errorf("unexpected IAM check request: %+v", body)
			}
			decision := "UNKNOWN_CONDITIONAL"
			if tuple.ConditionContext.Request.ReceiveTime == "2026-11-10T00:00:00Z" {
				decision = "CANNOT_ACCESS"
				if resourceCheck {
					decision = "CAN_ACCESS"
				}
			}
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"overallAccessState":%q,"accessTuple":{"principal":%q,"fullResourceName":%q,"permission":%q},"allowPolicyExplanation":{"explainedPolicies":[{"fullResourceName":%q},{"fullResourceName":"//cloudresourcemanager.googleapis.com/projects/private-project"},{"fullResourceName":"//cloudresourcemanager.googleapis.com/folders/234"},{}]},"denyPolicyExplanation":{"explainedResources":[{"fullResourceName":"//cloudresourcemanager.googleapis.com/organizations/456","explainedPolicies":[{"name":"private-policy"}]}]}}`, decision, tuple.Principal, tuple.FullResourceName, tuple.Permission, tuple.FullResourceName)), nil
		case "GET networkmanagement.googleapis.com/v1/" + connectivityTest:
			return shared.ProviderTestHTTPResponse(r, `{"name":"`+connectivityTest+`","reachabilityDetails":{"result":"REACHABLE","verifyTime":"2026-11-10T00:00:00Z"},"probingDetails":{"result":"UNREACHABLE","verifyTime":"2026-11-10T00:01:00Z"},"description":"private-description"}`), nil
		default:
			t.Errorf("out-of-scope GCP request %s %s", r.Method, r.URL)
			return nil, fmt.Errorf("unexpected GCP security request")
		}
	})
	cfg := config.Default()
	cfg.Profiles = map[string]config.Profile{"security": {
		Provider: model.ProviderGCP, Credential: config.Credential{Source: "env", Env: map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": "MCP_GCP_SECURITY_CREDENTIALS"}},
		Scopes: config.Scopes{Projects: []string{"project-a"}, Organizations: []string{"456"}}, Regions: []string{"us-central1"}, Options: map[string]string{"asset_scope": "folders/234", "audit_folder_ids": "345"},
		Services: []string{"iam", "logging", "network"},
	}}
	registry, err := provider.FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	executor := engine.New(registry, cfg.Limits)
	query, err := executor.Parse(`audit_posture | sort id asc`)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := executor.QueryAll(context.Background(), query)
	if err != nil || batch.Status != "ok" || len(batch.Rows) != 3 || batch.Rows[0]["id"] != "folders/234" ||
		batch.Rows[1]["id"] != "organizations/456" || batch.Rows[2]["id"] != "projects/project-a" ||
		batch.Rows[2]["attributes"].(map[string]any)["evidence"].(map[string]any)["inherited_configuration"] != "not_collected" {
		t.Fatalf("unexpected audit posture targets: %+v %v", batch, err)
	}
	request := provider.NativeRequest{Operation: shared.GcpEffectiveAuditOperation, Params: map[string]any{"project_id": "project-a", "service": "storage.googleapis.com"}}
	page, err := executor.NativeRead(context.Background(), "security", request)
	if err != nil || page.Incomplete != nil || len(page.Rows) != 1 || page.Requests != 7 {
		t.Fatalf("unexpected effective audit result: %+v, %v", page, err)
	}
	posture := page.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)
	logs, _ := posture["effective_audit_log_types"].([]map[string]any)
	if len(logs) != 2 || logs[0]["log_type"] != "DATA_READ" || logs[0]["exempted_principal_count"] != 2 || logs[1]["log_type"] != "DATA_WRITE" || strings.Contains(fmt.Sprint(page.Rows), "private-") {
		t.Fatalf("incorrect audit log union: %+v", page.Rows)
	}
	parent = "organizations/999"
	page, err = executor.NativeRead(context.Background(), "security", request)
	if err != nil || page.Incomplete == nil || page.Incomplete.Code != "scope_not_allowed" || len(page.Rows) != 1 || organizationReads.Load() != 2 {
		t.Fatalf("audit query crossed the explicit profile boundary: %+v, %v", page, err)
	}
	posture = page.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)
	if posture["effective_audit_log_types"] != nil || posture["observed_audit_log_types"] == nil {
		t.Fatalf("incomplete hierarchy was reported as effective: %+v", posture)
	}
	parent = "organizations/456"
	kube, err := executor.NativeRead(context.Background(), "security", provider.NativeRequest{Operation: shared.GcpEffectiveAuditOperation, Params: map[string]any{"project_id": "project-a", "service": "k8s.io"}})
	if err != nil || kube.Incomplete != nil || len(kube.Rows) != 1 {
		t.Fatalf("GKE audit policies: %+v %v", kube, err)
	}
	kubeTypes := kube.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)["effective_audit_log_types"].([]map[string]any)
	if len(kubeTypes) != 3 || kubeTypes[0]["log_type"] != "ADMIN_READ" || kubeTypes[1]["exempted_principal_count"] != 1 {
		t.Fatalf("incorrect Kubernetes audit policy inheritance: %v", kubeTypes)
	}
	page, err = executor.NativeRead(context.Background(), "security", provider.NativeRequest{Operation: gcpCustomRoleOperation, Params: map[string]any{"role_name": role}})
	if err != nil || len(page.Rows) != 1 || fmt.Sprint(page.Rows[0]["attributes"].(map[string]any)["included_permissions"]) != "[storage.buckets.get]" || strings.Contains(fmt.Sprint(page.Rows), "private-") {
		t.Fatalf("unexpected custom role evidence: %+v, %v", page, err)
	}
	catalog := provider.NativeRequest{Operation: gcpPermissionCatalogOperation, Limit: 1, Params: map[string]any{"full_resource_name": computeResource}}
	first, err := executor.NativeRead(context.Background(), "security", catalog)
	if err != nil || len(first.Rows) != 1 || first.NextToken == "" || first.Rows[0]["resource_id"] != computeResource ||
		first.Rows[0]["attributes"].(map[string]any)["api_disabled"] != false {
		t.Fatalf("invalid permission catalog first page: %+v %v", first, err)
	}
	catalog.PageToken = first.NextToken
	second, err := executor.NativeRead(context.Background(), "security", catalog)
	if err != nil || len(second.Rows) != 1 || second.NextToken != "" || second.Rows[0]["attributes"].(map[string]any)["permission"] != "compute.instances.osLogin" ||
		strings.Contains(fmt.Sprint(second.Rows), "private-description") {
		t.Fatalf("invalid permission catalog continuation: %+v %v", second, err)
	}
	for _, target := range []struct{ resource, code string }{
		{"//cloudresourcemanager.googleapis.com/projects/project-a", "invalid_cursor"},
		{strings.Replace(computeResource, "project-a", "project-b", 1), "scope_not_allowed"},
		{strings.Replace(computeResource, "us-central1-a", "us-east1-b", 1), "scope_not_allowed"},
	} {
		catalog.Params["full_resource_name"] = target.resource
		before := securityReads.Load()
		if _, err := executor.NativeRead(context.Background(), "security", catalog); !shared.HasProviderErrorCode(err, target.code) || before != securityReads.Load() {
			t.Fatalf("permission catalog reached invalid target %s: %v", target.resource, err)
		}
	}
	predefined := provider.NativeRequest{Operation: provider.GCPPredefinedRoleOperation, Params: map[string]any{"role_name": predefinedRole}}
	page, err = executor.NativeRead(context.Background(), "security", predefined)
	if err != nil || len(page.Rows) != 1 || fmt.Sprint(page.Rows[0]["attributes"].(map[string]any)["included_permissions"]) != "[storage.objects.get storage.objects.list]" {
		t.Fatalf("unexpected predefined role evidence: %+v, %v", page, err)
	}
	evaluate := provider.NativeRequest{Operation: gcpProjectPermissionOperation, Params: map[string]any{"project_id": "project-a", "principal_email": "reader@example.com", "permission": "compute.instances.create"}}
	for _, test := range []struct{ at, decision, evidence string }{
		{"", "unknown", "missing_condition_context"},
		{"2026-11-10T08:00:00+08:00", "denies", "collected"},
	} {
		if test.at != "" {
			evaluate.Params["request_time"] = test.at
		}
		page, err := executor.NativeRead(context.Background(), "security", evaluate)
		if err != nil || len(page.Rows) != 1 || strings.Contains(fmt.Sprint(page.Rows), "private-policy") {
			t.Fatalf("unexpected scoped IAM check: %+v %v", page, err)
		}
		attrs := page.Rows[0]["attributes"].(map[string]any)
		evidence := attrs["evidence"].(map[string]any)
		if attrs["policy_decision"] != test.decision || evidence["allow_deny_policies"] != test.evidence || evidence["effective_access"] != "not_collected" {
			t.Fatalf("IAM policy result was not scoped to observed evidence: %+v", attrs)
		}
	}
	evaluate.Params["project_id"] = "other-project"
	evaluations := securityReads.Load()
	if _, err := executor.NativeRead(context.Background(), "security", evaluate); !shared.HasProviderErrorCode(err, "scope_not_allowed") || securityReads.Load() != evaluations {
		t.Fatalf("IAM check reached a project outside the allowlist: %v", err)
	}
	resourceCheck := provider.NativeRequest{Operation: gcpResourcePermissionOperation, Region: "us-central1", Params: map[string]any{
		"full_resource_name": computeResource, "principal_email": "reader@example.com", "permission": "compute.instances.get", "request_time": "2026-11-10T00:00:00Z",
	}}
	page, err = executor.NativeRead(context.Background(), "security", resourceCheck)
	if err != nil || len(page.Rows) != 1 || page.Rows[0]["resource_id"] != computeResource || page.Rows[0]["region"] != "us-central1" ||
		page.Rows[0]["attributes"].(map[string]any)["policy_decision"] != "allows" || strings.Contains(fmt.Sprint(page.Rows), "private-") {
		t.Fatalf("unexpected exact-resource IAM decision: %+v %v", page, err)
	}
	attrs := page.Rows[0]["attributes"].(map[string]any)
	allow, deny := attrs["allow_policy_evaluations_by_scope"].(map[string]int), attrs["deny_resource_evaluations_by_scope"].(map[string]int)
	if allow["target"] != 1 || allow["project"] != 1 || allow["folder"] != 1 || allow["unreported"] != 1 || deny["organization"] != 1 {
		t.Fatalf("unexpected IAM evaluation hierarchy: %+v", attrs)
	}
	for _, invalid := range []struct{ resource, code string }{
		{strings.Replace(computeResource, "project-a", "project-b", 1), "scope_not_allowed"},
		{strings.Replace(computeResource, "us-central1-a", "us-east1-b", 1), "scope_not_allowed"},
		{"https://compute.googleapis.com/projects/project-a/zones/us-central1-a/instances/owned-vm", "invalid_parameter"},
	} {
		resourceCheck.Params["full_resource_name"] = invalid.resource
		evaluations = securityReads.Load()
		if _, err := executor.NativeRead(context.Background(), "security", resourceCheck); !shared.HasProviderErrorCode(err, invalid.code) || securityReads.Load() != evaluations {
			t.Fatalf("IAM check reached an invalid or disallowed resource: %v", err)
		}
	}

	page, err = executor.NativeRead(context.Background(), "security", provider.NativeRequest{Operation: gcpConnectivityEvidenceOperation, Params: map[string]any{"project_id": "project-a", "test_id": "test-fixture"}})
	if err != nil || len(page.Rows) != 1 || strings.Contains(fmt.Sprint(page.Rows), "private-") {
		t.Fatalf("unexpected Connectivity Test evidence: %+v %v", page, err)
	}
	evidence := page.Rows[0]["attributes"].(map[string]any)
	if evidence["configuration_result"] != "REACHABLE" || evidence["probing_result"] != "UNREACHABLE" || evidence["probing_verified_at"] != "2026-11-10T00:01:00Z" ||
		evidence["evidence"].(map[string]any)["current_reachability"] != "not_collected" {
		t.Fatalf("configuration and historical data-plane observations were conflated: %+v", evidence)
	}
	limited := &gcpAdapter{name: "limited", profile: cfg.Profiles["security"]}
	limited.profile.Services = []string{"compute"}
	before := securityReads.Load()
	for _, request := range []provider.NativeRequest{request, predefined, {Operation: gcpCustomRoleOperation, Params: map[string]any{"role_name": role}}} {
		if _, err := limited.NativeRead(context.Background(), request); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
			t.Fatalf("service outside the allowlist was accepted: %v", err)
		}
	}
	if securityReads.Load() != before {
		t.Fatal("service outside the allowlist was contacted")
	}
}
