package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/engine"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestGCPNativeReadRejectsUnregisteredOperationsBeforeCredentialUse(t *testing.T) {
	adapter := &gcpAdapter{
		name: "gcp-prod",
		profile: config.Profile{
			Provider: model.ProviderGCP,
			Options:  map[string]string{"asset_scope": "projects/example"},
		},
	}
	for _, operation := range []string{"gcp.compute.delete_instance", "https://metadata.google.internal/computeMetadata/v1", "SearchAllResources"} {
		_, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: operation})
		if err == nil || !strings.Contains(err.Error(), "operation is not registered") {
			t.Errorf("GCP NativeRead(%q) error = %v, want operation allowlist rejection", operation, err)
		}
	}
}

func TestGCPMetadataRegistersSeparateReadOnlyResourceAndIAMOperations(t *testing.T) {
	adapter := &gcpAdapter{name: "gcp-prod", profile: config.Profile{Provider: model.ProviderGCP}}
	operations := adapter.Operations()
	if len(operations) != len(shared.NativeProductCatalog)+41 {
		t.Fatalf("GCP Operations() = %d entries, want the GCP read operations", len(operations))
	}
	got := map[string]bool{}
	for _, operation := range operations {
		got[operation.Name] = true
		if strings.Contains(strings.ToLower(operation.Name), "delete") || strings.Contains(strings.ToLower(operation.Name), "write") {
			t.Fatalf("GCP metadata exposes a write-like operation %q", operation.Name)
		}
	}
	if !got[gcpResourcesOperation] || !got[gcpIAMOperation] || !got[gcpResourcePermissionOperation] || !got[gcpPermissionCatalogOperation] {
		t.Fatalf("GCP operations = %#v, want inventory and resource IAM evidence operations", got)
	}
	shared.AssertNativeProductNames(t, adapter, operations)
}

func TestProviderCursorsRejectInvalidBase64OversizedAndMalformedTokens(t *testing.T) {
	rawToken := func(value string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(value))
	}
	tests := []struct {
		name   string
		decode func(string) error
		token  string
	}{
		{
			name:  "period cursor invalid base64",
			token: "not-base64!",
			decode: func(token string) error {
				_, err := shared.DecodePeriodCursor(token)
				return err
			},
		},
		{
			name:  "period cursor oversized payload",
			token: rawToken(strings.Repeat("x", 257)),
			decode: func(token string) error {
				_, err := shared.DecodePeriodCursor(token)
				return err
			},
		},
		{
			name:  "period cursor malformed json",
			token: rawToken("{"),
			decode: func(token string) error {
				_, err := shared.DecodePeriodCursor(token)
				return err
			},
		},
		{
			name:  "period cursor negative offset",
			token: shared.EncodePeriodCursor(shared.PeriodCursor{Offset: -1}),
			decode: func(token string) error {
				_, err := shared.DecodePeriodCursor(token)
				return err
			},
		},
		{
			name:  "bigquery cursor invalid base64",
			token: "not-base64!",
			decode: func(token string) error {
				_, err := decodeBigQueryCursor(token)
				return err
			},
		},
		{
			name:  "bigquery cursor oversized payload",
			token: rawToken(strings.Repeat("x", 4097)),
			decode: func(token string) error {
				_, err := decodeBigQueryCursor(token)
				return err
			},
		},
		{
			name:  "bigquery cursor malformed json",
			token: rawToken("{"),
			decode: func(token string) error {
				_, err := decodeBigQueryCursor(token)
				return err
			},
		},
		{
			name:  "bigquery cursor invalid job id",
			token: encodeBigQueryCursor(bigQueryCursor{JobID: "job/id"}),
			decode: func(token string) error {
				_, err := decodeBigQueryCursor(token)
				return err
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.decode(tt.token); err == nil {
				t.Fatalf("decode(%q) succeeded, want rejection", tt.token)
			}
		})
	}
}

func TestGCPNormalizationAndInjectedRESTHelper(t *testing.T) {
	selector := shared.MetricSelector{
		Parts:      []string{"compute.googleapis.com/cpu"},
		Dimensions: map[string]string{"metric.instance_name": `vm"one\blue;Resources`},
	}
	filter, err := gcpMetricFilter(selector)
	if err != nil {
		t.Fatalf("gcpMetricFilter() error = %v", err)
	}
	if !strings.Contains(filter, `metric.labels."instance_name" = "vm\"one\\blue;Resources"`) {
		t.Fatalf("gcpMetricFilter() = %q, want escaped metric dimension", filter)
	}
	if _, err := gcpMetricFilter(shared.MetricSelector{Parts: []string{"metric"}, Dimensions: map[string]string{"labels.name": "value"}}); err == nil {
		t.Fatal("gcpMetricFilter() accepted a non metric/resource dimension")
	}
	if got := gcpService("compute.googleapis.com/Instance"); got != "compute" {
		t.Fatalf("gcpService() = %q, want compute", got)
	}
	doubleValue := 3.5
	intValue := "7"
	if got, ok := gcpPointValue(&doubleValue, &intValue); !ok || got != doubleValue {
		t.Fatalf("gcpPointValue(double, int64) = (%v, %t), want (%v, true)", got, ok, doubleValue)
	}
	badIntValue := "not-a-number"
	if _, ok := gcpPointValue(nil, &badIntValue); ok {
		t.Fatal("gcpPointValue() accepted an invalid int64 value")
	}

	var payload struct {
		Value string `json:"value"`
	}
	called := false
	client := &http.Client{Transport: shared.ProviderTestRoundTripper(func(request *http.Request) (*http.Response, error) {
		called = true
		if request.Method != http.MethodPost || request.Header.Get("Content-Type") != "application/json" {
			t.Errorf("request = %s %s, Content-Type = %q; want POST JSON", request.Method, request.URL, request.Header.Get("Content-Type"))
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"value":"ok"}`)),
			Request:    request,
		}, nil
	})}
	if err := gcpJSONRequest(context.Background(), client, http.MethodPost, "https://example.test/query", []byte(`{"query":"read-only"}`), gcpCostsOperation, &payload); err != nil {
		t.Fatalf("gcpJSONRequest() error = %v", err)
	}
	if !called || payload.Value != "ok" {
		t.Fatalf("gcpJSONRequest() called = %t, payload = %#v; want one decoded response", called, payload)
	}
}

func TestGCPResourcesPushDownValidatedLocationQuery(t *testing.T) {
	credentialsPath := t.TempDir() + "/gcp-credentials.json"
	credentials := `{"type":"authorized_user","client_id":"test-client","client_secret":"test-secret","refresh_token":"test-refresh"}`
	if err := os.WriteFile(credentialsPath, []byte(credentials), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	t.Setenv("CLOUDINQUIRE_TEST_GCP_CREDENTIALS", credentialsPath)
	oldTransport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = oldTransport })
	var assetRequest *http.Request
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host == "oauth2.googleapis.com" {
			return shared.ProviderTestHTTPResponse(request, `{"access_token":"test-token","token_type":"Bearer","expires_in":3600}`), nil
		}
		if request.URL.Host != "cloudasset.googleapis.com" {
			return nil, fmt.Errorf("unexpected GCP request host %q", request.URL.Host)
		}
		assetRequest = request.Clone(request.Context())
		return shared.ProviderTestHTTPResponse(request, `{"results":[]}`), nil
	})
	adapter := &gcpAdapter{
		name: "gcp-prod",
		profile: config.Profile{
			Credential: config.Credential{Source: "env", Env: map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": "CLOUDINQUIRE_TEST_GCP_CREDENTIALS"}},
			Options:    map[string]string{"asset_scope": "projects/project-a"},
		},
	}
	_, err := adapter.Query(context.Background(), provider.QueryRequest{Source: model.SourceResources, Region: "us-east1"})
	if err != nil {
		t.Fatalf("GCP resources Query() error = %v", err)
	}
	if assetRequest == nil {
		t.Fatal("GCP resources Query() did not send a Cloud Asset request")
	}
	if got, want := assetRequest.URL.Path, "/v1/projects/project-a:searchAllResources"; got != want {
		t.Fatalf("Cloud Asset path = %q, want %q", got, want)
	}
	if got, want := assetRequest.URL.Query().Get("query"), "location:us-east1"; got != want {
		t.Fatalf("Cloud Asset query = %q, want %q", got, want)
	}
	if got := assetRequest.Header.Get("Authorization"); got != "Bearer test-token" {
		t.Fatalf("Cloud Asset Authorization = %q, want bearer token", got)
	}
}

func TestGCPDeepDetailsUseFixedRESTPathsAndProjectScope(t *testing.T) {
	credentialsPath := t.TempDir() + "/gcp-credentials.json"
	if err := os.WriteFile(credentialsPath, []byte(`{"type":"authorized_user","client_id":"test-client","client_secret":"test-secret","refresh_token":"test-refresh"}`), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	t.Setenv("MCP_TEST_GCP_DEEP_CREDENTIALS", credentialsPath)
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	var paths []string
	const gcpFirewallPath = "/compute/v1/projects/project-a/global/firewalls"
	const gcpFirewallBase = "https://www.googleapis.com" + gcpFirewallPath
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host == "oauth2.googleapis.com" {
			return shared.ProviderTestHTTPResponse(request, `{"access_token":"test-token","token_type":"Bearer","expires_in":3600}`), nil
		}
		if request.URL.Host == "cloudresourcemanager.googleapis.com" && request.Method == http.MethodPost && request.URL.Path == "/v3/organizations/987:getIamPolicy" {
			return shared.ProviderTestHTTPResponse(request, `{"auditConfigs":[{"service":"allServices","auditLogConfigs":[{"logType":"DATA_READ","exemptedMembers":["user:omit-this"]}]}]}`), nil
		}
		if request.URL.Host == "compute.googleapis.com" && request.Method == http.MethodGet && request.URL.Path == "/compute/v1/projects/project-a/global/networks/test-vpc/getEffectiveFirewalls" {
			return shared.ProviderTestHTTPResponse(request, `{"firewallPolicys":[{"type":"HIERARCHY","name":"parent","rules":[{"priority":100,"action":"deny","direction":"INGRESS","match":{"srcIpRanges":["0.0.0.0/0"],"layer4Configs":[{"ipProtocol":"tcp","ports":["22"]}]},"description":"not-returned"}]}]}`), nil
		}
		if request.URL.Host == "compute.googleapis.com" && request.URL.Path == "/compute/v1/projects/project-a/regions/us-east1/firewallPolicies/getEffectiveFirewalls" {
			if request.URL.Query().Get("network") != "https://compute.googleapis.com/compute/v1/projects/project-a/global/networks/test-vpc" {
				return nil, fmt.Errorf("regional firewall request does not bind the requested VPC")
			}
			return shared.ProviderTestHTTPResponse(request, `{"firewallPolicys":[{"type":"REGIONAL_NETWORK_FIREWALL_POLICY","name":"regional"}]}`), nil
		}
		if request.URL.Host == "compute.googleapis.com" && request.URL.Path == "/compute/v1/projects/project-a/zones/us-east1-b/disks/disk-a" {
			fields := request.URL.Query().Get("fields")
			if strings.Contains(fields, "rawKey") || !strings.Contains(fields, "diskEncryptionKey(kmsKeyName,sha256)") {
				return nil, fmt.Errorf("disk projection requested key material")
			}
			return shared.ProviderTestHTTPResponse(request, `{"name":"disk-a","selfLink":"https://www.googleapis.com/compute/v1/projects/project-a/zones/us-east1-b/disks/disk-a","diskEncryptionKey":{"kmsKeyName":"private-key-id","rawKey":"private-key-material"},"users":["projects/project-a/zones/us-east1-b/instances/vm-a"]}`), nil
		}
		if request.URL.Host == "backupdr.googleapis.com" && request.URL.Path == "/v1/projects/project-a/locations/us-east1/backupPlans/plan-gold" {
			return shared.ProviderTestHTTPResponse(request, `{"name":"projects/project-a/locations/us-east1/backupPlans/plan-gold","logRetentionDays":"14","backupRules":[{"ruleId":"daily","backupRetentionDays":31,"standardSchedule":{"recurrenceType":"DAILY"}}]}`), nil
		}
		if request.URL.Host == "backupdr.googleapis.com" && request.URL.Path == "/v1/projects/project-a/locations/us-east1/backupVaults/vault-a/dataSources/source-a/backups:fetchForResourceType" {
			if request.URL.Query().Get("resourceType") != "sqladmin.googleapis.com/Instance" {
				return nil, fmt.Errorf("unexpected vault backup resource type")
			}
			return shared.ProviderTestHTTPResponse(request, `{"backups":[{"name":"projects/project-a/locations/us-east1/backupVaults/vault-a/dataSources/source-a/backups/backup-a","state":"ACTIVE","createTime":"2026-12-01T10:04:00Z","consistencyTime":"2026-12-01T10:00:00Z","enforcedRetentionEndTime":"2026-12-31T10:00:00Z","kmsKeyVersions":["private-key"]}]}`), nil
		}
		if request.URL.Host == "backupdr.googleapis.com" && request.URL.Path == "/v1/projects/project-a/locations/us-east1/backupPlanAssociations:fetchForResourceType" {
			if request.URL.Query().Get("resourceType") != "sqladmin.googleapis.com/Instance" || request.URL.Query().Get("filter") != `resource = "projects/project-a/instances/db-1"` {
				return nil, fmt.Errorf("backup association request does not bind the selected instance")
			}
			switch request.URL.Query().Get("pageToken") {
			case "":
				return shared.ProviderTestHTTPResponse(request, `{"nextPageToken":"next"}`), nil
			case "next":
				return shared.ProviderTestHTTPResponse(request, `{"backupPlanAssociations":[{"name":"projects/project-a/locations/us-east1/backupPlanAssociations/plan-one","resource":"projects/project-a/instances/db-1","state":"ACTIVE","rulesConfigInfo":[{"ruleId":"daily","lastBackupState":"FAILED","lastSuccessfulBackupConsistencyTime":"2026-12-01T10:00:00Z","lastBackupError":{"message":"internal detail"}}]}]}`), nil
			}
		}
		if request.URL.Host == "container.googleapis.com" && request.URL.Path == "/v1/projects/project-a/locations/us-east1/clusters/cluster-b" {
			return shared.ProviderTestHTTPResponse(request, `{"name":"cluster-b","location":"us-east1","privateClusterConfig":{"enablePrivateEndpoint":false},"controlPlaneEndpointsConfig":{"dnsEndpointConfig":{"allowExternalTraffic":true},"ipEndpointsConfig":{"enabled":true,"enablePublicEndpoint":false,"privateEndpoint":"10.0.0.1","authorizedNetworksConfig":{"enabled":true,"cidrBlocks":[{"cidrBlock":"192.0.2.0/24"}]}}},"loggingConfig":{"componentConfig":{"enableComponents":["SYSTEM_COMPONENTS","APISERVER"]}},"databaseEncryption":{"state":"ENCRYPTED","keyName":"projects/p/locations/l/keyRings/r/cryptoKeys/private-test-key"}}`), nil
		}
		if request.URL.Host == "sqladmin.googleapis.com" && strings.HasPrefix(request.URL.Path, "/sql/v1beta4/projects/project-a/instances/public-") {
			instance := shared.LastName(request.URL.Path)
			connector, mode := "NOT_REQUIRED", "ALLOW_UNENCRYPTED_AND_ENCRYPTED"
			switch instance {
			case "public-required":
				connector = "REQUIRED"
			case "public-tls":
				mode = "ENCRYPTED_ONLY"
			case "public-unknown":
				connector = ""
			}
			return shared.ProviderTestHTTPResponse(request, fmt.Sprintf(`{"name":%q,"project":"project-a","region":"us-east1","settings":{"connectorEnforcement":%q,"ipConfiguration":{"ipv4Enabled":true,"sslMode":%q,"authorizedNetworks":[{"value":"192.0.2.0/24"},{"value":"198.51.100.6","expirationTime":"2000-01-01T00:00:00Z"}]}}}`, instance, connector, mode)), nil
		}
		if request.URL.Host == "compute.googleapis.com" && request.Method == http.MethodGet && request.URL.Path == gcpFirewallPath {
			network := "https://www.googleapis.com/compute/v1/projects/project-a/global/networks/test-vpc"
			var body string
			switch request.URL.Query().Get("pageToken") {
			case "":
				body = fmt.Sprintf(`{"items":[{"selfLink":%q,"name":"off","network":%q,"direction":"INGRESS","priority":100,"disabled":true,"sourceRanges":["::/0"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]}],"nextPageToken":"next"}`, gcpFirewallBase+"/off", network)
			case "next":
				body = fmt.Sprintf(`{"items":[{"selfLink":%q,"name":"on","network":%q,"direction":"INGRESS","priority":100,"allowed":[{"IPProtocol":"tcp","ports":["20-22","443"]}],"targetTags":["ssh"]}]}`, gcpFirewallBase+"/on", network)
			default:
				return nil, fmt.Errorf("unexpected GCP firewall token")
			}
			return shared.ProviderTestHTTPResponse(request, body), nil
		}
		if request.URL.Host != "sqladmin.googleapis.com" && request.URL.Host != "container.googleapis.com" {
			return nil, fmt.Errorf("unexpected GCP deep host %q", request.URL.Host)
		}
		paths = append(paths, request.URL.Path)
		return shared.ProviderTestHTTPResponse(request, `{}`), nil
	})
	adapter := &gcpAdapter{name: "gcp-prod", profile: config.Profile{
		Credential: config.Credential{Source: "env", Env: map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": "MCP_TEST_GCP_DEEP_CREDENTIALS"}},
		Scopes:     config.Scopes{Projects: []string{"project-a"}},
	}}
	_, sqlErr := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: "gcp.sql.instances.get", Params: map[string]any{"project_id": "project-a", "instance": "db-1"}})
	_, gkeErr := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: "gcp.container.clusters.get", Params: map[string]any{"project_id": "project-a", "location": "us-east1", "cluster": "cluster-a"}})
	if !shared.HasProviderErrorCode(sqlErr, "not_found") || !shared.HasProviderErrorCode(gkeErr, "not_found") {
		t.Fatalf("GCP deep errors = (%#v, %#v), want not_found after fixed REST requests", sqlErr, gkeErr)
	}
	if !shared.StringIn(paths, "/sql/v1beta4/projects/project-a/instances/db-1") || !shared.StringIn(paths, "/v1/projects/project-a/locations/us-east1/clusters/cluster-a") {
		t.Fatalf("GCP deep paths = %#v, want fixed SQL and GKE paths", paths)
	}
	if _, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: "gcp.sql.instances.get", Params: map[string]any{"project_id": "project-b", "instance": "db-1"}}); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("GCP deep project outside allowlist error = %#v, want scope_not_allowed", err)
	}
	t.Run("Cloud SQL plaintext eligibility for one public source", func(t *testing.T) {
		for _, test := range []struct {
			instance, ip, decision string
			plaintext              any
		}{
			{"public-clear", "192.0.2.6", "allowed", true},
			{"public-clear", "198.51.100.6", "denied", false},
			{"public-required", "192.0.2.6", "denied", false},
			{"public-tls", "192.0.2.6", "allowed", false},
			{"public-unknown", "192.0.2.6", "unknown", nil},
		} {
			req := provider.NativeRequest{Operation: "gcp.sql.instances.get", Params: map[string]any{"project_id": "project-a", "instance": test.instance, "client_public_ipv4": test.ip}}
			page, err := adapter.NativeRead(context.Background(), req)
			if err != nil || len(page.Rows) != 1 {
				t.Fatalf("unexpected Cloud SQL configuration: %+v %v", page, err)
			}
			attrs := page.Rows[0]["attributes"].(map[string]any)
			posture := attrs["posture"].(map[string]any)
			if posture["direct_public_network_decision"] != test.decision || posture["direct_public_plaintext_allowed_by_configuration"] != test.plaintext ||
				attrs["evidence"].(map[string]any)["database_login"] != "not_collected" {
				t.Fatalf("unexpected eligibility result: %+v", attrs)
			}
		}
	})

	t.Run("parent audit requires an explicit allowlisted scope", func(t *testing.T) {
		scoped := *adapter
		scoped.profile.Scopes.Organizations = []string{"987"}
		req := provider.NativeRequest{Operation: shared.GcpAuditParentOperation, Params: map[string]any{"scope": "organizations/987"}}
		page, err := scoped.NativeRead(context.Background(), req)
		if err != nil || len(page.Rows) != 1 || page.Rows[0]["scope"].(map[string]any)["organization_id"] != "987" {
			t.Fatalf("unexpected parent audit response: %+v, %v", page, err)
		}
		raw, _ := json.Marshal(page.Rows[0])
		if !bytes.Contains(raw, []byte(`"exempted_principal_count":1`)) || bytes.Contains(raw, []byte("omit-this")) {
			t.Fatalf("incorrect audit policy projection: %s", raw)
		}
		req.Params["scope"] = "organizations/654"
		if _, err := scoped.NativeRead(context.Background(), req); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
			t.Fatalf("unconfigured parent scope was accepted: %v", err)
		}
	})
	t.Run("GKE prefers current endpoints and reports logging components", func(t *testing.T) {
		page, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: "gcp.container.clusters.get", Params: map[string]any{"project_id": "project-a", "location": "us-east1", "cluster": "cluster-b"}})
		if err != nil || len(page.Rows) != 1 {
			t.Fatalf("unexpected GKE detail: %+v, %v", page, err)
		}
		posture := page.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)
		if posture["public_endpoint_enabled"] != false || posture["private_endpoint_enabled"] != true || posture["dns_external_traffic_allowed"] != true || posture["admin_activity_audit_enabled"] != true || posture["audit_enabled"] != nil {
			t.Fatalf("incorrect GKE exposure or audit evidence: %+v", posture)
		}
		if !slices.Equal(posture["authorized_source_cidrs"].([]string), []string{"192.0.2.0/24"}) || !slices.Equal(posture["control_plane_log_components"].([]string), []string{"APISERVER"}) {
			t.Fatalf("missing GKE allowlists or logging components: %+v", posture)
		}
		if posture["control_plane_storage_key_manager"] != "platform" || posture["configured_secrets_encryption_key_manager"] != "customer" || strings.Contains(fmt.Sprint(page.Rows), "private-test-key") {
			t.Fatalf("storage and application-layer encryption evidence was mixed: %+v", posture)
		}
	})
	t.Run("disk classifies a customer key without returning identifiers", func(t *testing.T) {
		req := provider.NativeRequest{Operation: provider.GCPDiskPostureOperation, Region: "us-east1", Params: map[string]any{"project_id": "project-a", "location": "us-east1-b", "name": "disk-a"}}
		page, err := adapter.NativeRead(context.Background(), req)
		if err != nil || len(page.Rows) != 1 {
			t.Fatalf("unexpected GCP disk detail: %+v, %v", page, err)
		}
		row := page.Rows[0]
		attrs := row["attributes"].(map[string]any)
		encoded, _ := json.Marshal(row)
		if attrs["encrypted"] != true || attrs["encryption_key_manager"] != "customer" || bytes.Contains(encoded, []byte("private-key")) {
			t.Fatalf("invalid disk encryption evidence: %s", encoded)
		}
	})
	t.Run("Backup and DR cursor binds Cloud SQL instance and region", func(t *testing.T) {
		req := provider.NativeRequest{Operation: provider.GCPSQLBackupPlansOperation, Region: "us-east1", Limit: 20, Params: map[string]any{"project_id": "project-a", "instance": "db-1"}}
		page, err := adapter.NativeRead(context.Background(), req)
		if err != nil || len(page.Rows) != 0 || page.NextToken == "" {
			t.Fatalf("unexpected first plan page: %+v, %v", page, err)
		}
		req.PageToken = page.NextToken
		second, err := adapter.NativeRead(context.Background(), req)
		if err != nil || len(second.Rows) != 1 || second.NextToken != "" {
			t.Fatalf("unexpected second plan page: %+v, %v", second, err)
		}
		encoded, _ := json.Marshal(second.Rows[0])
		if !bytes.Contains(encoded, []byte(`"lastSuccessfulBackupConsistencyTime":"2026-12-01T10:00:00Z"`)) || bytes.Contains(encoded, []byte("internal detail")) {
			t.Fatalf("wrong backup plan evidence: %s", encoded)
		}
		req.Params["instance"] = "db-2"
		if _, err := adapter.NativeRead(context.Background(), req); !shared.HasProviderErrorCode(err, "invalid_cursor") {
			t.Fatalf("cross-instance Backup and DR cursor accepted: %v", err)
		}
	})
	t.Run("Backup and DR plan and vault evidence require an explicit project", func(t *testing.T) {
		const prefix = "projects/project-a/locations/us-east1/"
		req := provider.NativeRequest{Operation: gcpGetBackupPlanOperation, Params: map[string]any{"resource_id": prefix + "backupPlans/plan-gold"}}
		page, err := adapter.NativeRead(context.Background(), req)
		if err != nil || len(page.Rows) != 1 || page.Rows[0]["attributes"].(map[string]any)["log_retention_days"] != int64(14) {
			t.Fatalf("unexpected backup plan: %+v, %v", page, err)
		}
		req.Operation = gcpListVaultBackupsOperation
		req.Params["resource_id"] = prefix + "backupVaults/vault-a/dataSources/source-a"
		page, err = adapter.NativeRead(context.Background(), req)
		if err != nil || len(page.Rows) != 1 {
			t.Fatalf("unexpected vault backups: %+v, %v", page, err)
		}
		raw, _ := json.Marshal(page.Rows[0])
		if !bytes.Contains(raw, []byte(`"backup_consistency_at":"2026-12-01T10:00:00Z"`)) || bytes.Contains(raw, []byte("private-key")) || bytes.Contains(raw, []byte("completed_at")) {
			t.Fatalf("incorrect backup history evidence: %s", raw)
		}
		req.Params["resource_id"] = strings.Replace(req.Params["resource_id"].(string), "project-a", "project-b", 1)
		if _, err := adapter.NativeRead(context.Background(), req); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
			t.Fatalf("unconfigured vault project accepted: %v", err)
		}
	})
	t.Run("regional GCP policy is a distinct scoped read", func(t *testing.T) {
		regional := *adapter
		regional.profile.Regions = []string{"us-east1"}
		req := provider.NativeRequest{Operation: shared.GcpRegionalFirewallsOperation, Params: map[string]any{"project_id": "project-a", "name": "test-vpc", "location": "us-east1"}}
		page, err := regional.NativeRead(context.Background(), req)
		if err != nil || len(page.Rows) != 1 || page.Rows[0]["region"] != "us-east1" {
			t.Fatalf("wrong regional firewall response: %+v, %v", page, err)
		}
		req.Params["location"] = "us-west1"
		if _, err := regional.NativeRead(context.Background(), req); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
			t.Fatalf("out-of-scope regional firewall read accepted: %v", err)
		}
	})
	t.Run("network rules read global rules from explicit projects", func(t *testing.T) {
		profile := adapter.profile
		profile.Provider = model.ProviderGCP
		profile.Regions = []string{"us-east1"}
		profile.Scopes.Organizations = []string{"1234"}
		cfg := config.Default()
		cfg.Profiles = map[string]config.Profile{"gcp-prod": profile}
		registry, err := provider.FromConfig(cfg)
		if err != nil {
			t.Fatal(err)
		}
		executor := engine.New(registry, cfg.Limits)
		query, err := executor.Parse(`network_rules | scope profile in ("gcp-prod") | where attributes.action == "allow" and attributes.enabled == true and attributes.any_source_address == true and attributes.port_from <= 22 and attributes.port_to >= 22`)
		if err != nil {
			t.Fatal(err)
		}
		result, err := executor.QueryAll(context.Background(), query)
		if err != nil || result.Status != "ok" || result.Coverage.Planned != 1 || result.Stats.Requests != 2 || len(result.Rows) != 1 {
			t.Fatalf("unexpected GCP firewall query result: %+v, %v", result, err)
		}
		row := result.Rows[0]
		attrs := row["attributes"].(map[string]any)
		if row["region"] != "global" || attrs["rule_id"] != gcpFirewallBase+"/on" || attrs["peer_cidr"] != "0.0.0.0/0" {
			t.Fatalf("unexpected GCP firewall evidence: %+v", row)
		}

		page, err := executor.NativeRead(context.Background(), "gcp-prod", provider.NativeRequest{
			Operation: shared.GcpEffectiveFirewallsOperation, Params: map[string]any{"project_id": "project-a", "name": "test-vpc"},
		})
		if err != nil || len(page.Rows) != 1 {
			t.Fatalf("unexpected GCP effective firewall result: %+v, %v", page, err)
		}
		evidence := page.Rows[0]["attributes"].(map[string]any)["effective_firewall"].(map[string]any)
		policies, ok := evidence["firewallPolicys"].([]any)
		if !ok || len(policies) != 1 {
			t.Fatalf("effective policy evidence was not retained: %+v", evidence)
		}
		policyRule := policies[0].(map[string]any)["rules"].([]any)[0].(map[string]any)
		if policyRule["action"] != "deny" || policyRule["match"] == nil || policyRule["description"] != nil {
			t.Fatalf("unexpected effective policy rule fields: %+v", policyRule)
		}
	})
	t.Run("storage access", func(t *testing.T) {
		testGCPStorageAccess(t, adapter.profile)
	})
	t.Run("database posture", func(t *testing.T) {
		testCloudSQLPosture(t, adapter.profile)
	})
}

func TestCloudSQLTransportEncryptionPosture(t *testing.T) {
	for _, tc := range []struct {
		name            string
		ipConfiguration string
		want            any
	}{
		{"explicitly allows plaintext", `{"sslMode":"ALLOW_UNENCRYPTED_AND_ENCRYPTED","requireSsl":true}`, false},
		{"encrypted without a client certificate", `{"sslMode":"ENCRYPTED_ONLY","requireSsl":false}`, true},
		{"client certificate required", `{"sslMode":"TRUSTED_CLIENT_CERTIFICATE_REQUIRED"}`, true},
		{"legacy requires TLS", `{"requireSsl":true}`, true},
		{"legacy allows plaintext", `{"sslMode":"SSL_MODE_UNSPECIFIED","requireSsl":false}`, false},
		{"missing evidence", `{}`, nil},
		{"unknown mode", `{"sslMode":"FUTURE_MODE","requireSsl":false}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var detail gcpSQLDetailResponse
			if err := json.Unmarshal([]byte(`{"settings":{"ipConfiguration":`+tc.ipConfiguration+`}}`), &detail); err != nil {
				t.Fatal(err)
			}
			row := (&gcpAdapter{name: "gcp-prod"}).gcpSQLDetailRow(detail, "project-a")
			posture := row["attributes"].(map[string]any)["posture"].(map[string]any)
			got, exists := posture["transport_encryption_required"]
			if got != tc.want || exists != (tc.want != nil) {
				t.Fatalf("transport_encryption_required = %v (exists: %v), want %v", got, exists, tc.want)
			}
		})
	}
}

func TestGCPInstanceDetailUsesFixedEndpointAndProjectAllowlist(t *testing.T) {
	credentialsPath := t.TempDir() + "/gcp-credentials.json"
	if err := os.WriteFile(credentialsPath, []byte(`{"type":"authorized_user","client_id":"test-client","client_secret":"test-secret","refresh_token":"test-refresh"}`), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	t.Setenv("MCP_TEST_GCP_CREDENTIALS", credentialsPath)
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	payload := `{"id":"123","name":"web-1","status":"RUNNING","zone":"https://www.googleapis.com/compute/v1/projects/project-a/zones/us-east1-a","machineType":"https://www.googleapis.com/compute/v1/projects/project-a/zones/us-east1-a/machineTypes/e2","creationTimestamp":"2026-01-02T03:04:05Z","labels":{"env":"test"}}`
	var computeRequest *http.Request
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host == "oauth2.googleapis.com" {
			return shared.ProviderTestHTTPResponse(request, `{"access_token":"test-token","token_type":"Bearer","expires_in":3600}`), nil
		}
		if request.URL.Host != "compute.googleapis.com" {
			return nil, fmt.Errorf("unexpected GCP detail host %q", request.URL.Host)
		}
		computeRequest = request.Clone(request.Context())
		return shared.ProviderTestHTTPResponse(request, payload), nil
	})
	adapter := &gcpAdapter{
		name: "gcp-prod",
		profile: config.Profile{
			Credential: config.Credential{Source: "env", Env: map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": "MCP_TEST_GCP_CREDENTIALS"}},
			Scopes:     config.Scopes{Projects: []string{"project-a"}},
		},
	}
	page, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: "gcp.compute.instances.get", Params: map[string]any{"project_id": "project-a", "zone": "us-east1-a", "instance": "web-1"}})
	if err != nil {
		t.Fatalf("GCP detail NativeRead() error = %v", err)
	}
	if computeRequest == nil || computeRequest.Method != http.MethodGet || computeRequest.URL.Path != "/compute/v1/projects/project-a/zones/us-east1-a/instances/web-1" || computeRequest.URL.RawQuery != "" {
		t.Fatalf("GCP detail request = %#v, want fixed GET endpoint without arbitrary query", computeRequest)
	}
	if computeRequest.Header.Get("Authorization") != "Bearer test-token" {
		t.Fatalf("GCP detail Authorization = %q, want bearer token", computeRequest.Header.Get("Authorization"))
	}
	if len(page.Rows) != 1 || page.Rows[0]["id"] != "123" || page.Rows[0]["kind"] != "instance" || page.Rows[0]["scope"].(map[string]any)["project_id"] != "project-a" {
		t.Fatalf("GCP detail page = %#v, want normalized instance row", page)
	}
	if _, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: "gcp.compute.instances.get", Params: map[string]any{"project_id": "project-b", "zone": "us-east1-a", "instance": "web-1"}}); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("GCP detail outside project allowlist error = %#v, want scope_not_allowed", err)
	}
	for _, payloadOverride := range []string{`{}`, `{"name":"another-vm","zone":"us-east1-a"}`, `{"name":"web-1","zone":"us-east1-b"}`} {
		payload = payloadOverride
		page, err := adapter.NativeRead(t.Context(), provider.NativeRequest{Operation: "gcp.compute.instances.get", Params: map[string]any{"project_id": "project-a", "zone": "us-east1-a", "instance": "web-1"}})
		if !shared.HasProviderErrorCode(err, "invalid_provider_response") || len(page.Rows) != 0 {
			t.Errorf("unexpected instance identity %s: page=%+v, err=%v", payload, page, err)
		}
	}

}

func TestGCPIAMProductUsesIAMCloudAssetEndpoint(t *testing.T) {
	credentialsPath := t.TempDir() + "/gcp-credentials.json"
	credentials := `{"type":"authorized_user","client_id":"test-client","client_secret":"test-secret","refresh_token":"test-refresh"}`
	if err := os.WriteFile(credentialsPath, []byte(credentials), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	t.Setenv("CLOUDINQUIRE_TEST_GCP_CREDENTIALS", credentialsPath)
	oldTransport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = oldTransport })
	var assetRequest *http.Request
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host == "oauth2.googleapis.com" {
			return shared.ProviderTestHTTPResponse(request, `{"access_token":"test-token","token_type":"Bearer","expires_in":3600}`), nil
		}
		if request.URL.Host != "cloudasset.googleapis.com" {
			return nil, fmt.Errorf("unexpected GCP request host %q", request.URL.Host)
		}
		assetRequest = request.Clone(request.Context())
		return shared.ProviderTestHTTPResponse(request, `{"results":[{"resource":"//compute.googleapis.com/projects/project-a/zones/us-east1-a/instances/i-1","assetType":"compute.googleapis.com/Instance","project":"projects/project-a","policy":{"bindings":[{"role":"roles/viewer","members":["user:alice@example.com"]}]}}],"nextPageToken":"iam-next"}`), nil
	})
	adapter := &gcpAdapter{
		name: "gcp-prod",
		profile: config.Profile{
			Credential: config.Credential{Source: "env", Env: map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": "CLOUDINQUIRE_TEST_GCP_CREDENTIALS"}},
			Options:    map[string]string{"asset_scope": "projects/project-a"},
		},
	}
	operation := shared.NativeProductOperationName(model.ProviderGCP, shared.NativeProductCatalog[4])
	page, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: operation, Params: map[string]any{"scope": "projects/project-a"}, Limit: 10})
	if err != nil {
		t.Fatalf("GCP IAM product NativeRead() error = %v", err)
	}
	if assetRequest == nil || assetRequest.URL.Path != "/v1/projects/project-a:searchAllIamPolicies" {
		t.Fatalf("GCP IAM request = %#v, want IAM Cloud Asset endpoint", assetRequest)
	}
	if len(page.Rows) != 1 || page.Rows[0]["domain"] != "iam" || page.Rows[0]["kind"] != "binding" || page.NextToken != "iam-next" || page.Scanned != 1 || page.Requests != 1 {
		t.Fatalf("GCP IAM product page = %#v, want one IAM binding with cursor/stats", page)
	}
}
