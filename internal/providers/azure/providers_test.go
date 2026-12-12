package azure

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/engine"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAzureNativeReadRejectsUnregisteredOperationsBeforeCredentialUse(t *testing.T) {
	adapter := &azureAdapter{name: "azure-prod", profile: config.Profile{Provider: model.ProviderAzure}}
	for _, operation := range []string{"azure.resourcegraph.delete", "https://management.azure.com/", "Resources"} {
		_, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: operation})
		if err == nil || !strings.Contains(err.Error(), "operation is not registered") {
			t.Errorf("Azure NativeRead(%q) error = %v, want operation allowlist rejection", operation, err)
		}
	}
}

func TestAzureCostSkipTokenRejectsUnsafePaginationLinks(t *testing.T) {
	const base = "https://management.azure.com/subscriptions/sub-1/providers/Microsoft.CostManagement/query"
	valid, err := azureCostSkipToken(base+"?$skiptoken=opaque%2Btoken", "sub-1")
	if err != nil || valid != "opaque+token" {
		t.Fatalf("azureCostSkipToken(valid) = %q, %v; want opaque+token", valid, err)
	}

	tests := []struct {
		name string
		link string
	}{
		{name: "wrong scheme", link: strings.Replace(base, "https://", "http://", 1) + "?$skiptoken=x"},
		{name: "wrong host", link: strings.Replace(base, "management.azure.com", "evil.example", 1) + "?$skiptoken=x"},
		{name: "wrong path", link: base + "/other?$skiptoken=x"},
		{name: "userinfo", link: "https://user:pass@management.azure.com/subscriptions/sub-1/providers/Microsoft.CostManagement/query?$skiptoken=x"},
		{name: "missing token", link: base},
		{name: "oversized token", link: base + "?$skiptoken=" + strings.Repeat("x", 4097)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := azureCostSkipToken(tt.link, "sub-1"); err == nil {
				t.Fatalf("azureCostSkipToken(%q) succeeded, want rejection", tt.link)
			}
		})
	}
}

func TestAzureMetricsRequireExactRegion(t *testing.T) {
	start := shared.StableObservedTime.Add(-time.Hour)
	end := shared.StableObservedTime
	baseRequest := provider.QueryRequest{
		Source:   model.SourceMetrics,
		Accounts: []string{"sub-1"},
		Metrics:  []string{"Microsoft.Compute/virtualMachines::Percentage CPU?resourceId=vm-1"},
		Start:    &start,
		End:      &end,
	}
	withoutRegion := &azureAdapter{name: "azure-prod", profile: config.Profile{Scopes: config.Scopes{Subscriptions: []string{"sub-1"}}}}
	if _, err := withoutRegion.Query(context.Background(), baseRequest); !shared.HasProviderErrorCode(err, "invalid_region") {
		t.Fatalf("Azure metrics without region error = %#v, want invalid_region", err)
	}
}

func TestAzureDeepDetailsUseFixedManagementPathsAndSubscriptionScope(t *testing.T) {
	authority := httptest.NewTLSServer(nil)
	t.Cleanup(authority.Close)
	useAzureTestAuthority(t, authority)
	t.Setenv("AZURE_AUTHORITY_HOST", authority.URL)
	t.Setenv("MCP_TEST_AZURE_DEEP_TENANT", "adfs")
	t.Setenv("MCP_TEST_AZURE_DEEP_CLIENT", "client")
	t.Setenv("MCP_TEST_AZURE_DEEP_SECRET", "secret")
	authority.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, ".well-known/openid-configuration") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, fmt.Sprintf(`{"authorization_endpoint":%q,"issuer":%q,"token_endpoint":%q}`, authority.URL+"/adfs/v2.0", authority.URL+"/adfs/v2.0", authority.URL+"/adfs/oauth2/v2.0/token"))
			return
		}
		if strings.HasSuffix(request.URL.Path, "/oauth2/v2.0/token") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"azure-token","token_type":"Bearer","expires_in":3600}`)
			return
		}
		http.NotFound(w, request)
	})
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	authorityTransport := authority.Client().Transport
	var paths []string
	const nsgListPath = "/subscriptions/sub-a/providers/Microsoft.Network/networkSecurityGroups"
	const nsgID = "/subscriptions/sub-a/resourceGroups/rg-a/providers/Microsoft.Network/networkSecurityGroups/nsg-a"
	const aksID = "/subscriptions/sub-a/resourceGroups/rg-a/providers/Microsoft.ContainerService/managedClusters/cluster-a"
	const postgresID = "/subscriptions/sub-a/resourceGroups/rg-a/providers/Microsoft.DBforPostgreSQL/flexibleServers/db-1"
	const workspaceID = "/subscriptions/sub-a/resourceGroups/rg-a/providers/Microsoft.OperationalInsights/workspaces/audit"
	const customerID = "12345678-9012-3456-7890-123456789012"
	var networkResponse, aksAuditMode string
	pendingPostgresRestart, refusePostgresFirewallContinuation, allowAzureServicesFirewall := true, false, true
	denyDelivery, emptyDelivery := false, false
	const eventID = "11f0eb8b-8911-44f9-a7d8-f5aa12184d40"
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host == strings.TrimPrefix(authority.URL, "https://") {
			return authorityTransport.RoundTrip(request)
		}
		if request.URL.Host == "login.microsoftonline.com" {
			return shared.ProviderTestHTTPResponse(request, `{"access_token":"azure-token","token_type":"Bearer","expires_in":3600}`), nil
		}
		if request.URL.Path == "/providers/Microsoft.ResourceGraph/resources" {
			var body struct {
				Subscriptions []string
				Query         string
			}
			if request.Method != "POST" || json.NewDecoder(request.Body).Decode(&body) != nil || len(body.Subscriptions) != 1 || body.Subscriptions[0] != "sub-a" || !strings.Contains(body.Query, "managementGroupAncestorsChain") {
				return nil, fmt.Errorf("unexpected ancestry request")
			}
			if strings.Contains(body.Query, "'unrelated'") {
				return shared.ProviderTestHTTPResponse(request, `{"data":[],"totalRecords":0}`), nil
			}
			return shared.ProviderTestHTTPResponse(request, `{"data":[{"id":"/subscriptions/sub-a","subscriptionId":"sub-a","name":"mg-1","type":"microsoft.resources/subscriptions"}],"totalRecords":1}`), nil
		}
		if request.URL.Path == "/providers/Microsoft.Management/managementGroups/mg-1/providers/Microsoft.Insights/diagnosticSettings" {
			if request.URL.Query().Get("api-version") != "2020-01-01-preview" {
				return nil, fmt.Errorf("wrong management group API version")
			}
			if denyDelivery {
				resp := shared.ProviderTestHTTPResponse(request, "")
				resp.StatusCode = 403
				return resp, nil
			}
			return shared.ProviderTestHTTPResponse(request, fmt.Sprintf(`{"value":[{"id":%q,"name":"parent","properties":{"workspaceId":%q,"logs":[{"category":"Administrative","enabled":true}]}}]}`, request.URL.Path+"/parent", workspaceID)), nil
		}
		if request.URL.Path == "/providers/Microsoft.Authorization/providerOperations/Microsoft.Storage" {
			if request.URL.Host != "management.azure.com" || request.URL.Query().Get("$expand") != "resourceTypes" {
				return nil, fmt.Errorf("unexpected operation catalog scope")
			}
			return shared.ProviderTestHTTPResponse(request, `{"name":"Microsoft.Storage","operations":[{"name":"Microsoft.Storage/register/action","isDataAction":false}],"resourceTypes":[{"name":"storageAccounts/blobServices/containers/blobs","operations":[{"name":"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read","isDataAction":true}]}]}`), nil
		}
		if request.URL.Host == "api.loganalytics.azure.com" && request.URL.Path == "/v1"+postgresID+"/query" {
			var body struct{ Query, Timespan string }
			if request.Method != "POST" || json.NewDecoder(request.Body).Decode(&body) != nil || !strings.Contains(body.Query, "UserId == 17325") || !strings.Contains(body.Query, "PGSQLPgStatActivitySessions") || !strings.Contains(body.Query, "base64_decode_tostring('YXBw')") || body.Timespan != "PT24H" {
				return nil, fmt.Errorf("unexpected session observation scope")
			}
			if denyDelivery {
				r := shared.ProviderTestHTTPResponse(request, "")
				r.StatusCode = 403
				return r, nil
			}
			return shared.ProviderTestHTTPResponse(request, `{"tables":[{"name":"PrimaryResult","columns":[{"name":"event_count"},{"name":"last_event_at"}],"rows":[[2,"2026-12-02T15:20:00Z"]]}]}`), nil
		}
		if request.URL.Host == "api.loganalytics.azure.com" {
			var payload struct{ Query, Timespan string }
			if request.Method != http.MethodPost || request.URL.Path != "/v1/workspaces/"+customerID+"/query" ||
				json.NewDecoder(request.Body).Decode(&payload) != nil || payload.Timespan != "PT24H" || !strings.Contains(payload.Query, "SubscriptionId =~ 'sub-a'") {
				return nil, fmt.Errorf("unexpected Azure log analytics query")
			}
			if denyDelivery {
				out := shared.ProviderTestHTTPResponse(request, `{"error":{"message":"private raw error"}}`)
				out.StatusCode = http.StatusForbidden
				return out, nil
			}
			data := `[3,"2026-12-02T15:20:00Z"]`
			if strings.Contains(payload.Query, " and EventDataId =~ '"+eventID+"'") {
				if !strings.Contains(payload.Query, "last_ingested_at=max(ingestion_time())") {
					return nil, fmt.Errorf("missing event ingestion observation")
				}
				return shared.ProviderTestHTTPResponse(request, `{"tables":[{"name":"PrimaryResult","columns":[{"name":"event_count"},{"name":"last_event_at"},{"name":"last_ingested_at"}],"rows":[[1,"2026-12-02T15:20:00Z","2026-12-02T15:21:04Z"]]}]}`), nil
			}
			if emptyDelivery {
				data = `[0,null]`
			}
			return shared.ProviderTestHTTPResponse(request, `{"tables":[{"name":"PrimaryResult","columns":[{"name":"event_count"},{"name":"last_event_at"}],"rows":[`+data+`]}]}`), nil
		}
		if request.URL.Host != "management.azure.com" {
			return nil, fmt.Errorf("unexpected Azure deep host %q", request.URL.Host)
		}
		paths = append(paths, request.URL.RequestURI())
		if request.URL.Path == nsgListPath {
			if request.URL.Query().Get("$skiptoken") != "" {
				return shared.ProviderTestHTTPResponse(request, `{"value":[]}`), nil
			}
			return shared.ProviderTestHTTPResponse(request, networkResponse), nil
		}
		if strings.HasSuffix(request.URL.Path, "snapshots/snapshot-a") {
			return shared.ProviderTestHTTPResponse(request, `{"id":"/subscriptions/sub-a/resourceGroups/rg-a/providers/Microsoft.Compute/snapshots/snapshot-a","location":"eastasia","properties":{"encryption":{"type":"EncryptionAtRestWithPlatformAndCustomerKeys","diskEncryptionSetId":"private-key-id"},"creationData":{"sourceResourceId":"/subscriptions/sub-a/resourceGroups/rg-a/providers/Microsoft.Compute/disks/disk-a"}}}`), nil
		}
		if strings.HasSuffix(request.URL.Path, "configurations/require_secure_transport") {
			value := "on"
			if !pendingPostgresRestart {
				value = "off"
			}
			return shared.ProviderTestHTTPResponse(request, fmt.Sprintf(`{"id":%q,"properties":{"value":%q,"isConfigPendingRestart":%t}}`, postgresID+"/configurations/require_secure_transport", value, pendingPostgresRestart)), nil
		}
		if request.URL.Path == postgresID+"/firewallRules" {
			switch request.URL.Query().Get("$skiptoken") {
			case "":
				link := "https://management.azure.com" + request.URL.Path + "?api-version=2025-08-01&$skiptoken=second"
				firstStart, firstEnd := "0.0.0.0", "0.0.0.0"
				if !allowAzureServicesFirewall {
					firstStart, firstEnd = "203.0.113.1", "203.0.113.10"
				}
				return shared.ProviderTestHTTPResponse(request, fmt.Sprintf(`{"value":[{"id":%q,"name":"azure","properties":{"startIpAddress":%q,"endIpAddress":%q}}],"nextLink":%q}`, request.URL.Path+"/azure", firstStart, firstEnd, link)), nil
			case "second":
				if refusePostgresFirewallContinuation {
					res := shared.ProviderTestHTTPResponse(request, `{}`)
					res.StatusCode = http.StatusForbidden
					return res, nil
				}
				return shared.ProviderTestHTTPResponse(request, fmt.Sprintf(`{"value":[{"id":%q,"name":"selected","properties":{"startIpAddress":"192.0.2.1","endIpAddress":"192.0.2.10"}}]}`, request.URL.Path+"/selected")), nil
			}
		}
		if request.URL.Path == postgresID {
			return shared.ProviderTestHTTPResponse(request, fmt.Sprintf(`{"id":%q,"name":"db-1","location":"eastasia","properties":{"state":"Ready","network":{"publicNetworkAccess":"Enabled"},"authConfig":{"activeDirectoryAuth":"Enabled","passwordAuth":"Disabled"}}}`, postgresID)), nil
		}
		if request.URL.Path == "/subscriptions/sub-a/providers/Microsoft.Insights/diagnosticSettings" {
			if request.URL.Query().Get("$skiptoken") == "" {
				return shared.ProviderTestHTTPResponse(request, fmt.Sprintf(`{"value":[],"nextLink":%q}`, "https://management.azure.com"+request.URL.Path+"?api-version=2021-05-01-preview&$skiptoken=workspace")), nil
			}
			return shared.ProviderTestHTTPResponse(request, fmt.Sprintf(`{"value":[{"id":%q,"name":"export","properties":{"workspaceId":%q}}]}`, request.URL.Path+"/export", workspaceID)), nil
		}
		if request.URL.Path == workspaceID {
			return shared.ProviderTestHTTPResponse(request, fmt.Sprintf(`{"id":%q,"location":"eastasia","properties":{"customerId":%q}}`, workspaceID, customerID)), nil
		}
		if request.URL.Path == aksID+"/providers/Microsoft.Authorization/roleAssignments" || request.URL.Path == aksID+"/providers/Microsoft.Authorization/denyAssignments" {
			if request.URL.Query().Get("$filter") != "atScope()" {
				return nil, fmt.Errorf("ARM assignment request omitted ancestry filter")
			}
			const parent = "/providers/Microsoft.Management/managementGroups/org"
			scope := parent
			if request.URL.Query().Get("$skipToken") == "next" {
				scope = "/subscriptions/outside"
			}
			kind := request.URL.Path[strings.LastIndexByte(request.URL.Path, '/')+1:]
			id := scope + "/providers/Microsoft.Authorization/" + kind + "/" + eventID
			if kind == "roleAssignments" {
				return shared.ProviderTestHTTPResponse(request, fmt.Sprintf(`{"value":[{"id":%q,"properties":{"scope":%q,"principalId":%q,"principalType":"Group","roleDefinitionId":"%s/providers/Microsoft.Authorization/roleDefinitions/%s","condition":"sensitive body"}}]}`, id, scope, customerID, scope, eventID)), nil
			}
			return shared.ProviderTestHTTPResponse(request, fmt.Sprintf(`{"value":[{"id":%q,"properties":{"scope":%q,"principals":[{"id":%q,"type":"SystemDefined"}],"permissions":[{"actions":["*"],"notActions":["*/read"]}],"doNotApplyToChildScopes":true}}],"nextLink":%q}`, id, scope, customerID, "https://management.azure.com"+request.URL.Path+"?api-version=2022-04-01&$skipToken=next")), nil
		}
		if request.URL.Path == aksID+"/providers/Microsoft.Authorization/permissions" {
			if request.URL.Query().Get("$skiptoken") == "" {
				link := "https://management.azure.com" + request.URL.Path + "?api-version=2022-04-01&$skiptoken=more"
				return shared.ProviderTestHTTPResponse(request, fmt.Sprintf(`{"value":[{"actions":["Microsoft.ContainerService/*"],"notActions":["Microsoft.ContainerService/managedClusters/delete"]}],"nextLink":%q}`, link)), nil
			}
			return shared.ProviderTestHTTPResponse(request, `{"value":[{"dataActions":["Microsoft.ContainerService/managedClusters/read"]}]}`), nil
		}
		if request.URL.Path == aksID+"/providers/Microsoft.Insights/diagnosticSettings" {
			if aksAuditMode != "" {
				if request.URL.Query().Get("$skiptoken") == "" {
					link := "https://management.azure.com" + request.URL.Path + "?api-version=2021-05-01-preview&$skiptoken=more"
					return shared.ProviderTestHTTPResponse(request, fmt.Sprintf(`{"value":[{"id":%q,"name":"first","properties":{"logs":[{"category":"kube-audit","enabled":false}]}}],"nextLink":%q}`, request.URL.Path+"/first", link)), nil
				}
				switch aksAuditMode {
				case "denied":
					out := shared.ProviderTestHTTPResponse(request, `{}`)
					out.StatusCode = 403
					return out, nil
				case "empty":
					return shared.ProviderTestHTTPResponse(request, `{"value":[]}`), nil
				case "missing":
					return shared.ProviderTestHTTPResponse(request, fmt.Sprintf(`{"value":[{"id":%q,"name":"last","properties":{}}]}`, request.URL.Path+"/last")), nil
				}
			}
			return shared.ProviderTestHTTPResponse(request, fmt.Sprintf(`{"value":[{"id":%q,"name":"control","properties":{"logs":[{"category":"kube-audit","enabled":true},{"category":"kube-audit-admin","enabled":false}]}},{"id":%q,"name":"unknown","properties":{"logs":[{"categoryGroup":"unverified","enabled":true}]}}]}`, request.URL.Path+"/control", request.URL.Path+"/unknown")), nil
		}
		return shared.ProviderTestHTTPResponse(request, `{"id":"/subscriptions/sub-a/resourceGroups/rg-a/providers/Microsoft.ContainerService/managedClusters/cluster-a","name":"cluster-a","location":"eastasia","properties":{"provisioningState":"Succeeded","apiServerAccessProfile":{"enablePrivateCluster":true,"enablePrivateClusterPublicFQDN":true},"securityProfile":{"azureKeyVaultKms":{"enabled":true,"keyId":"https://private-example.vault.azure.net/keys/demo"}}}}`), nil
	})
	adapter := &azureAdapter{name: "azure-prod", profile: config.Profile{
		Credential: config.Credential{Source: "env", Env: map[string]string{"AZURE_TENANT_ID": "MCP_TEST_AZURE_DEEP_TENANT", "AZURE_CLIENT_ID": "MCP_TEST_AZURE_DEEP_CLIENT", "AZURE_CLIENT_SECRET": "MCP_TEST_AZURE_DEEP_SECRET"}},
		Scopes:     config.Scopes{Subscriptions: []string{"sub-a"}},
	}}
	cfg := config.Default()
	profile := adapter.profile
	profile.Provider = model.ProviderAzure
	profile.Options = map[string]string{"audit_management_group_ids": "mg-1,unrelated"}
	cfg.Profiles = map[string]config.Profile{"azure-prod": profile}
	registry, err := provider.FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	executor := engine.New(registry, cfg.Limits)
	t.Run("managed snapshot encryption preserves the source disk", func(t *testing.T) {
		page, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: provider.AzureSnapshotPostureOperation, Region: "eastasia", Params: map[string]any{"subscription_id": "sub-a", "resource_group": "rg-a", "name": "snapshot-a"}})
		if err != nil || len(page.Rows) != 1 {
			t.Fatalf("unexpected ARM snapshot: %+v, %v", page, err)
		}
		attrs := page.Rows[0]["attributes"].(map[string]any)
		encoded, _ := json.Marshal(page.Rows[0])
		if attrs["encrypted"] != true || attrs["encryption_key_manager"] != "platform_and_customer" || !bytes.Contains(encoded, []byte("/disks/disk-a")) || bytes.Contains(encoded, []byte("private-key-id")) {
			t.Fatalf("incorrect snapshot evidence: %s", encoded)
		}
	})
	t.Run("pending restart never claims TLS is enforced", func(t *testing.T) {
		page, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: shared.AzurePostgreSQLTLSOperation, Params: map[string]any{"subscription_id": "sub-a", "resource_group": "rg-a", "name": "db-1"}})
		if err != nil || len(page.Rows) != 1 {
			t.Fatalf("unexpected TLS configuration: %+v, %v", page, err)
		}
		posture := page.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)
		if posture["transport_encryption_configured_required"] != true || posture["configuration_pending_restart"] != true || posture["transport_encryption_required"] != nil {
			t.Fatalf("pending restart should leave enforcement unknown: %+v", posture)
		}
	})
	t.Run("activity delivery observes events without asserting health on zero records", func(t *testing.T) {
		defer func() { denyDelivery, emptyDelivery = false, false }()
		req := provider.NativeRequest{Operation: azureActivityDeliveryOperation, Params: map[string]any{"subscription_id": "sub-a", "workspace_resource_id": workspaceID}}
		for _, test := range []struct {
			deny, empty bool
			observation any
		}{{false, false, "events_observed"}, {false, true, "no_events_observed"}, {true, false, nil}} {
			denyDelivery, emptyDelivery = test.deny, test.empty
			page, err := executor.NativeRead(context.Background(), "azure-prod", req)
			if err != nil || len(page.Rows) != 1 || page.Requests != 4 || test.deny && (page.Incomplete == nil || page.Incomplete.Code != "permission_denied") ||
				strings.Contains(fmt.Sprint(page), "private raw error") {
				t.Fatalf("unexpected activity delivery evidence: %+v %v", page, err)
			}
			fields := page.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)
			if fields["activity_export_observation"] != test.observation {
				t.Fatalf("unexpected activity observation: %+v", fields)
			}
		}
		denyDelivery, emptyDelivery = false, false
		req.Params["event_data_id"] = eventID
		page, err := executor.NativeRead(context.Background(), "azure-prod", req)
		if err != nil || len(page.Rows) != 1 || page.Incomplete != nil {
			t.Fatalf("exact Activity Log event: %+v %v", page, err)
		}
		fields := page.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)
		if fields["activity_event_data_id"] != eventID || fields["activity_events_observed"] != int64(1) || fields["latest_activity_ingested_at"] != "2026-12-02T15:21:04Z" {
			t.Fatalf("workspace included unrelated subscription events: %+v", fields)
		}
	})
	t.Run("management group settings require subscription ancestry", func(t *testing.T) {
		defer func() { denyDelivery = false }()
		req := provider.NativeRequest{Operation: provider.AzureAncestorActivitySettings, Params: map[string]any{"management_group_id": "mg-1", "subscription_id": "sub-a"}}
		for _, denied := range []bool{false, true} {
			denyDelivery = denied
			page, err := executor.NativeRead(context.Background(), "azure-prod", req)
			if err != nil || page.Requests != 2 || len(page.Rows) != 1 || (page.Incomplete != nil) != denied {
				t.Fatalf("ancestor evidence: %+v %v", page, err)
			}
			attrs := page.Rows[0]["attributes"].(map[string]any)
			posture := attrs["posture"].(map[string]any)
			if attrs["evidence"].(map[string]any)["ancestor_membership"] != "collected" || posture["subscription_event_propagation"] != "requires_event_hierarchy" {
				t.Fatalf("scope evidence: %+v", attrs)
			}
			if !denied && len(posture["settings"].([]map[string]any)) != 1 {
				t.Fatalf("missing settings: %+v", posture)
			}
		}
		for _, group := range []string{"unrelated", "not-allowed"} {
			req.Params["management_group_id"] = group
			if page, err := executor.NativeRead(context.Background(), "azure-prod", req); !shared.HasProviderErrorCode(err, "scope_not_allowed") || len(page.Rows) != 0 || page.Requests > 1 {
				t.Fatalf("unrelated ancestor: %+v %v", page, err)
			}
		}
	})

	t.Run("target resource inherits filtered ARM assignment pages", func(t *testing.T) {
		for _, op := range []string{azureRoleAssignmentsAtScope, azureDenyAssignmentsAtScope} {
			req := provider.NativeRequest{Operation: op, Params: map[string]any{"resource_id": aksID}}
			page, err := executor.NativeRead(context.Background(), "azure-prod", req)
			if err != nil || page.Incomplete != nil || len(page.Rows) != 1 || strings.Contains(fmt.Sprint(page), "sensitive body") {
				t.Fatalf("assignment collection: %+v %v", page, err)
			}
			items := page.Rows[0]["attributes"].(map[string]any)["assignments"].([]map[string]any)
			if len(items) != 1 || items[0]["inherited"] != true || op == azureRoleAssignmentsAtScope && items[0]["conditional"] != true || op == azureDenyAssignmentsAtScope && items[0]["applies_to_resource_scope"] != false {
				t.Fatalf("scope applicability lost: %+v", items)
			}
			if op == azureDenyAssignmentsAtScope {
				req.PageToken = page.NextToken
				page, err = executor.NativeRead(context.Background(), "azure-prod", req)
				if err != nil || page.Incomplete == nil || page.Incomplete.Code != "invalid_provider_response" || strings.Contains(fmt.Sprint(page.Rows), "/subscriptions/outside") {
					t.Fatalf("foreign assignment returned for the resource: %+v %v", page, err)
				}
			}
		}
	})
	t.Run("namespace catalog is visible with a subscription allowlist", func(t *testing.T) {
		req := provider.NativeRequest{Operation: provider.AzureProviderOperationsCatalog, Params: map[string]any{"namespace": "Microsoft.Storage"}}
		page, err := executor.NativeRead(context.Background(), "azure-prod", req)
		if err != nil || len(page.Rows) != 1 {
			t.Fatalf("catalog: %+v %v", page, err)
		}
		operations := page.Rows[0]["attributes"].(map[string]any)["operations"].([]map[string]any)
		if len(operations) != 2 || operations[0]["is_data_action"] != false || operations[1]["is_data_action"] != true || page.Rows[0]["scope"].(map[string]any)["subscription_id"] == "sub-a" {
			t.Fatalf("unexpected catalog scope: %+v", page)
		}
		req.Params["namespace"] = "Microsoft.Storage/../../subscriptions"
		if _, err := executor.NativeRead(context.Background(), "azure-prod", req); !shared.HasProviderErrorCode(err, "invalid_parameter") {
			t.Fatalf("invalid namespace: %v", err)
		}
	})
	t.Run("sampled database sessions survive telemetry denial", func(t *testing.T) {
		defer func() { denyDelivery = false }()
		req := provider.NativeRequest{Operation: provider.AzurePostgreSQLSessionsOperation, Params: map[string]any{"subscription_id": "sub-a", "resource_group": "rg-a", "name": "db-1", "database": "app", "role_oid": "17325"}}
		for _, deny := range []bool{false, true} {
			denyDelivery = deny
			page, err := executor.NativeRead(context.Background(), "azure-prod", req)
			if err != nil || len(page.Rows) != 1 || page.Requests != 2 || (page.Incomplete != nil) != deny {
				t.Fatalf("unexpected session page: %+v %v", page, err)
			}
			fields := page.Rows[0]["attributes"].(map[string]any)
			count := fields["posture"].(map[string]any)["client_session_samples"]
			if !deny && count != int64(2) || deny && (count != nil || page.Incomplete.Code != "permission_denied") || fields["evidence"].(map[string]any)["role_privileges"] != "not_collected" {
				t.Fatalf("wrong session evidence: %+v", fields)
			}
		}
	})
	t.Run("caller permissions continuation is bound to one ARM resource", func(t *testing.T) {
		req := provider.NativeRequest{Operation: azureCallerPermissionsOperation, Params: map[string]any{"resource_id": aksID}}
		page, err := adapter.NativeRead(context.Background(), req)
		if err != nil || len(page.Rows) != 1 || page.NextToken == "" {
			t.Fatalf("missing first permission page: %+v %v", page, err)
		}
		req.PageToken = page.NextToken
		page, err = adapter.NativeRead(context.Background(), req)
		if err != nil || len(page.Rows) != 1 || page.NextToken != "" ||
			!strings.Contains(fmt.Sprint(page.Rows), "Microsoft.ContainerService/managedClusters/read") {
			t.Fatalf("missing second permission page: %+v %v", page, err)
		}
		req.Params["resource_id"] = postgresID
		if _, err := adapter.NativeRead(context.Background(), req); !shared.HasProviderErrorCode(err, "invalid_cursor") {
			t.Fatalf("permission continuation escaped its original resource: %v", err)
		}
	})
	t.Run("source assessment combines paginated firewall and applied TLS", func(t *testing.T) {
		defer func() {
			pendingPostgresRestart, refusePostgresFirewallContinuation, allowAzureServicesFirewall = true, false, true
		}()
		request := provider.NativeRequest{Operation: "azure.dbforpostgresql.flexible_servers.get", Params: map[string]any{"subscription_id": "sub-a", "resource_group": "rg-a", "name": "db-1"}}
		for _, test := range []struct {
			ip, network string
			plaintext   any
			pending     bool
			partial     bool
			allowAzure  bool
			requests    int
		}{
			{"192.0.2.10", "allowed", nil, true, false, true, 4},
			{"192.0.2.10", "allowed", true, false, false, true, 4},
			{"198.51.100.4", "unknown", nil, false, false, true, 4},
			{"198.51.100.4", "denied", false, false, false, false, 3},
			{"198.51.100.4", "unknown", nil, false, true, false, 4},
		} {
			pendingPostgresRestart, refusePostgresFirewallContinuation, allowAzureServicesFirewall = test.pending, test.partial, test.allowAzure
			request.Params["client_public_ipv4"] = test.ip
			page, err := executor.NativeRead(context.Background(), "azure-prod", request)
			if err != nil || len(page.Rows) != 1 || page.Requests != test.requests ||
				(page.Incomplete != nil) != test.partial || test.partial && page.Incomplete.Code != "permission_denied" {
				t.Fatalf("unexpected PostgreSQL assessment: %+v %v", page, err)
			}
			fields := page.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)
			if fields["direct_public_network_decision"] != test.network || fields["direct_public_plaintext_allowed_by_configuration"] != test.plaintext ||
				fields["entra_authentication_enabled"] != true || fields["password_authentication_enabled"] != false {
				t.Fatalf("incorrect PostgreSQL source decision: %+v", fields)
			}
		}
	})
	t.Run("storage access", func(t *testing.T) {
		testAzureStorageAccess(t, adapter.profile)
	})
	t.Run("database posture", func(t *testing.T) {
		testAzureDatabasePosture(t, adapter.profile)
	})
	for _, tt := range []struct {
		operation string
		params    map[string]any
	}{
		{operation: "azure.dbforpostgresql.flexible_servers.get", params: map[string]any{"subscription_id": "sub-a", "resource_group": "rg-a", "name": "db-1"}},
		{operation: "azure.containerservice.managed_clusters.get", params: map[string]any{"subscription_id": "sub-a", "resource_group": "rg-a", "name": "cluster-a"}},
	} {
		page, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: tt.operation, Params: tt.params})
		if err != nil || len(page.Rows) != 1 {
			t.Fatalf("%s result = (%#v, %v), want one normalized row", tt.operation, page, err)
		}
		if tt.operation == "azure.containerservice.managed_clusters.get" {
			posture := page.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)
			if posture["private_endpoint_enabled"] != true || posture["public_endpoint_enabled"] != false || posture["private_cluster_public_fqdn_enabled"] != true {
				t.Fatalf("private AKS cluster with public DNS was misclassified: %#v", posture)
			}
			if posture["secrets_kms_encryption_enabled"] != true || posture["customer_managed_secrets_encryption"] != true || posture["audit_enabled"] != true || strings.Contains(fmt.Sprint(page.Rows), "private-example") {
				t.Fatalf("incorrect AKS KMS evidence: %#v", posture)
			}
		}
	}
	t.Run("AKS categories distinguish configured from actual delivery", func(t *testing.T) {
		page, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: azureAKSAuditOperation, Params: map[string]any{"resource_id": aksID}})
		if err != nil || len(page.Rows) != 2 {
			t.Fatalf("unexpected AKS diagnostic settings: %+v %v", page, err)
		}
		first := page.Rows[0]["attributes"].(map[string]any)
		second := page.Rows[1]["attributes"].(map[string]any)
		if first["posture"].(map[string]any)["audit_enabled"] != true || first["evidence"].(map[string]any)["delivery_status"] != "not_collected" ||
			second["posture"].(map[string]any)["audit_enabled"] != nil {
			t.Fatalf("incorrect AKS logging evidence: %+v", page.Rows)
		}
	})
	t.Run("AKS cluster audit needs the last page to establish a negative result", func(t *testing.T) {
		defer func() { aksAuditMode = "" }()
		for _, tc := range []struct {
			mode, code    string
			budget, calls int
			want          any
		}{
			{"empty", "", 3, 3, false}, {"missing", "", 3, 3, nil}, {"denied", "permission_denied", 3, 3, nil}, {"empty", "query_budget_exceeded", 2, 2, nil},
		} {
			aksAuditMode = tc.mode
			p, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: "azure.containerservice.managed_clusters.get", RequestBudget: tc.budget, Params: map[string]any{"subscription_id": "sub-a", "resource_group": "rg-a", "name": "cluster-a"}})
			if err != nil || len(p.Rows) != 1 || p.Requests != tc.calls || (p.Incomplete == nil) != (tc.code == "") || (p.Incomplete != nil && p.Incomplete.Code != tc.code) {
				t.Fatalf("AKS paginated read: %+v %v", p, err)
			}
			posture := p.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)
			if posture["audit_enabled"] != tc.want || posture["customer_managed_secrets_encryption"] != true {
				t.Fatalf("AKS lost independent evidence or inferred disabled: %+v", p)
			}
		}
	})
	if !shared.StringIn(paths, "/subscriptions/sub-a/resourceGroups/rg-a/providers/Microsoft.DBforPostgreSQL/flexibleServers/db-1?api-version=2025-08-01") || !shared.StringIn(paths, "/subscriptions/sub-a/resourceGroups/rg-a/providers/Microsoft.ContainerService/managedClusters/cluster-a?api-version=2025-10-01") {
		t.Fatalf("Azure deep request paths = %#v, want fixed PostgreSQL and AKS endpoints", paths)
	}
	if _, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: "azure.containerservice.managed_clusters.get", Params: map[string]any{"subscription_id": "sub-b", "resource_group": "rg-a", "name": "cluster-a"}}); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("Azure deep subscription outside allowlist error = %#v, want scope_not_allowed", err)
	}

	t.Run("network rules enumerate one subscription across regions", func(t *testing.T) {
		profile := adapter.profile
		profile.Provider = model.ProviderAzure
		profile.Regions = []string{"eastasia", "westus"}
		cfg := config.Default()
		cfg.Profiles = map[string]config.Profile{"azure-prod": profile}
		registry, err := provider.FromConfig(cfg)
		if err != nil {
			t.Fatal(err)
		}
		executor := engine.New(registry, cfg.Limits)
		query, err := executor.Parse(`network_rules | scope profile in ("azure-prod"), region in ("eastasia", "westus") | where attributes.action == "allow" and attributes.any_source_address == true and attributes.port_from <= 22 and attributes.port_to >= 22`)
		if err != nil {
			t.Fatal(err)
		}
		next := "https://management.azure.com" + nsgListPath + "?api-version=2024-05-01&$skiptoken=next"
		networkResponse = fmt.Sprintf(`{"value":[{"id":%q,"location":"eastasia","properties":{
			"securityRules":[{"id":%q,"name":"allow-ports","properties":{"access":"Allow","direction":"Inbound","protocol":"Tcp","priority":100,"sourceAddressPrefixes":["10.0.0.0/8","::/0"],"destinationAddressPrefix":"*","sourcePortRange":"*","destinationPortRanges":["20-22","443"]}}],
			"defaultSecurityRules":[{"id":%q,"name":"deny-all","properties":{"access":"Deny","direction":"Inbound","protocol":"*","priority":65500,"sourceAddressPrefix":"*","destinationAddressPrefix":"*","sourcePortRange":"*","destinationPortRange":"*"}}]
		}}],"nextLink":%q}`, nsgID, nsgID+"/securityRules/allow-ports", nsgID+"/defaultSecurityRules/deny-all", next)
		result, err := executor.QueryAll(context.Background(), query)
		if err != nil || result.Status != "ok" || result.Coverage.Planned != 1 || result.Stats.Requests != 2 || len(result.Rows) != 1 {
			t.Fatalf("unexpected normalized Azure NSG query: %+v, %v", result, err)
		}
		row := result.Rows[0]
		attrs := row["attributes"].(map[string]any)
		if attrs["rule_id"] != nsgID+"/securityRules/allow-ports" || attrs["port_from"] != 20 || attrs["port_to"] != 22 || attrs["default_rule"] != false {
			t.Fatalf("unexpected Azure NSG rule: %+v", row)
		}
		defaults, err := executor.Parse(`network_rules | where attributes.default_rule == true | fields attributes.action, attributes.priority`)
		if err != nil {
			t.Fatal(err)
		}
		defaultResult, err := executor.QueryAll(context.Background(), defaults)
		if err != nil || defaultResult.Status != "ok" || len(defaultResult.Rows) != 1 || defaultResult.Rows[0]["attributes.action"] != "deny" || defaultResult.Rows[0]["attributes.priority"] != 65500 {
			t.Fatalf("default NSG rule was not preserved: %+v, %v", defaultResult, err)
		}

		networkResponse = strings.Replace(networkResponse, "https://management.azure.com", "https://invalid.example", 1)
		result, err = executor.QueryAll(context.Background(), query)
		if err != nil || result.Status != "failed" || len(result.Errors) != 1 || result.Errors[0].Code != "invalid_provider_response" || result.Stats.Requests != 1 {
			t.Fatalf("unexpected Azure NSG result with an alien continuation link: %+v, %v", result, err)
		}
		networkResponse = fmt.Sprintf(`{"value":[{"id":%q,"location":"eastasia","properties":{"securityRules":[]}}]}`, nsgID)
		result, err = executor.QueryAll(context.Background(), query)
		if err != nil || result.Status != "partial" || !result.Stats.Truncated || result.Coverage.Incomplete != 1 || len(result.Rows) != 0 || len(result.Errors) != 1 || result.Errors[0].Scope != "sub-a" {
			t.Fatalf("missing Azure defaults were treated as a clean scan: %+v, %v", result, err)
		}
	})
}

func TestAzureInstanceDetailUsesFixedManagementEndpointAndSubscriptionAllowlist(t *testing.T) {
	authority := httptest.NewTLSServer(nil)
	t.Cleanup(authority.Close)
	useAzureTestAuthority(t, authority)
	t.Setenv("AZURE_AUTHORITY_HOST", authority.URL)
	t.Setenv("MCP_TEST_AZURE_TENANT", "adfs")
	t.Setenv("MCP_TEST_AZURE_CLIENT", "client")
	t.Setenv("MCP_TEST_AZURE_SECRET", "secret")
	authority.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, ".well-known/openid-configuration") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, fmt.Sprintf(`{"authorization_endpoint":%q,"issuer":%q,"token_endpoint":%q}`, authority.URL+"/adfs/v2.0", authority.URL+"/adfs/v2.0", authority.URL+"/adfs/oauth2/v2.0/token"))
			return
		}
		if strings.HasSuffix(request.URL.Path, "/oauth2/v2.0/token") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"azure-token","token_type":"Bearer","expires_in":3600}`)
			return
		}
		http.NotFound(w, request)
	})
	authorityTransport := authority.Client().Transport
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	payload := `{"id":"/subscriptions/sub-a/resourceGroups/rg-a/providers/Microsoft.Compute/virtualMachines/web-1","name":"web-1","location":"eastasia","properties":{"provisioningState":"Succeeded","hardwareProfile":{"vmSize":"Standard_D2"},"storageProfile":{"osDisk":{"osType":"Linux"}}}}`
	var managementRequest *http.Request
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host == strings.TrimPrefix(authority.URL, "https://") {
			return authorityTransport.RoundTrip(request)
		}
		if request.URL.Host == "login.microsoftonline.com" {
			return shared.ProviderTestHTTPResponse(request, `{"access_token":"azure-token","token_type":"Bearer","expires_in":3600}`), nil
		}
		if request.URL.Host != "management.azure.com" {
			return nil, fmt.Errorf("unexpected Azure detail host %q", request.URL.Host)
		}
		managementRequest = request.Clone(request.Context())
		return shared.ProviderTestHTTPResponse(request, payload), nil
	})
	adapter := &azureAdapter{
		name: "azure-prod",
		profile: config.Profile{
			Credential: config.Credential{Source: "env", Env: map[string]string{
				"AZURE_TENANT_ID":     "MCP_TEST_AZURE_TENANT",
				"AZURE_CLIENT_ID":     "MCP_TEST_AZURE_CLIENT",
				"AZURE_CLIENT_SECRET": "MCP_TEST_AZURE_SECRET",
			}},
			Scopes: config.Scopes{Subscriptions: []string{"sub-a"}},
		},
	}
	page, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: "azure.compute.virtual_machines.get", Params: map[string]any{"subscription_id": "sub-a", "resource_group": "rg-a", "name": "web-1"}})
	if err != nil {
		t.Fatalf("Azure detail NativeRead() error = %v", err)
	}
	if managementRequest == nil || managementRequest.Method != http.MethodGet {
		t.Fatalf("Azure detail request = %#v, want fixed GET endpoint", managementRequest)
	}
	wantPath := "/subscriptions/sub-a/resourceGroups/rg-a/providers/Microsoft.Compute/virtualMachines/web-1"
	if managementRequest.URL.Path != wantPath || managementRequest.URL.Query().Get("api-version") != "2024-03-01" {
		t.Fatalf("Azure detail URL = %s, want path %s and api-version 2024-03-01", managementRequest.URL, wantPath)
	}
	if managementRequest.Header.Get("Authorization") != "Bearer azure-token" {
		t.Fatalf("Azure detail Authorization = %q, want bearer token", managementRequest.Header.Get("Authorization"))
	}
	if len(page.Rows) != 1 || page.Rows[0]["id"] == "" || page.Rows[0]["state"] != "succeeded" || page.Rows[0]["scope"].(map[string]any)["subscription_id"] != "sub-a" {
		t.Fatalf("Azure detail page = %#v, want normalized instance row", page)
	}
	if _, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: "azure.compute.virtual_machines.get", Params: map[string]any{"subscription_id": "sub-b", "resource_group": "rg-a", "name": "web-1"}}); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("Azure detail outside subscription allowlist error = %#v, want scope_not_allowed", err)
	}
	payload = strings.Replace(payload, "/subscriptions/sub-a/", "/subscriptions/sub-b/", 1)
	page, err = adapter.NativeRead(t.Context(), provider.NativeRequest{Operation: "azure.compute.virtual_machines.get", Params: map[string]any{"subscription_id": "sub-a", "resource_group": "rg-a", "name": "web-1"}})
	if !shared.HasProviderErrorCode(err, "invalid_provider_response") || len(page.Rows) != 0 {
		t.Fatalf("different ARM subscription in response: %+v %v", page, err)
	}
}

func TestAzureIAMProductUsesAuthorizationResourcesQuery(t *testing.T) {
	authority := httptest.NewTLSServer(nil)
	t.Cleanup(authority.Close)
	useAzureTestAuthority(t, authority)
	t.Setenv("AZURE_AUTHORITY_HOST", authority.URL)
	authority.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, ".well-known/openid-configuration") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, fmt.Sprintf(`{"authorization_endpoint":%q,"issuer":%q,"token_endpoint":%q}`, authority.URL+"/adfs/v2.0", authority.URL+"/adfs/v2.0", authority.URL+"/adfs/oauth2/v2.0/token"))
			return
		}
		if strings.HasSuffix(request.URL.Path, "/oauth2/v2.0/token") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"azure-token","token_type":"Bearer","expires_in":3600}`)
			return
		}
		http.NotFound(w, request)
	})
	t.Setenv("CLOUDINQUIRE_TEST_AZURE_TENANT", "adfs")
	t.Setenv("CLOUDINQUIRE_TEST_AZURE_CLIENT", "client")
	t.Setenv("CLOUDINQUIRE_TEST_AZURE_SECRET", "secret")
	oldTransport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = oldTransport })
	var graphBody map[string]any
	var graphReply string
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host == "login.microsoftonline.com" {
			return shared.ProviderTestHTTPResponse(request, `{"access_token":"azure-token","token_type":"Bearer","expires_in":3600}`), nil
		}
		if request.URL.Host != "management.azure.com" {
			return nil, fmt.Errorf("unexpected Azure request host %q", request.URL.Host)
		}
		body, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(body, &graphBody); err != nil {
			return nil, err
		}
		if graphReply != "" {
			return shared.ProviderTestHTTPResponse(request, graphReply), nil
		}
		return shared.ProviderTestHTTPResponse(request, `{"data":[{"id":"/subscriptions/sub-1/providers/Microsoft.Authorization/roleAssignments/role-1","name":"role-1","type":"Microsoft.Authorization/roleAssignments","location":"eastasia","subscriptionId":"sub-1","resourceGroup":"rg","properties":{"principalId":"principal-1","principalType":"User","roleDefinitionId":"role-definition-1","scope":"/subscriptions/sub-1"}}],"$skipToken":"azure-next","totalRecords":1}`), nil
	})
	adapter := &azureAdapter{
		name: "azure-prod",
		profile: config.Profile{
			Credential: config.Credential{Source: "env", Env: map[string]string{
				"AZURE_TENANT_ID":     "CLOUDINQUIRE_TEST_AZURE_TENANT",
				"AZURE_CLIENT_ID":     "CLOUDINQUIRE_TEST_AZURE_CLIENT",
				"AZURE_CLIENT_SECRET": "CLOUDINQUIRE_TEST_AZURE_SECRET",
			}},
			Scopes: config.Scopes{Subscriptions: []string{"sub-1"}},
		},
	}
	operation := shared.NativeProductOperationName(model.ProviderAzure, shared.NativeProductCatalog[4])
	page, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: operation, Params: map[string]any{"subscriptions": []string{"sub-1"}}})
	if err != nil {
		t.Fatalf("Azure IAM product NativeRead() error = %v", err)
	}
	query, _ := graphBody["query"].(string)
	if !strings.HasPrefix(query, "AuthorizationResources") {
		t.Fatalf("Azure IAM Resource Graph query = %q, want AuthorizationResources source", query)
	}
	if len(page.Rows) != 1 || page.Rows[0]["domain"] != "iam" || page.Rows[0]["kind"] != "binding" || page.NextToken != "azure-next" || page.Scanned != 1 || page.Requests != 1 {
		t.Fatalf("Azure IAM product page = %#v, want one IAM binding with cursor/stats", page)
	}
	graphReply = `{"data":[],"totalRecords":0}`
	req := provider.NativeRequest{Operation: azureResourcesOperation, Region: "eastasia"}
	if _, err := adapter.NativeRead(t.Context(), req); err != nil || !strings.Contains(fmt.Sprint(graphBody["query"]), "location =~ 'eastasia'") {
		t.Errorf("regional inventory query = %v, err=%v", graphBody["query"], err)
	}
	req.Params = map[string]any{"location": "westus"}
	if _, err := adapter.NativeRead(t.Context(), req); !shared.HasProviderErrorCode(err, "invalid_parameter") {
		t.Errorf("conflicting inventory locations: %v", err)
	}
	for _, tc := range []struct {
		metadata, token string
		incomplete      bool
	}{
		{`"resultTruncated":"true"`, "", true},
		{`"resultTruncated":true`, "", true},
		{`"totalRecords":2`, "", true},
		{`"totalRecords":2,"$skipToken":"next"`, "", false},
		{`"totalRecords":2,"resultTruncated":"false"`, "next", false},
	} {
		graphReply = `{"data":[{"id":"vm","subscriptionId":"sub-1","type":"microsoft.compute/virtualmachines"}],` + tc.metadata + `}`
		page, err := adapter.Query(t.Context(), provider.QueryRequest{Source: model.SourceResources, PageToken: tc.token})
		if err != nil || len(page.Rows) != 1 || (page.Incomplete != nil) != tc.incomplete || page.Incomplete != nil && page.Incomplete.Code != "upstream_result_limit" {
			t.Errorf("metadata %s, token %q: page %+v, err %v", tc.metadata, tc.token, page, err)
		}
	}
}

func TestEscapeKQL(t *testing.T) {
	for _, tt := range []struct {
		name string
		in   string
		want string
	}{
		{name: "backslash quote and statement marker", in: `a\'; Resources`, want: `a\\\'; Resources`},
		{name: "plain", in: `plain`, want: `plain`},
		{name: "ordinary quote", in: `O'Reilly`, want: `O\'Reilly`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := escapeKQL(tt.in); got != tt.want {
				t.Fatalf("escapeKQL(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}
