package providers

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"mcpcloud/internal/config"
	"mcpcloud/internal/engine"
	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

func queryDatabasePosture(t *testing.T, profile config.Profile, dsl string, maxRequests ...int) model.QueryResult {
	t.Helper()
	cfg := config.Default()
	if len(maxRequests) != 0 {
		cfg.Limits.MaxProviderRequests = maxRequests[0]
	}
	cfg.Profiles = map[string]config.Profile{"db": profile}
	registry, err := provider.FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	exec := engine.New(registry, cfg.Limits)
	query, err := exec.Parse(dsl)
	if err != nil {
		t.Fatal(err)
	}
	result, err := exec.QueryAll(context.Background(), query)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func testCloudSQLPosture(t *testing.T, profile config.Profile) {
	profile.Provider = model.ProviderGCP
	profile.Scopes.Organizations = []string{"12345"}
	profile.Regions = []string{"us-east1"}
	profile.Services = []string{"sqladmin"}
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	const tlsFields = `fields id, attributes.posture, attributes.evidence`
	var warn, readBackups bool
	const instancePath = "/sql/v1beta4/projects/project-a/instances"
	http.DefaultTransport = providerTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "oauth2.googleapis.com" {
			return previous.RoundTrip(r)
		}
		if r.URL.Host == "backupdr.googleapis.com" && readBackups {
			if r.URL.Path != "/v1/projects/project-a/locations/us-east1/backupPlanAssociations:fetchForResourceType" ||
				r.URL.Query().Get("filter") != `resource = "projects/project-a/instances/db-unknown"` || r.URL.Query().Get("pageSize") != "1" {
				return nil, fmt.Errorf("unexpected Backup and DR plan request: %s", r.URL)
			}
			switch r.URL.Query().Get("pageToken") {
			case "":
				return providerTestHTTPResponse(r, `{"nextPageToken":"plan-next"}`), nil
			case "plan-next":
				return providerTestHTTPResponse(r, `{"backupPlanAssociations":[{"name":"projects/project-a/locations/us-east1/backupPlanAssociations/plan-one","resource":"projects/project-a/instances/db-unknown","state":"ACTIVE","rulesConfigInfo":[{"ruleId":"daily","lastSuccessfulBackupConsistencyTime":"2026-11-05T01:00:00+01:00"}]}]}`), nil
			}
		}
		if r.URL.Host != "sqladmin.googleapis.com" || r.Method != http.MethodGet {
			return nil, fmt.Errorf("unexpected Cloud SQL request: %s %s", r.Method, r.URL)
		}
		if r.URL.Path != instancePath {
			if !readBackups {
				return nil, fmt.Errorf("unexpected backup request without include backups: %s", r.URL)
			}
			switch r.URL.Path {
			case instancePath + "/db-required/backupRuns":
				return providerTestHTTPResponse(r, `{"kind":"sql#backupRunsList"}`), nil
			case instancePath + "/db-cleartext/backupRuns":
				switch r.URL.Query().Get("pageToken") {
				case "":
					return providerTestHTTPResponse(r, `{"items":[{"status":"FAILED","endTime":"2026-11-05T12:00:00Z"},{"status":"SUCCESSFUL","type":"AUTOMATED","endTime":"2026-11-03T00:00:00Z"}],"nextPageToken":"backup-next"}`), nil
				case "backup-next":
					return providerTestHTTPResponse(r, `{"items":[{"instance":"db-cleartext","status":"SUCCESSFUL","type":"ON_DEMAND","endTime":"2026-11-04T01:00:00+01:00"}]}`), nil
				}
			}
			return nil, fmt.Errorf("unexpected Cloud SQL backup request: %s", r.URL)
		}
		var body string
		switch r.URL.Query().Get("pageToken") {
		case "":
			body = `{"items":[{"name":"db-required","region":"us-east1","project":"project-a","settings":{"ipConfiguration":{"sslMode":"ENCRYPTED_ONLY","requireSsl":false}}},{"name":"db-outside","region":"us-west1","project":"project-a"}],"nextPageToken":"sql-next"}`
		case "sql-next":
			body = `{"items":[{"name":"db-unknown","region":"us-east1","project":"project-a","settings":{"backupConfiguration":{"backupTier":"ENHANCED","enabled":false,"backupRetentionSettings":{"retainedBackups":3}}}},{"name":"db-cleartext","region":"us-east1","project":"project-a","diskEncryptionConfiguration":{"kmsKeyName":"omit-key-id"},"settings":{"backupConfiguration":{"enabled":true,"pointInTimeRecoveryEnabled":true,"transactionLogRetentionDays":6,"backupRetentionSettings":{"retentionUnit":"COUNT","retainedBackups":9}},"ipConfiguration":{"ipv4Enabled":true,"sslMode":"ALLOW_UNENCRYPTED_AND_ENCRYPTED","requireSsl":true,"authorizedNetworks":[{"value":"192.0.2.1/24"},{"value":"0.0.0.0/0","expirationTime":"2000-01-01T00:00:00Z"}]}}}]}`
			if warn {
				body = strings.TrimSuffix(body, "}") + `,"warnings":[{"code":"REGION_UNREACHABLE","region":"us-east1"}]}`
			}
		default:
			return nil, fmt.Errorf("unexpected Cloud SQL page token: %s", r.URL)
		}
		return providerTestHTTPResponse(r, body), nil
	})
	result := queryDatabasePosture(t, profile, `database_posture | where attributes.posture.transport_encryption_required == false | `+tlsFields)
	if result.Status != "ok" || result.Coverage.Planned != 1 || result.Stats.Requests != 2 || len(result.Rows) != 1 || result.Rows[0]["id"] != "db-cleartext" {
		t.Fatalf("the cleartext query must exclude unsupported, missing and encrypted cases: %+v", result)
	}
	posture := result.Rows[0]["attributes.posture"].(map[string]any)
	cidrs, _ := posture["allowed_source_cidrs"].([]string)
	if !slices.Equal(cidrs, []string{"192.0.2.0/24"}) || posture["backup_retention_count"] != 9 || posture["pitr_log_retention_days"] != 6 || posture["backup_retention_days"] != nil || posture["customer_managed_encryption_key_enabled"] != true {
		t.Fatalf("incorrect Cloud SQL backup or network evidence: %+v", posture)
	}
	warn = true
	result = queryDatabasePosture(t, profile, `database_posture | sort id asc | `+tlsFields)
	if result.Status != "partial" || len(result.Errors) != 1 || result.Errors[0].Scope != "projects/project-a" || !result.Errors[0].Retryable || len(result.Rows) != 3 || result.Rows[2]["id"] != "db-unknown" {
		t.Fatalf("expected scoped incomplete inventory with available evidence: %+v", result)
	}
	evidence := result.Rows[2]["attributes.evidence"].(map[string]any)
	if evidence["publicly_accessible"] != "unavailable" || evidence["transport_encryption_required"] != "unavailable" {
		t.Fatalf("missing Cloud SQL fields must retain their evidence state: %+v", evidence)
	}
	enhanced := result.Rows[2]["attributes.posture"].(map[string]any)
	if enhanced["backup_tier"] != "enhanced" || enhanced["backup_enabled"] != nil || enhanced["backup_retention_count"] != nil || evidence["backup_enabled"] != "not_collected" {
		t.Fatalf("Cloud SQL instance settings must not be used to assess an enhanced backup plan: %+v (%+v)", enhanced, evidence)
	}

	warn, readBackups = false, true
	const backupQuery = `database_posture | include backups | sort id asc | fields id, attributes.posture.last_successful_backup_at, attributes.evidence.last_successful_backup_at, attributes.posture.last_successful_backup_consistency_at, attributes.evidence.last_successful_backup_consistency_at`
	result = queryDatabasePosture(t, profile, backupQuery)
	if result.Status != "ok" || result.Stats.Requests != 7 || result.Stats.Scanned != 8 || len(result.Rows) != 3 || len(result.Errors) != 0 {
		t.Fatalf("expected standard backup runs and enhanced backup plan pages: %+v", result)
	}
	if result.Rows[0]["attributes.posture.last_successful_backup_at"] != "2026-11-04T00:00:00Z" || result.Rows[1]["attributes.evidence.last_successful_backup_at"] != "no_successful_backup" || result.Rows[2]["attributes.evidence.last_successful_backup_at"] != "not_collected" || result.Rows[2]["attributes.posture.last_successful_backup_consistency_at"] != "2026-11-05T00:00:00Z" || result.Rows[2]["attributes.evidence.last_successful_backup_consistency_at"] != "collected" {
		t.Fatalf("incorrect latest backup or evidence states: %+v", result.Rows)
	}
	result = queryDatabasePosture(t, profile, backupQuery, 4)
	if result.Status != "partial" || !result.Stats.Truncated || result.Stats.Requests != 4 || len(result.Rows) != 3 || len(result.Errors) != 2 ||
		result.Rows[0]["attributes.posture.last_successful_backup_at"] != nil || result.Rows[0]["attributes.evidence.last_successful_backup_at"] != "unavailable" {
		t.Fatalf("the backup budget must suppress provisional timestamps and preserve inventory rows: %+v", result)
	}
}

func testAzureDatabasePosture(t *testing.T, profile config.Profile) {
	profile.Provider = model.ProviderAzure
	profile.Regions = []string{"eastasia"}
	profile.Services = []string{"database"}
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	const listPath = "/subscriptions/sub-a/providers/Microsoft.DBforPostgreSQL/flexibleServers"
	const serverBase = "/subscriptions/sub-a/resourceGroups/rg-a/providers/Microsoft.DBforPostgreSQL/flexibleServers/"
	server := func(id, region, properties string) string {
		return fmt.Sprintf(`{"id":%q,"name":%q,"location":%q,"properties":%s}`, "/subscriptions/sub-a/resourceGroups/rg-a/providers/Microsoft.DBforPostgreSQL/flexibleServers/"+id, id, region, properties)
	}
	var wrongSubscription, denied, denyBackup, wrongBackupCursor bool
	http.DefaultTransport = providerTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "management.azure.com" {
			return previous.RoundTrip(r)
		}
		if r.URL.Path == serverBase+"db-checked/backups" && r.URL.Query().Get("api-version") == "2025-08-01" {
			const path = serverBase + "db-checked/backups"
			item := func(name, completed string) string {
				return fmt.Sprintf(`{"id":%q,"name":%q,"properties":{"completedTime":%q}}`, path+"/"+name, name, completed)
			}
			if r.URL.Query().Get("$skiptoken") != "" {
				if denyBackup {
					response := providerTestHTTPResponse(r, `{}`)
					response.StatusCode = http.StatusForbidden
					return response, nil
				}
				return providerTestHTTPResponse(r, `{"value":[`+item("last", "2026-11-04T02:00:00+02:00")+`]}`), nil
			}
			link := "https://management.azure.com" + path + "?api-version=2025-08-01&$skiptoken=next"
			if wrongBackupCursor {
				link = strings.Replace(link, "db-checked", "db-outside", 1)
			}
			return providerTestHTTPResponse(r, fmt.Sprintf(`{"value":[%s],"nextLink":%q}`, item("first", "2026-11-03T00:00:00Z"), link)), nil
		}
		if r.URL.Path == serverBase+"db-unknown/backups" {
			return providerTestHTTPResponse(r, `{"value":[]}`), nil
		}
		if r.URL.Path != listPath || r.URL.Query().Get("api-version") != "2024-08-01" {
			return nil, fmt.Errorf("unexpected Azure PostgreSQL request: %s", r.URL)
		}
		if r.URL.Query().Get("$skiptoken") != "" {
			if denied {
				response := providerTestHTTPResponse(r, `{}`)
				response.StatusCode = http.StatusForbidden
				return response, nil
			}
			return providerTestHTTPResponse(r, `{"value":[`+server("db-unknown", "eastasia", `{}`)+`]}`), nil
		}
		cursor := "https://management.azure.com" + listPath + "?api-version=2024-08-01&$skiptoken=db-next"
		if wrongSubscription {
			cursor = strings.Replace(cursor, "sub-a", "sub-b", 1)
		}
		known := server("db-checked", "East Asia", `{"network":{"publicNetworkAccess":"Disabled"},"dataEncryption":{"type":"AzureKeyVault","primaryKeyURI":"omit-key-id"},"backup":{"backupRetentionDays":7,"earliestRestoreDate":"2026-01-01T00:00:00Z"}}`)
		return providerTestHTTPResponse(r, fmt.Sprintf(`{"value":[%s,%s],"nextLink":%q}`, known, server("db-outside", "westus", `{}`), cursor)), nil
	})
	result := queryDatabasePosture(t, profile, `database_posture | sort name asc`)
	if result.Status != "ok" || result.Coverage.Planned != 1 || result.Stats.Requests != 2 || len(result.Rows) != 2 || result.Rows[0]["name"] != "db-checked" || result.Rows[1]["name"] != "db-unknown" {
		t.Fatalf("expected one subscription walk with both in-scope pages: %+v", result)
	}
	attrs := result.Rows[0]["attributes"].(map[string]any)
	posture, evidence := attrs["posture"].(map[string]any), attrs["evidence"].(map[string]any)
	if posture["publicly_accessible"] != false || posture["customer_managed_encryption_key_enabled"] != true || posture["backup_retention_days"] != 7 || evidence["last_successful_backup_at"] != "not_collected" {
		t.Fatalf("incorrect Azure PostgreSQL evidence: %+v", attrs)
	}
	const history = `database_posture | include backups | sort name asc | fields name, attributes.posture.last_successful_backup_at, attributes.evidence.last_successful_backup_at`
	result = queryDatabasePosture(t, profile, history)
	if result.Status != "ok" || result.Stats.Requests != 5 || len(result.Rows) != 2 || result.Rows[0]["attributes.posture.last_successful_backup_at"] != "2026-11-04T00:00:00Z" {
		t.Fatalf("expected the latest Azure backup across pages: %+v", result)
	}
	denyBackup = true
	result = queryDatabasePosture(t, profile, history)
	if result.Status != "partial" || len(result.Rows) != 2 || len(result.Errors) != 1 || result.Errors[0].Code != "permission_denied" || result.Errors[0].ResourceID != serverBase+"db-checked" ||
		result.Rows[0]["attributes.posture.last_successful_backup_at"] != nil || result.Rows[0]["attributes.evidence.last_successful_backup_at"] != "permission_denied" ||
		result.Rows[1]["attributes.evidence.last_successful_backup_at"] != "no_successful_backup" {
		t.Fatalf("expected independent backup evidence and a scoped denial: %+v", result)
	}
	wrongBackupCursor = true
	result = queryDatabasePosture(t, profile, history)
	if result.Status != "partial" || result.Stats.Requests != 4 || len(result.Errors) != 1 || result.Errors[0].Code != "invalid_provider_response" {
		t.Fatalf("a cross-server backup continuation must be rejected before use: %+v", result)
	}
	denied = true
	result = queryDatabasePosture(t, profile, `database_posture`)
	if result.Status != "partial" || len(result.Rows) != 1 || len(result.Errors) != 1 || result.Errors[0].Code != "permission_denied" || result.Errors[0].Scope != "sub-a" {
		t.Fatalf("expected earlier evidence with a later scoped permission error: %+v", result)
	}
	wrongSubscription = true
	result = queryDatabasePosture(t, profile, `database_posture`)
	if result.Status != "failed" || len(result.Errors) != 1 || result.Errors[0].Code != "invalid_provider_response" || result.Stats.Requests != 1 {
		t.Fatalf("a cross-subscription continuation must be rejected before use: %+v", result)
	}
}

func TestHuaweiRDSPostureReadsExplicitSSLStateAndFollowsOffset(t *testing.T) {
	const project = "97b026aa9cc4417888c14c84a1ad9860"
	t.Setenv("HUAWEICLOUD_SDK_AK", "synthetic")
	t.Setenv("HUAWEICLOUD_SDK_SK", "synthetic")
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	http.DefaultTransport = providerTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "rds.cn-north-4.myhuaweicloud.com" || r.Method != http.MethodGet || r.Header.Get("Authorization") == "" {
			return nil, fmt.Errorf("unexpected Huawei RDS request: %s %s", r.Method, r.URL)
		}
		if r.URL.Path == "/v3/"+project+"/backups" {
			if r.URL.Query().Get("instance_id") == "db-unknown" {
				return providerTestHTTPResponse(r, `{"total_count":1,"backups":[{"instance_id":"db-unknown","type":"auto","status":"FAILED"}]}`), nil
			}
			if r.URL.Query().Get("instance_id") != "db-checked" {
				return nil, fmt.Errorf("unexpected Huawei backup target: %s", r.URL)
			}
			switch r.URL.Query().Get("offset") {
			case "0":
				return providerTestHTTPResponse(r, `{"total_count":3,"backups":[{"instance_id":"db-checked","type":"incremental","status":"COMPLETED","end_time":"2026-11-06T08:00:00+0800"}]}`), nil
			case "1":
				return providerTestHTTPResponse(r, `{"total_count":3,"backups":[{"instance_id":"db-checked","type":"manual","status":"COMPLETED","end_time":"2026-11-04T08:00:00+0800"},{"instance_id":"db-checked","type":"auto","status":"COMPLETED","end_time":"2026-11-03T08:00:00+0800"}]}`), nil
			default:
				return nil, fmt.Errorf("unexpected Huawei backup offset: %s", r.URL)
			}
		}
		if r.URL.Path != "/v3/"+project+"/instances" {
			return nil, fmt.Errorf("unexpected Huawei RDS path: %s", r.URL)
		}
		var body string
		switch r.URL.Query().Get("offset") {
		case "0":
			body = `{"total_count":2,"instances":[{"id":"db-checked","region":"cn-north-4","enable_ssl":false,"public_ips":["192.0.2.1"],"disk_encryption_id":"","backup_strategy":{"keep_days":0}}]}`
		case "1":
			body = `{"total_count":2,"instances":[{"id":"db-unknown","region":"cn-north-4","backup_strategy":{}}]}`
		default:
			return nil, fmt.Errorf("unexpected Huawei RDS offset: %s", r.URL)
		}
		return providerTestHTTPResponse(r, body), nil
	})
	profile := config.Profile{Provider: model.ProviderHuawei, Credential: config.Credential{Source: "env"}, Scopes: config.Scopes{Projects: []string{project}}, Services: []string{"rds"}, Regions: []string{"cn-north-4"}}
	result := queryDatabasePosture(t, profile, `database_posture | sort id asc`)
	if result.Status != "ok" || result.Stats.Requests != 2 || len(result.Rows) != 2 {
		t.Fatalf("expected two pages of Huawei database evidence: %+v", result)
	}
	checked := result.Rows[0]["attributes"].(map[string]any)
	posture := checked["posture"].(map[string]any)
	if posture["transport_encryption_enabled"] != false || posture["transport_encryption_required"] != nil || posture["publicly_accessible"] != true || posture["backup_retention_days"] != int32(0) || posture["encryption_enabled"] != false {
		t.Fatalf("explicit Huawei settings were lost or overstated: %+v", checked)
	}
	unknown := result.Rows[1]["attributes"].(map[string]any)
	evidence := unknown["evidence"].(map[string]any)
	if evidence["transport_encryption_enabled"] != "unavailable" || evidence["backup_retention_days"] != "unavailable" || evidence["transport_encryption_required"] != "not_collected" {
		t.Fatalf("missing Huawei fields were confused with explicit settings: %+v", unknown)
	}
	result = queryDatabasePosture(t, profile, `database_posture | include backups | sort id asc | fields id, attributes.posture.last_successful_backup_at, attributes.evidence.last_successful_backup_at`)
	if result.Status != "ok" || result.Stats.Requests != 5 || len(result.Rows) != 2 || result.Rows[0]["attributes.posture.last_successful_backup_at"] != "2026-11-04T00:00:00Z" ||
		result.Rows[1]["attributes.evidence.last_successful_backup_at"] != "no_successful_backup" {
		t.Fatalf("expected a completed data backup, excluding incremental log evidence and failed jobs: %+v", result)
	}
}
