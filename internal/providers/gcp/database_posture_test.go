package gcp

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/engine"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"slices"
	"strings"
	"testing"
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
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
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
				return shared.ProviderTestHTTPResponse(r, `{"nextPageToken":"plan-next"}`), nil
			case "plan-next":
				return shared.ProviderTestHTTPResponse(r, `{"backupPlanAssociations":[{"name":"projects/project-a/locations/us-east1/backupPlanAssociations/plan-one","resource":"projects/project-a/instances/db-unknown","state":"ACTIVE","rulesConfigInfo":[{"ruleId":"daily","lastSuccessfulBackupConsistencyTime":"2026-11-05T01:00:00+01:00"}]}]}`), nil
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
				return shared.ProviderTestHTTPResponse(r, `{"kind":"sql#backupRunsList"}`), nil
			case instancePath + "/db-cleartext/backupRuns":
				switch r.URL.Query().Get("pageToken") {
				case "":
					return shared.ProviderTestHTTPResponse(r, `{"items":[{"status":"FAILED","endTime":"2026-11-05T12:00:00Z"},{"status":"SUCCESSFUL","type":"AUTOMATED","endTime":"2026-11-03T00:00:00Z"}],"nextPageToken":"backup-next"}`), nil
				case "backup-next":
					return shared.ProviderTestHTTPResponse(r, `{"items":[{"instance":"db-cleartext","status":"SUCCESSFUL","type":"ON_DEMAND","endTime":"2026-11-04T01:00:00+01:00"}]}`), nil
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
		return shared.ProviderTestHTTPResponse(r, body), nil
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
