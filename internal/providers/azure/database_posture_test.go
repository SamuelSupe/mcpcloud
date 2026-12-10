package azure

import (
	"context"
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
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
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
					response := shared.ProviderTestHTTPResponse(r, `{}`)
					response.StatusCode = http.StatusForbidden
					return response, nil
				}
				return shared.ProviderTestHTTPResponse(r, `{"value":[`+item("last", "2026-11-04T02:00:00+02:00")+`]}`), nil
			}
			link := "https://management.azure.com" + path + "?api-version=2025-08-01&$skiptoken=next"
			if wrongBackupCursor {
				link = strings.Replace(link, "db-checked", "db-outside", 1)
			}
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"value":[%s],"nextLink":%q}`, item("first", "2026-11-03T00:00:00Z"), link)), nil
		}
		if r.URL.Path == serverBase+"db-unknown/backups" {
			return shared.ProviderTestHTTPResponse(r, `{"value":[]}`), nil
		}
		if r.URL.Path != listPath || r.URL.Query().Get("api-version") != "2024-08-01" {
			return nil, fmt.Errorf("unexpected Azure PostgreSQL request: %s", r.URL)
		}
		if r.URL.Query().Get("$skiptoken") != "" {
			if denied {
				response := shared.ProviderTestHTTPResponse(r, `{}`)
				response.StatusCode = http.StatusForbidden
				return response, nil
			}
			return shared.ProviderTestHTTPResponse(r, `{"value":[`+server("db-unknown", "eastasia", `{}`)+`]}`), nil
		}
		cursor := "https://management.azure.com" + listPath + "?api-version=2024-08-01&$skiptoken=db-next"
		if wrongSubscription {
			cursor = strings.Replace(cursor, "sub-a", "sub-b", 1)
		}
		known := server("db-checked", "East Asia", `{"network":{"publicNetworkAccess":"Disabled"},"dataEncryption":{"type":"AzureKeyVault","primaryKeyURI":"omit-key-id"},"backup":{"backupRetentionDays":7,"earliestRestoreDate":"2026-01-01T00:00:00Z"}}`)
		return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"value":[%s,%s],"nextLink":%q}`, known, server("db-outside", "westus", `{}`), cursor)), nil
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
