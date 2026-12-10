package huawei

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/engine"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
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

func TestHuaweiRDSPostureReadsExplicitSSLStateAndFollowsOffset(t *testing.T) {
	const project = "97b026aa9cc4417888c14c84a1ad9860"
	t.Setenv("HUAWEICLOUD_SDK_AK", "synthetic")
	t.Setenv("HUAWEICLOUD_SDK_SK", "synthetic")
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "rds.cn-north-4.myhuaweicloud.com" || r.Method != http.MethodGet || r.Header.Get("Authorization") == "" {
			return nil, fmt.Errorf("unexpected Huawei RDS request: %s %s", r.Method, r.URL)
		}
		if r.URL.Path == "/v3/"+project+"/backups" {
			if r.URL.Query().Get("instance_id") == "db-unknown" {
				return shared.ProviderTestHTTPResponse(r, `{"total_count":1,"backups":[{"instance_id":"db-unknown","type":"auto","status":"FAILED"}]}`), nil
			}
			if r.URL.Query().Get("instance_id") != "db-checked" {
				return nil, fmt.Errorf("unexpected Huawei backup target: %s", r.URL)
			}
			switch r.URL.Query().Get("offset") {
			case "0":
				return shared.ProviderTestHTTPResponse(r, `{"total_count":3,"backups":[{"instance_id":"db-checked","type":"incremental","status":"COMPLETED","end_time":"2026-11-06T08:00:00+0800"}]}`), nil
			case "1":
				return shared.ProviderTestHTTPResponse(r, `{"total_count":3,"backups":[{"instance_id":"db-checked","type":"manual","status":"COMPLETED","end_time":"2026-11-04T08:00:00+0800"},{"instance_id":"db-checked","type":"auto","status":"COMPLETED","end_time":"2026-11-03T08:00:00+0800"}]}`), nil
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
		return shared.ProviderTestHTTPResponse(r, body), nil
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
