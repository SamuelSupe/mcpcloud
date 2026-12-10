//go:build !no_aws && !no_gcp && !no_azure && !no_alibaba && !no_huawei && !no_tencent && !no_volcengine

package providers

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
	"testing"
)

func TestTencentAuditPostureRetainsEarlierPagesWhenTotalChanges(t *testing.T) {
	t.Setenv("TENCENTCLOUD_SECRET_ID", "fixture")
	t.Setenv("TENCENTCLOUD_SECRET_KEY", "fixture")
	const account, region = "123456789012", "ap-guangzhou"
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	changed := false
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Host + "/" + req.Header.Get("X-TC-Action") {
		case "sts.tencentcloudapi.com/GetCallerIdentity":
			return shared.ProviderTestHTTPResponse(req, `{"Response":{"AccountId":"`+account+`"}}`), nil
		case "cloudaudit.tencentcloudapi.com/DescribeAuditTracks":
			var params struct{ PageNumber, PageSize int }
			if err := json.NewDecoder(req.Body).Decode(&params); err != nil || params.PageSize != 10 ||
				(params.PageNumber != 1 && params.PageNumber != 2) || req.Header.Get("X-TC-Region") != region {
				return nil, fmt.Errorf("unexpected CloudAudit scope or pagination: %+v", params)
			}
			total, count := 11, 10
			if params.PageNumber == 2 {
				count = 1
				if changed {
					total, count = 12, 2
				}
			}
			tracks := make([]map[string]any, count)
			for i := range tracks {
				id := (params.PageNumber-1)*10 + i + 1
				tracks[i] = map[string]any{"TrackId": id, "Name": fmt.Sprintf("trail-%02d", id), "Status": 1, "TrackForAllMembers": 1}
			}
			body, err := json.Marshal(map[string]any{"Response": map[string]any{"TotalCount": total, "Tracks": tracks}})
			if err != nil {
				return nil, err
			}
			return shared.ProviderTestHTTPResponse(req, string(body)), nil
		default:
			return nil, fmt.Errorf("unexpected audit request to %s", req.URL.Host)
		}
	})
	cfg := config.Default()
	cfg.Profiles = map[string]config.Profile{"tencent-prod": {
		Provider: model.ProviderTencent, Credential: config.Credential{Source: "env"},
		Scopes: config.Scopes{Accounts: []string{account}}, Regions: []string{region}, Services: []string{"logging"},
	}}
	registry, err := provider.FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	executor := engine.New(registry, cfg.Limits)
	query, err := executor.Parse(`audit_posture | sort name asc | fields id, attributes.posture.organization_trail, attributes.evidence.delivery_status`)
	if err != nil {
		t.Fatal(err)
	}
	result, err := executor.QueryAll(context.Background(), query)
	if err != nil || result.Status != "ok" || len(result.Rows) != 11 || result.Stats.Requests != 4 ||
		result.Rows[10]["id"] != "11" || result.Rows[10]["attributes.posture.organization_trail"] != true ||
		result.Rows[10]["attributes.evidence.delivery_status"] != "not_collected" {
		t.Fatalf("unexpected multi-page audit query: %+v %v", result, err)
	}
	changed = true
	result, err = executor.QueryAll(context.Background(), query)
	if err != nil || result.Status != "partial" || len(result.Rows) != 10 ||
		len(result.Errors) != 1 || result.Errors[0].Code != "invalid_provider_response" {
		t.Fatalf("changed CloudAudit total did not preserve partial results: %+v %v", result, err)
	}
}
