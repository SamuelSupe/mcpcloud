package volcengine

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	volctos "github.com/volcengine/ve-tos-golang-sdk/v2/tos"
	volctosenum "github.com/volcengine/ve-tos-golang-sdk/v2/tos/enum"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func TestVolcengineMetricWindowFiltersRoundedPoints(t *testing.T) {
	t.Setenv("VOLCENGINE_ACCESS_KEY_ID", "ve-ak")
	t.Setenv("VOLCENGINE_SECRET_ACCESS_KEY", "ve-sk")
	start := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	end := start.Add(time.Minute)
	previous := http.DefaultClient
	t.Cleanup(func() { http.DefaultClient = previous })
	http.DefaultClient = &http.Client{Transport: shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"Result":{"Data":{"MetricDataResults":[{"DataPoints":[{"Timestamp":%d,"Value":9},{"Timestamp":%d,"Value":3},{"Timestamp":%d,"Value":7}]}]}}}`, start.Unix()-60, start.Unix(), end.Unix())), nil
	})}
	a := newVolcengineAdapter("test", config.Profile{Provider: model.ProviderVolcengine, Credential: config.Credential{Source: "env"}, Scopes: config.Scopes{Accounts: []string{"2100000001"}}})
	p, err := a.queryMetrics(t.Context(), provider.QueryRequest{Metrics: []string{"VCM_ECS::Instance::CpuTotal_Max?InstanceId=ins-test"}, Start: &start, End: &end, Step: time.Minute, Limit: 1})
	if err != nil || len(p.Rows) != 1 || p.Rows[0]["value"] != 3.0 {
		t.Fatalf("window returned %d points, err=%v", len(p.Rows), err)
	}
}

func TestVolcengineSessionNeverMutatedByConcurrentOpenGroupRules(t *testing.T) {
	t.Setenv("VOLCENGINE_ACCESS_KEY_ID", "ve-ak")
	t.Setenv("VOLCENGINE_SECRET_ACCESS_KEY", "ve-sk")

	a := newVolcengineAdapter("ve-race", config.Profile{
		Provider:   model.ProviderVolcengine,
		Credential: config.Credential{Source: "env"},
		Scopes:     config.Scopes{Accounts: []string{"2100000001"}},
		Regions:    []string{"cn-beijing"},
	})

	sessBefore, err := a.session("cn-beijing", "op")
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	origClient := sessBefore.Config.HTTPClient
	if origClient == nil || origClient.CheckRedirect == nil {
		t.Fatal("cached session must start with redirect-disabled SafeHTTPClient")
	}

	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			_, err := a.openGroupRules(ctx, shared.GroupRuleTarget{
				Op:      "volcengine.vpc.describe_security_group_attributes",
				Cloud:   model.ProviderVolcengine,
				Profile: a.name,
				Region:  "cn-beijing",
				Account: "2100000001",
			})
			if err != nil {
				t.Errorf("openGroupRules: %v", err)
			}
			// Concurrent reader simulating another regional service using the shared session.
			s, err := a.session("cn-beijing", "op2")
			if err != nil {
				t.Errorf("session: %v", err)
				return
			}
			if s.Config.HTTPClient != origClient {
				t.Errorf("cached session HTTPClient was mutated: %p != %p", s.Config.HTTPClient, origClient)
			}
		})
	}
	wg.Wait()
	if sessBefore.Config.HTTPClient != origClient || sessBefore.Config.HTTPClient.CheckRedirect == nil {
		t.Fatal("cached session HTTPClient or CheckRedirect was corrupted")
	}
}

func TestVolcengineTOSConfigurationFullControlACL(t *testing.T) {
	a := &volcengineAdapter{name: "ve-tos"}
	acl := &volctos.GetBucketACLOutput{
		Grants: []volctos.GrantV2{{
			GranteeV2:  volctos.GranteeV2{Canned: volctosenum.CannedAllUsers},
			Permission: volctosenum.PermissionFullControl,
		}},
	}
	row := a.volcengineTOSConfigurationRow("pub-bucket", acl, nil, nil, nil, "cn-beijing", "2100000001")
	posture := row["attributes"].(map[string]any)["posture"].(map[string]any)
	if posture["public_read"] != true || posture["public_write"] != true {
		t.Fatalf("AllUsers FULL_CONTROL must set public_read=true and public_write=true, got %+v", posture)
	}

	// READ_ACP / WRITE_ACP must not falsely trigger public_read / public_write.
	acpOnly := &volctos.GetBucketACLOutput{
		Grants: []volctos.GrantV2{{
			GranteeV2:  volctos.GranteeV2{Canned: volctosenum.CannedAllUsers},
			Permission: volctosenum.PermissionReadAcp,
		}},
	}
	row2 := a.volcengineTOSConfigurationRow("acp-bucket", acpOnly, nil, nil, nil, "cn-beijing", "2100000001")
	posture2 := row2["attributes"].(map[string]any)["posture"].(map[string]any)
	if posture2["public_read"] != false || posture2["public_write"] != false {
		t.Fatalf("READ_ACP must not set public_read/public_write: %+v", posture2)
	}
}
