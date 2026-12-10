package huawei

import (
	"context"
	"errors"
	"fmt"
	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core"
	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/basic"
	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/region"
	ces "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/ces/v1"
	cesmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/ces/v1/model"
	vpc "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v3"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/engine"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHuaweiDCSOffset(t *testing.T) {
	offset, err := huaweiDCSOffset(huaweiDCSListOperation, "42")
	if err != nil || offset != 42 {
		t.Fatalf("huaweiDCSOffset() = (%d, %v), want (42, nil)", offset, err)
	}
	for _, token := range []string{"-1", "bad"} {
		_, err := huaweiDCSOffset(huaweiDCSListOperation, token)
		var providerErr *provider.Error
		if !errors.As(err, &providerErr) || providerErr.Code != "invalid_page_token" {
			t.Fatalf("huaweiDCSOffset(%q) = %#v, want invalid_page_token", token, err)
		}
	}
}

func TestHuaweiMarkerNext(t *testing.T) {
	rows := []map[string]any{{"id": "first"}, {"id": "second"}}
	if got := huaweiMarkerNext(rows, 2); got != "second" {
		t.Fatalf("huaweiMarkerNext() = %q, want second", got)
	}
	if got := huaweiMarkerNext(rows, 3); got != "" {
		t.Fatalf("huaweiMarkerNext(short page) = %q, want empty", got)
	}
}

func TestNativeHuaweiListLimit(t *testing.T) {
	for _, test := range []struct {
		requested int
		maximum   int
		want      int32
	}{
		{requested: 0, maximum: 200, want: 200},
		{requested: 10, maximum: 200, want: 10},
		{requested: 201, maximum: 200, want: 200},
	} {
		if got := nativeHuaweiListLimit(test.requested, test.maximum); got != test.want {
			t.Fatalf("nativeHuaweiListLimit(%d, %d) = %d, want %d", test.requested, test.maximum, got, test.want)
		}
	}
}

func TestHuaweiCESPaginationUsesMarkerAtFinalPage(t *testing.T) {
	t.Setenv("HUAWEICLOUD_SDK_AK", "test")
	t.Setenv("HUAWEICLOUD_SDK_SK", "test")
	t.Setenv("HUAWEICLOUD_SDK_SECURITY_TOKEN", "")
	old := queryHuaweiCESMetrics
	t.Cleanup(func() { queryHuaweiCESMetrics = old })
	a := &huaweiAdapter{name: "ces", profile: shared.EnvCredentialProfile(nil)}
	a.profile.Scopes.Projects = []string{"project"}
	a.profile.Regions = []string{"cn-north-4"}
	for _, lastCount := range []int{0, 1, 2} {
		t.Run(fmt.Sprintf("last_count_%d", lastCount), func(t *testing.T) {
			calls := 0
			queryHuaweiCESMetrics = func(_ *ces.CesClient, req *cesmodel.ListMetricsRequest) (*cesmodel.ListMetricsResponse, error) {
				count, marker := 2, "next"
				if calls > 0 {
					if req.Start == nil || *req.Start != "next" {
						t.Fatal("lost CES continuation")
					}
					count, marker = lastCount, ""
				}
				calls++
				metrics := make([]cesmodel.MetricInfoList, count)
				for i := range metrics {
					metrics[i].Namespace = "SYS.ECS"
					metrics[i].MetricName = fmt.Sprintf("metric-%d-%d", calls, i)
				}
				return &cesmodel.ListMetricsResponse{Metrics: &metrics, MetaData: &cesmodel.MetricListMetaDataResp{Count: int32(count), Total: int32(2 + lastCount), Marker: marker}}, nil
			}
			req := provider.NativeRequest{Operation: huaweiCESListMetricsOperation, Limit: 2, Params: map[string]any{"namespace": "SYS.ECS"}}
			first, err := a.NativeRead(context.Background(), req)
			if err != nil || len(first.Rows) != 2 || first.NextToken != "next" {
				t.Fatalf("first page: %+v %v", first, err)
			}
			req.PageToken = first.NextToken
			last, err := a.NativeRead(context.Background(), req)
			if err != nil || len(last.Rows) != lastCount || last.NextToken != "" || calls != 2 {
				t.Fatalf("last page: %+v %v calls=%d", last, err, calls)
			}
		})
	}
}

func TestHuaweiNetworkRulesPreserveDisabledAndMissingEvidence(t *testing.T) {
	t.Setenv("HUAWEICLOUD_SDK_AK", "test")
	t.Setenv("HUAWEICLOUD_SDK_SK", "test")
	t.Setenv("HUAWEICLOUD_SDK_SECURITY_TOKEN", "")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v3/project-a/vpc/security-group-rules" || r.URL.Query().Get("limit") == "" || r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("marker") {
		case "":
			fmt.Fprint(w, `{"security_group_rules":[{"id":"rule-off","security_group_id":"group-a","project_id":"project-a","direction":"ingress","protocol":"tcp","ethertype":"IPv6","multiport":"22","action":"allow","priority":1,"enabled":false}],"page_info":{"current_count":1,"next_marker":"next"}}`)
		case "next":
			fmt.Fprint(w, `{"security_group_rules":[{"id":"rule-on","security_group_id":"group-a","project_id":"project-a","direction":"ingress","protocol":"tcp","ethertype":"IPv6","multiport":"20-22,443","action":"allow","priority":1,"enabled":true},{"id":"rule-unknown","security_group_id":"group-a","project_id":"project-a","direction":"ingress","protocol":"tcp","multiport":"22","action":"allow","priority":1}],"page_info":{"current_count":2}}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(server.Close)
	previous := newHuaweiVPCRuleClient
	t.Cleanup(func() { newHuaweiVPCRuleClient = previous })
	newHuaweiVPCRuleClient = func(ctx context.Context, _ *region.Region, cred *basic.Credentials) (*core.HcHttpClient, error) {
		return vpc.VpcClientBuilder().WithEndpoint(server.URL).WithCredential(cred).WithHttpConfig(huaweiHTTPConfig(ctx)).SafeBuild()
	}
	profile := shared.EnvCredentialProfile(nil)
	profile.Provider = model.ProviderHuawei
	profile.Scopes.Projects = []string{"project-a"}
	profile.Regions = []string{"cn-north-4"}
	cfg := config.Default()
	cfg.Profiles = map[string]config.Profile{"hua": profile}
	registry, err := provider.FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	executor := engine.New(registry, cfg.Limits)
	query, err := executor.Parse(`network_rules | where attributes.enabled == true and attributes.any_source_address == true and attributes.port_from <= 22 and attributes.port_to >= 22`)
	if err != nil {
		t.Fatal(err)
	}
	result, err := executor.QueryAll(context.Background(), query)
	if err != nil || result.Status != "partial" || result.Stats.Requests != 2 || len(result.Rows) != 1 || result.Coverage.Incomplete != 1 {
		t.Fatalf("unexpected Huawei network result: %+v, %v", result, err)
	}
	attrs := result.Rows[0]["attributes"].(map[string]any)
	if attrs["rule_id"] != "rule-on" || attrs["peer_cidr"] != "::/0" || attrs["port_to"] != 22 {
		t.Fatalf("unexpected Huawei rule fields: %+v", attrs)
	}
	request := provider.NativeRequest{Operation: provider.HuaweiSecurityGroupRulesOperation, Params: map[string]any{"project_id": "project-a"}, Limit: 2}
	first, err := executor.NativeRead(context.Background(), "hua", request)
	if err != nil || len(first.Rows) != 1 || first.NextToken == "" || first.Rows[0]["attributes"].(map[string]any)["enabled"] != false {
		t.Fatalf("unexpected first native Huawei rule page: %+v, %v", first, err)
	}
	request.PageToken = first.NextToken
	last, err := executor.NativeRead(context.Background(), "hua", request)
	if err != nil || len(last.Rows) != 3 || last.NextToken != "" || last.Incomplete == nil {
		t.Fatalf("unexpected last native Huawei rule page: %+v, %v", last, err)
	}
	if _, exists := last.Rows[2]["attributes"].(map[string]any)["enabled"]; exists {
		t.Fatal("Huawei rule with missing enabled state was reported as explicitly disabled")
	}
}
