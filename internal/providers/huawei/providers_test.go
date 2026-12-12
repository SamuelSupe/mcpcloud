package huawei

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	ccemodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/cce/v3/model"
	rdsmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3/model"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestHuaweiInventorySeparatesAccountsAndProjects(t *testing.T) {
	t.Setenv("HUAWEICLOUD_SDK_AK", "test-ak")
	t.Setenv("HUAWEICLOUD_SDK_SK", "test-sk")
	t.Setenv("HUAWEICLOUD_DOMAIN_ID", "domain-b")
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	wantRegion := "cn-east-3"
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if region := r.URL.Query().Get("region_id"); region != wantRegion || wantRegion == "" && r.URL.Query().Has("region_id") {
			t.Errorf("RMS queried region %q, want %q", region, wantRegion)
		}
		return shared.ProviderTestHTTPResponse(r, `{"resources":[
			{"id":"vm-a","project_id":"project-a","provider":"ecs","type":"cloudservers","region_id":"cn-east-3"},
			{"id":"vm-b","project_id":"project-b","provider":"ecs","type":"cloudservers","region_id":"cn-east-3"}
		]}`), nil
	})
	p := config.Profile{Credential: config.Credential{Source: "env"}, Regions: []string{"cn-north-4", "cn-east-3"}, Scopes: config.Scopes{Accounts: []string{"domain-a", "domain-b"}}}
	a := newHuaweiAdapter("test", p)
	req := provider.QueryRequest{Source: model.SourceResources, Region: "cn-east-3", Accounts: []string{"domain-b"}}
	page, err := a.Query(t.Context(), req)
	if err != nil || len(page.Rows) != 2 {
		t.Errorf("account inventory = %d rows, err=%v", len(page.Rows), err)
	} else if scope := page.Rows[0]["scope"].(map[string]any); scope["account_id"] != "domain-b" || scope["project_id"] != "project-a" {
		t.Errorf("resource scope = %v", scope)
	}
	req.Accounts = []string{"domain-a"}
	page, err = a.Query(t.Context(), req)
	var issue *provider.Error
	if !errors.As(err, &issue) || issue.Code != "scope_not_allowed" || len(page.Rows) != 0 {
		t.Errorf("mismatching account = %d rows, err=%v", len(page.Rows), err)
	}
	p.Scopes.Projects = []string{"project-b"}
	a = newHuaweiAdapter("test", p)
	page, err = a.NativeRead(t.Context(), provider.NativeRequest{Operation: huaweiResourcesOperation, Region: "cn-east-3"})
	if err != nil || page.Scanned != 2 || len(page.Rows) != 1 || page.Rows[0]["id"] != "vm-b" {
		t.Fatalf("project inventory = %+v, err=%v", page, err)
	}
	_, err = a.NativeRead(t.Context(), provider.NativeRequest{Operation: huaweiResourcesOperation, Region: "cn-east-3", Params: map[string]any{"region": "cn-north-4"}})
	if !shared.HasProviderErrorCode(err, "invalid_parameter") {
		t.Errorf("conflicting inventory regions: %v", err)
	}
	wantRegion = ""
	p.Regions = []string{"*"}
	a = newHuaweiAdapter("test", p)
	for _, region := range []string{"", "*"} {
		page, err = a.Query(t.Context(), provider.QueryRequest{Source: model.SourceResources, Region: region})
		if err != nil || len(page.Rows) != 1 || page.Rows[0]["id"] != "vm-b" {
			t.Errorf("all-region inventory = %+v, err=%v", page, err)
		}
	}
}

func TestHuaweiInventoryCancellationInterruptsSDKRequest(t *testing.T) {
	t.Setenv("HUAWEICLOUD_SDK_AK", "test-ak")
	t.Setenv("HUAWEICLOUD_SDK_SK", "test-sk")
	t.Setenv("HUAWEICLOUD_DOMAIN_ID", "test-domain")
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		cancel()
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(time.Second):
			t.Error("in-flight inventory request outlived query cancellation")
			return nil, context.DeadlineExceeded
		}
	})
	a := &huaweiAdapter{name: "test", profile: config.Profile{Credential: config.Credential{Source: "env"}}}
	_, err := a.Query(ctx, provider.QueryRequest{Source: model.SourceResources, Region: "cn-north-4"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("inventory error = %v, want cancellation", err)
	}
}

func TestHuaweiMetricDefaultPeriodAndRoundedBoundary(t *testing.T) {
	t.Setenv("HUAWEICLOUD_SDK_AK", "test-ak")
	t.Setenv("HUAWEICLOUD_SDK_SK", "test-sk")
	start := time.Date(2026, 9, 10, 0, 0, 0, 500000000, time.UTC)
	end := start.Add(5 * time.Minute)
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || fmt.Sprint(body["period"]) != "300" {
			t.Errorf("CES default period = %v, err=%v", body["period"], err)
		}
		return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"metrics":[{"datapoints":[{"timestamp":%d,"average":9},{"timestamp":%d,"average":3},{"timestamp":%d,"average":7}]}]}`, start.UnixMilli()-500, end.UnixMilli()-500, end.UnixMilli())), nil
	})
	a := &huaweiAdapter{name: "test", profile: config.Profile{Credential: config.Credential{Source: "env"}, Scopes: config.Scopes{Projects: []string{"project-a"}}}}
	page, err := a.queryMetrics(t.Context(), provider.QueryRequest{Metrics: []string{"SYS.ECS::cpu_util?instance_id=test"}, Start: &start, End: &end, Limit: 1})
	if err != nil || page.NextToken != "" || len(page.Rows) != 1 || page.Rows[0]["value"] != 3.0 {
		t.Fatalf("CES returned %d points, hasNext=%t, err=%v", len(page.Rows), page.NextToken != "", err)
	}
}

func TestHuaweiMetricCredentialCarriesSelectedProject(t *testing.T) {
	t.Setenv("HUAWEICLOUD_SDK_AK", "test-ak")
	t.Setenv("HUAWEICLOUD_SDK_SK", "test-sk")
	adapter := &huaweiAdapter{name: "huawei-prod", profile: config.Profile{Credential: config.Credential{Source: "env"}}}
	credential, err := adapter.huaweiBasicCredential(huaweiMetricsOperation, "project-a")
	if err != nil {
		t.Fatalf("huaweiBasicCredential() error = %v", err)
	}
	if credential == nil || credential.ProjectId != "project-a" {
		t.Fatalf("Huawei metric credential project = %#v, want project-a", credential)
	}
}

func TestHuaweiMetricCredentialRequiresCredentials(t *testing.T) {
	t.Setenv("HUAWEICLOUD_SDK_AK", "")
	t.Setenv("HUAWEICLOUD_SDK_SK", "")
	adapter := &huaweiAdapter{name: "huawei-prod", profile: config.Profile{Credential: config.Credential{Source: "env"}}}
	_, err := adapter.huaweiBasicCredential(huaweiMetricsOperation, "project-a")
	var providerErr *provider.Error
	if !shared.AsProviderError(err, &providerErr) || providerErr.Code != "missing_credentials" {
		t.Fatalf("huaweiBasicCredential() error = %#v, want provider.Error{Code: missing_credentials}", err)
	}
}

func TestHuaweiDailyCostDates(t *testing.T) {
	a := &huaweiAdapter{name: "costs"}
	groups := []huaweiCostGroup{{Costs: []huaweiCost{{Date: "2026-09-01", Amount: "12.5"}}}}
	if rows, err := a.huaweiCostRows(groups, "CNY"); err != nil || len(rows) != 1 || rows[0]["date"] != "2026-09-01" {
		t.Fatalf("daily cost rows = %v, err=%v", rows, err)
	}
	groups[0].Costs[0].Date = "2026-09"
	if _, err := a.huaweiCostRows(groups, "CNY"); !shared.HasProviderErrorCode(err, "invalid_provider_response") {
		t.Errorf("monthly label accepted in daily results: %v", err)
	}
}

func TestHuaweiCostsFailClosedWithoutBillingSite(t *testing.T) {
	start := shared.StableObservedTime.Add(-time.Hour)
	end := shared.StableObservedTime
	adapter := &huaweiAdapter{name: "huawei-prod", profile: config.Profile{}}
	_, err := adapter.Query(context.Background(), provider.QueryRequest{
		Source: model.SourceCosts,
		Start:  &start,
		End:    &end,
	})
	if err == nil {
		t.Fatal("Huawei costs query succeeded without options.billing_site")
	}
	var providerErr *provider.Error
	if !shared.AsProviderError(err, &providerErr) || providerErr.Code != "capability_unavailable" {
		t.Fatalf("Huawei costs error = %#v, want provider.Error{Code: capability_unavailable}", err)
	}
}

func TestHuaweiDeepDetailsUseFixedRequestsAndFailClosedScope(t *testing.T) {
	t.Setenv("MCP_TEST_HUAWEI_DEEP_AK", "access")
	t.Setenv("MCP_TEST_HUAWEI_DEEP_SK", "secret")
	var rdsRequest *rdsmodel.ListInstancesRequest
	var cceRequest *ccemodel.ShowClusterRequest
	previousRDS, previousCCE := callHuaweiRDSDetail, callHuaweiCCEDetail
	t.Cleanup(func() { callHuaweiRDSDetail, callHuaweiCCEDetail = previousRDS, previousCCE })
	callHuaweiRDSDetail = func(_ huaweiRDSDetailAPI, request *rdsmodel.ListInstancesRequest) (*rdsmodel.ListInstancesResponse, error) {
		rdsRequest = request
		return nil, fmt.Errorf("stub Huawei RDS")
	}
	callHuaweiCCEDetail = func(_ huaweiCCEDetailAPI, request *ccemodel.ShowClusterRequest) (*ccemodel.ShowClusterResponse, error) {
		cceRequest = request
		return nil, fmt.Errorf("stub Huawei CCE")
	}
	adapter := &huaweiAdapter{name: "huawei-prod", profile: config.Profile{
		Credential: config.Credential{Source: "env", Env: map[string]string{"HUAWEICLOUD_SDK_AK": "MCP_TEST_HUAWEI_DEEP_AK", "HUAWEICLOUD_SDK_SK": "MCP_TEST_HUAWEI_DEEP_SK"}},
		Scopes:     config.Scopes{Projects: []string{"project-a"}}, Regions: []string{"cn-north-4"},
	}}
	for _, tt := range []struct {
		name      string
		operation string
		params    map[string]any
		region    string
		code      string
	}{
		{name: "database fixed request", operation: "huawei.rds.list_instances", params: map[string]any{"project_id": "project-a", "instance_id": "db-1"}, region: "cn-north-4", code: "huawei_api_error"},
		{name: "kubernetes fixed request", operation: "huawei.cce.show_cluster", params: map[string]any{"project_id": "project-a", "cluster_id": "cluster-a"}, region: "cn-north-4", code: "huawei_api_error"},
		{name: "database project", operation: "huawei.rds.list_instances", params: map[string]any{"project_id": "project-b", "instance_id": "db-1"}, region: "cn-north-4", code: "scope_not_allowed"},
		{name: "kubernetes project", operation: "huawei.cce.show_cluster", params: map[string]any{"project_id": "project-b", "cluster_id": "cluster-a"}, region: "cn-north-4", code: "scope_not_allowed"},
		{name: "database region", operation: "huawei.rds.list_instances", params: map[string]any{"project_id": "project-a", "instance_id": "db-1"}, region: "cn-south-1", code: "scope_not_allowed"},
		{name: "kubernetes region", operation: "huawei.cce.show_cluster", params: map[string]any{"project_id": "project-a", "cluster_id": "cluster-a"}, region: "cn-south-1", code: "scope_not_allowed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: tt.operation, Region: tt.region, Params: tt.params})
			if tt.code == "huawei_api_error" {
				shared.RequireDeepProviderError(t, err, tt.operation, tt.code)
			} else if !shared.HasProviderErrorCode(err, tt.code) {
				t.Fatalf("%s error = %#v, want %s before Huawei SDK construction", tt.operation, err, tt.code)
			}
		})
	}
	if rdsRequest == nil || rdsRequest.Id == nil || *rdsRequest.Id != "db-1" || rdsRequest.Limit == nil || *rdsRequest.Limit != 1 {
		t.Fatalf("Huawei RDS request = %#v, want Id=db-1 and Limit=1", rdsRequest)
	}
	if cceRequest == nil || cceRequest.ClusterId != "cluster-a" {
		t.Fatalf("Huawei CCE request = %#v, want ClusterId=cluster-a", cceRequest)
	}
}

func TestCCEControlPlanePostureReadsBoundSecurityGroupAndKey(t *testing.T) {
	t.Setenv("HUAWEICLOUD_SDK_AK", "fixture-ak")
	t.Setenv("HUAWEICLOUD_SDK_SK", "fixture-sk")
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	var auditResponse, uid string
	var forbidden bool
	var groupProject, keyFlag string
	const key = "12345678-1234-1234-1234-123456789012"
	var calls int
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Host == "kms.cn-north-4.myhuaweicloud.com" && r.Method == http.MethodPost && r.URL.Path == "/v1.0/project-a/kms/describe-key" && r.Header.Get("Authorization") != "" {
			var body struct {
				Key string `json:"key_id"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.Key != key {
				return nil, fmt.Errorf("wrong bound key")
			}
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"key_info":{"key_id":%q,"default_key_flag":%q}}`, key, keyFlag)), nil
		}
		if r.URL.Host == "vpc.cn-north-4.myhuaweicloud.com" && r.Method == http.MethodGet && r.URL.Path == "/v3/project-a/vpc/security-groups/sg-control" && r.Header.Get("Authorization") != "" {
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"security_group":{"id":"sg-control","project_id":%q,"security_group_rules":[
				{"id":"allow","project_id":"project-a","security_group_id":"sg-control","direction":"ingress","protocol":"tcp","ethertype":"IPv6","multiport":"5440-5445","remote_ip_prefix":"2001:db8::1/64","action":"allow","priority":23,"enabled":true},
				{"id":"deny","project_id":"project-a","security_group_id":"sg-control","direction":"ingress","multiport":"5443","remote_address_group_id":"ag-prod","action":"deny","priority":1,"enabled":false},
				{"id":"other","project_id":"project-a","security_group_id":"sg-control","direction":"ingress","protocol":"tcp","multiport":"443","action":"allow","priority":15,"enabled":true}
			]}}`, groupProject)), nil
		}
		if r.Method != http.MethodGet || r.URL.Host != "cce.cn-north-4.myhuaweicloud.com" || !strings.HasPrefix(r.Header.Get("Authorization"), "SDK-HMAC-SHA256 ") {
			return nil, fmt.Errorf("CCE read was unsigned or outside the configured region: %s %s", r.Method, r.URL)
		}
		switch r.URL.Path {
		case "/api/v3/projects/project-a/clusters/cluster-a":
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"metadata":{"uid":%q,"name":"fixture"},"status":{"endpoints":[{"type":"Internal","url":"private-provider-diagnostic"}]},"spec":{"publicAccess":{"cidrs":["192.0.2.37/24"]},"encryptionConfig":{"mode":"KMS","kmsKeyID":"`+key+`"},"hostNetwork":{"vpc":"vpc-a","subnet":"subnet-a","SecurityGroup":"sg-worker","controlPlaneSecurityGroup":"sg-control"}}}`, uid)), nil
		case "/api/v3/projects/project-a/cluster/cluster-a/log-configs":
			if r.URL.Query().Get("type") != "audit" {
				return nil, fmt.Errorf("CCE audit request did not filter log type")
			}
			response := shared.ProviderTestHTTPResponse(r, auditResponse)
			response.Header.Set("Content-Type", "application/json")
			if forbidden {
				response.StatusCode = http.StatusForbidden
			}
			return response, nil
		default:
			return nil, fmt.Errorf("unexpected CCE read path %s", r.URL.Path)
		}
	})
	a := &huaweiAdapter{name: "fixture", profile: config.Profile{Credential: config.Credential{Source: "env"}, Scopes: config.Scopes{Projects: []string{"project-a"}}, Regions: []string{"cn-north-4"}}}
	req := provider.NativeRequest{Operation: provider.HuaweiCCEClusterOperation, Region: "cn-north-4", Params: map[string]any{"project_id": "project-a", "cluster_id": "cluster-a"}}
	for _, test := range []struct {
		name, response, code string
		budget, calls        int
		forbidden            bool
		want                 any
	}{
		{name: "explicit enabled", response: `{"ttl_in_days":7,"log_configs":[{"name":"audit","enable":true}]}`, calls: 4, want: true},
		{name: "explicit disabled", response: `{"ttl_in_days":7,"log_configs":[{"name":"audit","enable":false},{"name":"kube-apiserver","enable":true}]}`, calls: 4, want: false},
		{name: "missing audit leaf", response: `{"log_configs":[{"name":"kube-apiserver","enable":true}]}`, code: "invalid_provider_response", calls: 4},
		{name: "permission denied", response: `{"error_code":"CCE.00400000","error_msg":"private-provider-diagnostic"}`, code: "permission_denied", forbidden: true, calls: 4},
		{name: "foreign security group", response: `{"ttl_in_days":7,"log_configs":[{"name":"audit","enable":true}]}`, calls: 4, code: "invalid_provider_response", want: true},
		{name: "unknown KMS flag", response: `{"ttl_in_days":7,"log_configs":[{"name":"audit","enable":true}]}`, calls: 4, code: "invalid_provider_response", want: true},
		{name: "budget preserves cluster", budget: 1, calls: 1, code: "query_budget_exceeded"},
	} {
		t.Run(test.name, func(t *testing.T) {
			uid, auditResponse, forbidden, calls = "cluster-a", test.response, test.forbidden, 0
			groupProject, keyFlag = "project-a", "0"
			if test.name == "foreign security group" {
				groupProject = "foreign"
			}
			if test.name == "unknown KMS flag" {
				keyFlag = ""
			}
			if test.name == "explicit disabled" {
				keyFlag = "1"
			}
			req.RequestBudget = test.budget
			page, err := a.NativeRead(context.Background(), req)
			if err != nil || len(page.Rows) != 1 || page.Requests != test.calls || calls != test.calls || (page.Incomplete == nil) != (test.code == "") ||
				(test.code != "" && page.Incomplete.Code != test.code) {
				t.Fatalf("unexpected CCE control plane result: %+v %v (%d calls)", page, err, calls)
			}
			attrs := page.Rows[0]["attributes"].(map[string]any)
			posture, related := attrs["posture"].(map[string]any), attrs["related"].(map[string]any)
			if posture["audit_enabled"] != test.want || fmt.Sprint(related["control_plane_security_group_ids"]) != "[sg-control]" ||
				attrs["evidence"].(map[string]any)["delivery_status"] != "not_collected" || strings.Contains(fmt.Sprint(page), "private-provider-diagnostic") {
				t.Fatalf("incorrect CCE audit or cluster evidence: %+v", page)
			}
			if posture["public_endpoint_enabled"] != false || posture["private_endpoint_enabled"] != true || fmt.Sprint(posture["configured_public_source_cidrs"]) != "[192.0.2.0/24]" || strings.Contains(fmt.Sprint(page), key) {
				t.Fatalf("invalid CCE endpoint or key projection: %+v", page)
			}
			if test.calls == 4 && groupProject == "project-a" {
				rules, ok := posture["control_plane_source_rules"].([]map[string]any)
				if !ok || len(rules) != 2 || rules[0]["action"] != "deny" || rules[0]["enabled"] != false || rules[0]["peer_address_group_id"] != "ag-prod" || rules[1]["peer_cidr"] != "2001:db8::/64" {
					t.Fatalf("incorrect CCE source rules: %+v", rules)
				}
			} else if posture["control_plane_source_rules"] != nil {
				t.Fatalf("foreign or unavailable rules exposed: %+v", posture)
			}
			var manager any
			if test.calls == 4 && keyFlag == "0" {
				manager = "customer"
			}
			if test.calls == 4 && keyFlag == "1" {
				manager = "platform"
			}
			if posture["secrets_encryption_key_manager"] != manager {
				t.Fatalf("incorrect key attribution: %+v", posture)
			}
			if test.want != nil && posture["audit_log_retention_days"] != int32(7) {
				t.Fatalf("CCE retention was not preserved: %+v", posture)
			}
		})
	}
	uid, calls, req.RequestBudget = "foreign-cluster", 0, 0
	if page, err := a.NativeRead(context.Background(), req); !shared.HasProviderErrorCode(err, "not_found") || len(page.Rows) != 0 || calls != 1 {
		t.Fatalf("mismatched CCE cluster could trigger an audit read: %+v %v (%d calls)", page, err, calls)
	}
}

func TestHuaweiServerDetailVerifiesReturnedIdentity(t *testing.T) {
	t.Setenv("HUAWEICLOUD_SDK_AK", "fixture")
	t.Setenv("HUAWEICLOUD_SDK_SK", "fixture")
	a := &huaweiAdapter{name: "fixture", profile: config.Profile{Credential: config.Credential{Source: "env"}, Scopes: config.Scopes{Projects: []string{"project-a"}}, Regions: []string{"cn-north-4"}}}
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	for _, tc := range []struct {
		id, project string
		valid       bool
	}{{"server-a", "project-a", true}, {"server-b", "project-a", false}, {"server-a", "project-b", false}} {
		http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/v1/project-a/cloudservers/server-a" {
				return nil, fmt.Errorf("unexpected server request %s", r.URL.Path)
			}
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"server":{"id":%q,"name":"vm","tenant_id":%q}}`, tc.id, tc.project)), nil
		})
		p, err := a.NativeRead(t.Context(), provider.NativeRequest{Operation: "huawei.ecs.show_server", Region: "cn-north-4", Params: map[string]any{"project_id": "project-a", "server_id": "server-a"}})
		if tc.valid {
			if err != nil || len(p.Rows) != 1 || p.Rows[0]["id"] != "server-a" {
				t.Fatalf("matching server: %+v %v", p, err)
			}
		} else if !shared.HasProviderErrorCode(err, "invalid_provider_response") || len(p.Rows) != 0 {
			t.Fatalf("mismatched server: %+v %v", p, err)
		}
	}
}
