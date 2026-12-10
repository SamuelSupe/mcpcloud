package alibaba

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/responses"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/cs"
	"io"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"strings"
	"testing"
)

type ackMonitoringStub struct {
	cluster, addon string
	calls          int
	request        *requests.CommonRequest
}

func TestAlibabaACKAuditVerifiesClusterBeforeReadingDestination(t *testing.T) {
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_ID", "fixture")
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "fixture")
	const region = "cn-hangzhou"
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	clusterRegion := region
	auditReads := 0
	mode := "on"
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Host == "sts.cn-hangzhou.aliyuncs.com":
			return shared.ProviderTestHTTPResponse(r, `{"AccountId":"123"}`), nil
		case r.URL.Host == "cs."+region+".aliyuncs.com" && r.Method == http.MethodGet:
			switch r.URL.Path {
			case "/clusters/c-test":
				return shared.ProviderTestHTTPResponse(r, `{"cluster_id":"c-test","region_id":"`+clusterRegion+`","name":"test"}`), nil
			case "/clusters/c-test/audit":
				auditReads++
				if mode == "off" {
					return shared.ProviderTestHTTPResponse(r, `{"audit_enabled":false}`), nil
				}
				return shared.ProviderTestHTTPResponse(r, `{"audit_enabled":true,"sls_project_name":"k8s-log-c-test\n","audit_event":"raw-event"}`), nil
			}
		}
		return nil, fmt.Errorf("unexpected ACK audit request: %s %s", r.Method, r.URL)
	})
	a := &alibabaAdapter{name: "test", profile: config.Profile{Credential: config.Credential{Source: "env"},
		Scopes: config.Scopes{Accounts: []string{"123"}}, Regions: []string{region}, Services: []string{"kubernetes"},
	}}
	req := provider.NativeRequest{Operation: alibabaACKAuditOperation, Region: region, RequestBudget: 3, Params: map[string]any{"cluster_id": "c-test"}}
	for _, enabled := range []bool{true, false} {
		page, err := a.NativeRead(context.Background(), req)
		if err != nil || len(page.Rows) != 1 || page.Requests != 3 || page.Incomplete != nil {
			t.Fatalf("unexpected ACK audit result: %+v %v", page, err)
		}
		attrs := page.Rows[0]["attributes"].(map[string]any)
		posture := attrs["posture"].(map[string]any)
		state := attrs["evidence"].(map[string]any)
		if posture["audit_enabled"] != enabled || (posture["audit_sls_project"] == "k8s-log-c-test") != enabled ||
			state["delivery_status"] != "not_collected" || strings.Contains(fmt.Sprint(attrs), "raw-event") {
			t.Fatalf("incorrect ACK configuration: %+v", attrs)
		}
		mode = "off"
	}
	clusterRegion, auditReads = "cn-shanghai", 0
	if _, err := a.NativeRead(context.Background(), req); !shared.HasProviderErrorCode(err, "invalid_provider_response") || auditReads != 0 {
		t.Fatalf("foreign cluster reached the ACK audit API: %v", err)
	}
}

func (s *ackMonitoringStub) DescribeClusterDetail(r *cs.DescribeClusterDetailRequest) (*cs.DescribeClusterDetailResponse, error) {
	s.calls++
	p := cs.CreateDescribeClusterDetailResponse()
	err := responses.Unmarshal(p, &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(s.cluster)), Header: http.Header{}}, "JSON")
	return p, err
}

func (s *ackMonitoringStub) ProcessCommonRequest(r *requests.CommonRequest) (*responses.CommonResponse, error) {
	s.calls++
	s.request = r
	p := responses.NewCommonResponse()
	err := responses.Unmarshal(p, &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(s.addon)), Header: http.Header{}}, "JSON")
	return p, err
}

func TestAlibabaACKMonitoringScopeAndConfig(t *testing.T) {
	old := newAlibabaACKMonitoringClient
	t.Cleanup(func() { newAlibabaACKMonitoringClient = old })
	s := &ackMonitoringStub{cluster: `{"cluster_id":"c-test","region_id":"cn-hangzhou","name":"test"}`}
	newAlibabaACKMonitoringClient = func(_ config.Profile, region string) (alibabaACKMonitoringAPI, error) {
		if region != "cn-hangzhou" {
			t.Fatal(region)
		}
		return s, nil
	}
	a := &alibabaAdapter{name: "test", profile: config.Profile{Scopes: config.Scopes{Accounts: []string{"123"}}, Regions: []string{"cn-hangzhou"}}}
	r := provider.NativeRequest{Operation: shared.AlibabaACKMonitoringOperation, Region: "cn-hangzhou", Params: map[string]any{"cluster_id": "c-test"}}
	for _, tc := range []struct{ config, want string }{
		{`{"CmsEnabled":true,"secret":"forbidden-secret"}`, "enabled"},
		{`"{\"CmsEnabled\":false,\"token\":\"forbidden-token\"}"`, "disabled"},
		{`{"CmsEnabled":"true"}`, "enabled"},
		{`{}`, "unknown"}, {`null`, "unknown"}, {`{"CmsEnabled":null}`, "unknown"}, {`{"CmsEnabled":123}`, "unknown"},
	} {
		s.calls = 0
		s.addon = `{"name":"metrics-server","state":"active","version":"v1","config":` + tc.config + `,"endpoint":"forbidden-endpoint"}`
		p, err := a.NativeRead(context.Background(), r)
		if err != nil {
			t.Fatal(err)
		}
		if p.Requests != 2 || s.calls != 2 || len(p.Rows) != 1 {
			t.Fatalf("unexpected page: %+v", p)
		}
		m := p.Rows[0]["attributes"].(map[string]any)["metrics_server"].(map[string]any)
		if m["cloudmonitor_collection"] != tc.want {
			t.Fatalf("got %v want %s", m, tc.want)
		}
		b, _ := json.Marshal(p.Rows)
		if strings.Contains(string(b), "forbidden-") {
			t.Fatal("raw configuration leaked")
		}
		if s.request.Method != "GET" || s.request.PathPattern != "/clusters/c-test/addon_instances/metrics-server" || s.request.ApiName != "GetClusterAddonInstance" || s.request.Domain != "" {
			t.Fatalf("unbounded request: %+v", s.request)
		}
	}
	for _, bad := range []provider.NativeRequest{
		{Operation: r.Operation, Region: "cn-shanghai", Params: r.Params},
		{Operation: r.Operation, Region: r.Region, Params: r.Params, PageToken: "bad"},
		{Operation: r.Operation, Region: r.Region, Params: map[string]any{"cluster_id": "c-test", "endpoint": "https://example.com"}},
		{Operation: r.Operation, Region: r.Region, Params: map[string]any{"cluster_id": "c-test", "instance_name": "other"}},
	} {
		s.calls = 0
		if _, err := a.NativeRead(context.Background(), bad); err == nil || s.calls != 0 {
			t.Fatal("invalid request reached SDK")
		}
	}
	for _, cluster := range []string{`{"cluster_id":"other","region_id":"cn-hangzhou"}`, `{"cluster_id":"c-test","region_id":"cn-shanghai"}`, `{}`} {
		s.cluster = cluster
		s.calls = 0
		if _, err := a.NativeRead(context.Background(), r); err == nil || s.calls != 1 {
			t.Fatal("unverified cluster reached addon API")
		}
	}
	s.cluster = `{"cluster_id":"c-test","region_id":"cn-hangzhou"}`
	for _, addon := range []string{`{"name":"other"}`, `{"name":"metrics-server","config":"invalid-forbidden-secret"}`, `{"name":"metrics-server","config":[]}`, `broken-forbidden-secret`} {
		s.addon = addon
		if _, err := a.NativeRead(context.Background(), r); err == nil || strings.Contains(err.Error(), "forbidden-secret") {
			t.Fatal("invalid response accepted or leaked")
		}
	}
	s.calls = 0
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.NativeRead(ctx, r); err == nil || s.calls != 0 {
		t.Fatal("cancelled request reached SDK")
	}
}
