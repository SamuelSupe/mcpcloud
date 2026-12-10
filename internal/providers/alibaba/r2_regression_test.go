package alibaba

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

type r2RoundTripFunc func(*http.Request) (*http.Response, error)

func (f r2RoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestAlibabaClientsEnforceHTTPSAndBlockRedirects(t *testing.T) {
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_ID", "ali-ak")
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "ali-sk")
	t.Setenv("ALIBABA_CLOUD_SECURITY_TOKEN", "sts-secret-token")

	origTransport := http.DefaultClient.Transport
	t.Cleanup(func() { http.DefaultClient.Transport = origTransport })

	var seenSchemes []string
	var redirectsFollowed int
	http.DefaultClient.Transport = r2RoundTripFunc(func(req *http.Request) (*http.Response, error) {
		seenSchemes = append(seenSchemes, req.URL.Scheme)
		if req.URL.Host == "evil.example" {
			redirectsFollowed++
		}
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"https://evil.example/steal"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})

	p := config.Profile{
		Provider:   model.ProviderAlibaba,
		Credential: config.Credential{Source: "env"},
		Scopes:     config.Scopes{Accounts: []string{"1234567890123456"}},
		Regions:    []string{"cn-hangzhou"},
	}
	a := newAlibabaAdapter("ali-r2", p)
	ctx := context.Background()

	// Metrics (CMS)
	now := time.Now().UTC()
	hourAgo := now.Add(-time.Hour)
	beforeCMS := len(seenSchemes)
	_, err := a.Query(ctx, provider.QueryRequest{
		Source:  model.SourceMetrics,
		Region:  "cn-hangzhou",
		Metrics: []string{"acs_ecs_dashboard::CPUUtilization"},
		Start:   &hourAgo,
		End:     &now,
	})
	if err == nil {
		t.Fatal("expected CMS redirect to fail")
	}
	if len(seenSchemes) == beforeCMS {
		t.Fatalf("CMS query did not hit our transport (err=%v)", err)
	}

	// Costs (BSS)
	dayStart := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	dayEnd := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	beforeBSS := len(seenSchemes)
	_, err = a.Query(ctx, provider.QueryRequest{
		Source: model.SourceCosts,
		Start:  &dayStart,
		End:    &dayEnd,
	})
	if err == nil {
		t.Fatal("expected BSS redirect to fail")
	}
	if len(seenSchemes) == beforeBSS {
		t.Fatalf("BSS query did not hit our transport (err=%v)", err)
	}

	// Detail ops: ECS, RDS, CS, PolarDB, Redis, ACK monitoring
	for _, req := range []provider.NativeRequest{
		{Operation: "alibaba.ecs.describe_instance_attribute", Region: "cn-hangzhou", Params: map[string]any{"instance_id": "i-123"}},
		{Operation: "alibaba.rds.describe_db_instance_attribute", Region: "cn-hangzhou", Params: map[string]any{"db_instance_id": "rm-123"}},
		{Operation: "alibaba.cs.describe_cluster_detail", Region: "cn-hangzhou", Params: map[string]any{"cluster_id": "c123456"}},
		{Operation: shared.AlibabaACKMonitoringOperation, Region: "cn-hangzhou", Params: map[string]any{"cluster_id": "c123456"}},
		{Operation: shared.AlibabaPolarDBDetailOperation, Region: "cn-hangzhou", Params: map[string]any{"db_cluster_id": "pc-123"}},
		{Operation: "alibaba.redis.describe_instance_attribute", Region: "cn-hangzhou", Params: map[string]any{"instance_id": "r-123"}},
	} {
		before := len(seenSchemes)
		_, err := a.NativeRead(ctx, req)
		if err == nil {
			t.Fatalf("%s unexpectedly succeeded against redirect server", req.Operation)
		}
		if len(seenSchemes) == before {
			t.Fatalf("%s did not hit our transport (err=%v)", req.Operation, err)
		}
	}

	if len(seenSchemes) < 8 {
		t.Fatalf("expected at least 8 outbound requests, saw %d", len(seenSchemes))
	}
	for i, scheme := range seenSchemes {
		if scheme != "https" {
			t.Fatalf("request %d used cleartext scheme %q, want https", i, scheme)
		}
	}
	if redirectsFollowed != 0 {
		t.Fatalf("followed %d redirects (leaking STS headers), want 0", redirectsFollowed)
	}
}

func TestAlibabaACKRejectsPathInjectionAndAuditEnforcesServices(t *testing.T) {
	a := newAlibabaAdapter("ali-sec", config.Profile{
		Provider:   model.ProviderAlibaba,
		Credential: config.Credential{Source: "env"},
		Scopes:     config.Scopes{Accounts: []string{"1234567890123456"}},
		Regions:    []string{"cn-hangzhou"},
		Services:   []string{"ecs"},
	})
	for _, op := range []string{"alibaba.cs.describe_cluster_detail", shared.AlibabaACKMonitoringOperation} {
		_, err := a.NativeRead(context.Background(), provider.NativeRequest{
			Operation: op,
			Region:    "cn-hangzhou",
			Params:    map[string]any{"cluster_id": "c1/../k8s/victim/user_config"},
		})
		if !shared.HasProviderErrorCode(err, "invalid_parameter") {
			t.Fatalf("%s path injection error = %v, want invalid_parameter", op, err)
		}
	}

	_, err := a.NativeRead(context.Background(), provider.NativeRequest{
		Operation: shared.AlibabaAuditOperation,
		Region:    "cn-hangzhou",
		Params:    map[string]any{"trail_name": "main-trail"},
	})
	if !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("regional audit disallowed service error = %v, want scope_not_allowed", err)
	}
}
