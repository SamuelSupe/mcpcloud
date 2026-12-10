package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/dsl"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

type r2StubAdapter struct {
	prov    model.Provider
	name    string
	caps    []provider.Capability
	ops     []provider.Operation
	queryFn func(context.Context, provider.QueryRequest) (provider.Page, error)
}

func (a r2StubAdapter) Provider() model.Provider            { return a.prov }
func (a r2StubAdapter) Profile() string                     { return a.name }
func (a r2StubAdapter) Capabilities() []provider.Capability { return a.caps }
func (a r2StubAdapter) Operations() []provider.Operation    { return a.ops }
func (a r2StubAdapter) Readiness(context.Context) model.ProfileStatus {
	return model.ProfileStatus{Name: a.name, Provider: a.prov, Ready: true, Status: "ready"}
}
func (a r2StubAdapter) Query(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	if a.queryFn != nil {
		return a.queryFn(ctx, req)
	}
	return provider.Page{}, nil
}
func (a r2StubAdapter) NativeRead(context.Context, provider.NativeRequest) (provider.Page, error) {
	return provider.Page{}, nil
}

type panicNativeAdapter struct {
	r2StubAdapter
}

func (p panicNativeAdapter) NativeRead(context.Context, provider.NativeRequest) (provider.Page, error) {
	panic("boom inside native read")
}

func TestNativeReadRecoversAdapterPanic(t *testing.T) {
	op := provider.Operation{Name: "aws.test.panic", Provider: model.ProviderAWS, Service: "ec2"}
	reg, err := provider.NewRegistry(panicNativeAdapter{r2StubAdapter: r2StubAdapter{
		prov: model.ProviderAWS,
		name: "aws-panic",
		ops:  []provider.Operation{op},
	}})
	if err != nil {
		t.Fatalf("NewRegistry() error = %v", err)
	}
	eng := New(reg, config.Default().Limits)
	_, err = eng.NativeRead(context.Background(), "aws-panic", provider.NativeRequest{Operation: op.Name})
	if err == nil {
		t.Fatal("expected recovered error, got nil")
	}
	var perr *provider.Error
	if !asProviderError(err, &perr) || perr.Code != "internal_error" || perr.Retryable {
		t.Fatalf("recovered err = %#v, want non-retryable internal_error", err)
	}
}

func asProviderError(err error, target **provider.Error) bool {
	if p, ok := err.(*provider.Error); ok {
		*target = p
		return true
	}
	return false
}

func TestMultiSelectorMetricsBudgetExhaustionMarksTruncated(t *testing.T) {
	reg, err := provider.NewRegistry(r2StubAdapter{
		prov: model.ProviderAWS,
		name: "aws-a",
		caps: []provider.Capability{{Provider: model.ProviderAWS, Source: model.SourceMetrics, Status: "available"}},
		queryFn: func(_ context.Context, req provider.QueryRequest) (provider.Page, error) {
			metric := ""
			if len(req.Metrics) > 0 {
				metric = req.Metrics[0]
			}
			return provider.Page{
				Rows: []map[string]any{{
					"provider": "aws", "profile": "aws-a", "metric": metric,
					"timestamp": time.Now().UTC().Format(time.RFC3339), "value": 1.0,
					"region": req.Region,
				}},
				Scanned:  1,
				Requests: 1,
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewRegistry() error = %v", err)
	}
	limits := config.Default().Limits
	limits.MaxProviderRequests = 2 // 2 targets (us-east-1, us-west-2) x 2 metric selectors = 4 needed; budget only allows 2.
	limits.Concurrency = 1
	eng := New(reg, limits)

	q, err := dsl.Parse(`metrics | scope region in ("us-east-1","us-west-2") | range 2026-01-01T00:00:00Z to 2026-01-01T01:00:00Z | where metric in ("AWS/EC2:CPUUtilization","AWS/EC2:NetworkIn")`, time.Now())
	if err != nil {
		t.Fatalf("dsl.Parse() error = %v", err)
	}
	resp, err := eng.Query(context.Background(), q, 100)
	if err != nil {
		t.Fatalf("Query() error = %v", err)
	}
	if !resp.Stats.Truncated {
		t.Fatalf("Stats.Truncated = false when unread metric selectors were aborted by request budget (rows=%d, status=%s, errors=%+v)", len(resp.Rows), resp.Status, resp.Errors)
	}
	if len(resp.Rows) >= 4 {
		t.Fatalf("expected budget to cap returned metric rows below 4, got %d", len(resp.Rows))
	}
	if strings.Contains(resp.Status, "error") {
		t.Fatalf("unexpected hard error status: %s", resp.Status)
	}
}
