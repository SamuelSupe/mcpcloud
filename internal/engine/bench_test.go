package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

func benchmarkCostRows(n int) []map[string]any {
	regions := []string{"us-east-1", "us-west-2", "eu-west-1", "ap-southeast-1", "ap-northeast-1"}
	currencies := []string{"USD", "EUR", "CNY"}
	rows := make([]map[string]any, n)
	for i := range n {
		rows[i] = map[string]any{
			"provider": "aws",
			"profile":  "aws-prod",
			"domain":   "cost",
			"service":  "ec2",
			"kind":     "cost_record",
			"id":       fmt.Sprintf("cost-%06d", i),
			"region":   regions[i%len(regions)],
			"scope":    map[string]any{"account_id": "123456789012"},
			"date":     "2026-01-15",
			"currency": currencies[i%len(currencies)],
			"amount":   json.Number(fmt.Sprintf("%d.%02d", (i%500)+1, i%100)),
		}
	}
	return rows
}

func BenchmarkEngineSortAndAggregate20k(b *testing.B) {
	rows := benchmarkCostRows(20_000)
	adapter := &benchAdapter{
		profile:  "aws-prod",
		provider: model.ProviderAWS,
		rows:     rows,
	}
	reg, err := provider.NewRegistry(adapter)
	if err != nil {
		b.Fatal(err)
	}
	limits := config.Default().Limits
	eng := New(reg, limits)
	q, err := eng.Parse(`costs | scope profile in ("aws-prod") | where region in ("us-east-1", "eu-west-1", "ap-southeast-1") | range "2026-01-01" to "2026-01-31" | summarize sum(amount), count() by currency, region | sort sum_amount desc | limit 50`)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		res, err := eng.QueryAll(context.Background(), q)
		if err != nil || len(res.Rows) == 0 {
			b.Fatalf("QueryAll failed: %v, rows=%d", err, len(res.Rows))
		}
	}
}

func BenchmarkEngineAggregateAndSort20kDirect(b *testing.B) {
	rows := benchmarkCostRows(20_000)
	q, err := New(nil, config.Default().Limits).Parse(`costs | range "2026-01-01" to "2026-01-31" | summarize sum(amount), count() by currency, region | sort sum_amount desc | limit 50`)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		agg, err := aggregateRows(rows, q.Aggregates, q.GroupBy)
		if err != nil || len(agg) == 0 {
			b.Fatalf("aggregateRows failed: %v", err)
		}
		sortRows(agg, q.Sort)
	}
}

func BenchmarkEnginePostureEnrichmentMixed(b *testing.B) {
	// 256 mixed resources: 224 instances + 32 disks; filter has attributes on left, kind == "disk" on right.
	// Each detail read sleeps 2ms to simulate real cloud API RTT.
	rows := make([]map[string]any, 0, 256)
	for i := range 224 {
		id := fmt.Sprintf("i-%06d", i)
		rows = append(rows, map[string]any{
			"provider": "aws", "profile": "aws-prod", "domain": "compute", "service": "ec2", "kind": "instance",
			"id": id, "name": id, "region": "us-east-1",
			"scope":      map[string]any{"account_id": "123456789012"},
			"attributes": map[string]any{},
			"native":     map[string]any{"resource_type": "ec2:instance"},
		})
	}
	for i := range 32 {
		id := fmt.Sprintf("vol-%06d", i)
		rows = append(rows, map[string]any{
			"provider": "aws", "profile": "aws-prod", "domain": "compute", "service": "ec2", "kind": "disk",
			"id": id, "name": id, "region": "us-east-1",
			"scope":      map[string]any{"account_id": "123456789012"},
			"attributes": map[string]any{},
			"native":     map[string]any{"resource_type": "ec2:volume"},
		})
	}
	adapter := &benchAdapter{
		profile:     "aws-prod",
		provider:    model.ProviderAWS,
		rows:        rows,
		detailDelay: 2 * time.Millisecond,
	}
	reg, err := provider.NewRegistry(adapter)
	if err != nil {
		b.Fatal(err)
	}
	limits := config.Default().Limits
	limits.Concurrency = 16
	eng := New(reg, limits)
	q, err := eng.Parse(`resources | scope profile in ("aws-prod") | where attributes.encrypted == false and kind == "disk" | include posture | limit 50`)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		res, err := eng.QueryAll(context.Background(), q)
		if err != nil || len(res.Rows) != 32 {
			b.Fatalf("QueryAll failed: %v, rows=%d, errors=%v", err, len(res.Rows), res.Errors)
		}
	}
}

type benchAdapter struct {
	profile     string
	provider    model.Provider
	rows        []map[string]any
	detailDelay time.Duration
}

func (a *benchAdapter) Provider() model.Provider { return a.provider }
func (a *benchAdapter) Profile() string          { return a.profile }
func (a *benchAdapter) Capabilities() []provider.Capability {
	return []provider.Capability{
		{Provider: a.provider, Source: model.SourceResources, Status: "inventory", Operations: []string{"aws.resourceexplorer.search"}},
		{Provider: a.provider, Source: model.SourceCosts, Status: "available", Operations: []string{"aws.costexplorer.get_cost_and_usage"}},
	}
}
func (a *benchAdapter) Operations() []provider.Operation {
	return []provider.Operation{
		{Name: "aws.ec2.describe_instance", Provider: a.provider, Service: "ec2", Parameters: map[string]any{"instance_id": map[string]any{"type": "string"}}},
		{Name: provider.AWSVolumePostureOperation, Provider: a.provider, Service: "ec2", Parameters: map[string]any{"volume_id": map[string]any{"type": "string"}}},
	}
}
func (a *benchAdapter) Readiness(context.Context) model.ProfileStatus {
	return model.ProfileStatus{Name: a.profile, Provider: a.provider, Ready: true, Status: "ready"}
}
func (a *benchAdapter) Query(_ context.Context, req provider.QueryRequest) (provider.Page, error) {
	// Return fresh shallow copies of rows because engine mutates attributes/native on each query.
	out := make([]map[string]any, len(a.rows))
	for i, r := range a.rows {
		cp := make(map[string]any, len(r))
		for k, v := range r {
			cp[k] = v
		}
		if _, ok := r["attributes"]; ok {
			cp["attributes"] = map[string]any{}
		}
		out[i] = cp
	}
	return provider.Page{Rows: out, Scanned: len(out), Requests: 1}, nil
}
func (a *benchAdapter) NativeRead(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	if a.detailDelay > 0 {
		select {
		case <-time.After(a.detailDelay):
		case <-ctx.Done():
			return provider.Page{}, ctx.Err()
		}
	}
	id, _ := req.Params["volume_id"].(string)
	if id == "" {
		id, _ = req.Params["instance_id"].(string)
	}
	row := map[string]any{
		"provider": string(a.provider), "profile": a.profile, "id": id, "region": req.Region,
		"scope": map[string]any{"account_id": "123456789012"},
		"attributes": map[string]any{
			"encrypted":              false,
			"encryption_key_manager": "none",
			"vpc_id":                 "vpc-1",
		},
	}
	return provider.Page{Rows: []map[string]any{row}, Scanned: 1, Requests: 1}, nil
}
