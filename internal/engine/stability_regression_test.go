package engine

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/dsl"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

func TestTargetBudgetReleaseReturnsBorrowedSharedUnits(t *testing.T) {
	pool, budgets := newSharedBudget(100, 2)
	b0, b1 := &budgets[0], &budgets[1]
	// b1 releases all 50 into shared; shared = 50, b0.reserved = 50.
	b1.releaseRemaining()
	if got := pool.shared.Load(); got != 50 {
		t.Fatalf("shared = %d, want 50", got)
	}
	// b0 claims 90 (50 reserved + 40 shared), spends 10, releases 80.
	claim := b0.acquireClaim(90)
	if claim.fromReserved != 50 || claim.fromShared != 40 {
		t.Fatalf("claim = %+v, want {50, 40}", claim)
	}
	b0.releaseClaim(claim, 80)
	// All 40 borrowed shared units must return to pool.shared rather than hoarding in b0.reserved.
	if got := pool.shared.Load(); got != 50 {
		t.Fatalf("shared after releaseClaim = %d, want 50 (borrowed units hoarded!)", got)
	}
	if b0.available() != 90 {
		t.Fatalf("b0.available() = %d, want 90", b0.available())
	}

	// Plain release() must also cap b.reserved at maxReserved (50) and overflow excess (30) to shared.
	pool2, budgets2 := newSharedBudget(100, 2)
	budgets2[1].releaseRemaining() // shared=50, b0.reserved=50
	got := budgets2[0].acquire(80)
	budgets2[0].release(got)
	if pool2.shared.Load() != 50 {
		t.Fatalf("shared after plain release = %d, want 50", pool2.shared.Load())
	}
}

func TestCancellationDuringSDKCallPreservesRequestCountAndCause(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var observed error
	_, calls, err := readPageWithRetry(ctx, 2, 1, func(int) (provider.Page, error) {
		cancel()
		return provider.Page{Requests: 2}, &provider.Error{Code: "sdk_error", Retryable: true}
	}, func(_ int, _ provider.Page, err error, _ time.Time) { observed = err })
	if !errors.Is(err, context.Canceled) || !errors.Is(observed, context.Canceled) || calls != 2 {
		t.Fatalf("calls=%d, returned=%v, audit=%v", calls, err, observed)
	}
}

func TestReadPageWithPolicyCapsRetryAttempts(t *testing.T) {
	var attempts atomic.Int32
	_, reqs, err := readPageWithPolicy(
		context.Background(),
		nil,
		"p",
		"r",
		500, // full multi-page budget
		1,
		func(time.Duration) time.Duration { return time.Nanosecond },
		func(int) (provider.Page, error) {
			attempts.Add(1)
			return provider.Page{Requests: 1}, &provider.Error{Code: "throttled", Retryable: true}
		},
		nil,
	)
	if err == nil {
		t.Fatal("expected retryable error")
	}
	if attempts.Load() != maxReadAttempts || reqs != maxReadAttempts {
		t.Fatalf("attempts=%d reqs=%d, want %d", attempts.Load(), reqs, maxReadAttempts)
	}
}

type stubEngineAdapter struct {
	name    string
	cloud   model.Provider
	ops     []provider.Operation
	caps    []provider.Capability
	queryFn func(context.Context, provider.QueryRequest) (provider.Page, error)
	readFn  func(context.Context, provider.NativeRequest) (provider.Page, error)
}

func (s *stubEngineAdapter) Provider() model.Provider            { return s.cloud }
func (s *stubEngineAdapter) Profile() string                     { return s.name }
func (s *stubEngineAdapter) Capabilities() []provider.Capability { return s.caps }
func (s *stubEngineAdapter) Operations() []provider.Operation    { return s.ops }
func (s *stubEngineAdapter) Readiness(context.Context) model.ProfileStatus {
	return model.ProfileStatus{Name: s.name, Provider: s.cloud, Ready: true, Status: "ready"}
}
func (s *stubEngineAdapter) Query(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	return s.queryFn(ctx, req)
}
func (s *stubEngineAdapter) NativeRead(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	return s.readFn(ctx, req)
}

func TestReadTargetStickyTruncationAndBudgetExhaustedTOCTOU(t *testing.T) {
	// Target A drops rows on page 1 due to scan budget exhaustion; sibling Target B then
	// finishes and releases its unused scan budget. Target A must still report Truncated=true
	// and emit query_budget_exceeded (never silently returning status="ok", Truncated=false).
	aDropped := make(chan struct{})
	bReleased := make(chan struct{})

	reg, err := provider.NewRegistry(
		&stubEngineAdapter{
			name:  "target-a",
			cloud: model.ProviderAWS,
			caps:  []provider.Capability{{Source: model.SourceStorageAccess, Operations: []string{"aws.s3.scan_access"}}},
			queryFn: func(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
				if req.PageToken == "" {
					rows := []map[string]any{
						{"id": "b1", "region": "us-east-1"},
						{"id": "b2", "region": "us-east-1"},
						{"id": "b3", "region": "us-east-1"},
					}
					return provider.Page{Rows: rows, Scanned: 3, Requests: 1, NextToken: "p2"}, nil
				}
				// Should never be called after dropping rows from page 1.
				t.Errorf("unexpected second page read after page 1 dropped rows")
				return provider.Page{Rows: nil, Scanned: 0, Requests: 1}, nil
			},
		},
		&stubEngineAdapter{
			name:  "target-b",
			cloud: model.ProviderAWS,
			caps:  []provider.Capability{{Source: model.SourceStorageAccess, Operations: []string{"aws.s3.scan_access"}}},
			queryFn: func(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
				select {
				case <-aDropped:
				case <-time.After(10 * time.Millisecond):
				}
				defer close(bReleased)
				return provider.Page{Rows: nil, Scanned: 0, Requests: 1}, nil
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	// Total scan budget = 4 across 2 targets -> 2 per target. Target A returns 3 rows (>2).
	limits := config.Default().Limits
	limits.MaxScannedItems = 4
	limits.MaxProviderRequests = 20
	eng := New(reg, limits)

	q, err := dsl.Parse(`storage_access | limit 10`, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.QueryAll(context.Background(), q)
	if err != nil {
		t.Fatalf("QueryAll: %v", err)
	}
	if !res.Stats.Truncated {
		t.Fatalf("expected Truncated=true when page 1 dropped rows, got %+v", res.Stats)
	}
	foundBudgetErr := false
	for _, e := range res.Errors {
		if e.Code == "query_budget_exceeded" {
			foundBudgetErr = true
		}
	}
	if !foundBudgetErr || res.Status != "partial" {
		t.Fatalf("expected status=partial with query_budget_exceeded, got status=%s errors=%+v", res.Status, res.Errors)
	}
}

func TestEnrichPageRowsMixedNonEnrichableAndTightBudget(t *testing.T) {
	// 4 non-enrichable rows (VPCs) + 4 EBS volumes (minRequests=2, attemptBudget=3).
	// MaxProviderRequests=10 (1 for list + 9 remaining for 4 volumes * 2 requests = 8 <= 9).
	// Static batch partitioning (9 / 8 = 1 < 2) previously failed all 4 volumes.
	var detailCalls atomic.Int32
	reg, err := provider.NewRegistry(&stubEngineAdapter{
		name:  "aws-prod",
		cloud: model.ProviderAWS,
		caps:  []provider.Capability{{Source: model.SourceResources, Operations: []string{"aws.resourceexplorer.search"}}},
		ops: []provider.Operation{
			{Name: provider.AWSVolumePostureOperation, Provider: model.ProviderAWS, Service: "ec2", RequestsPerRead: 2},
		},
		queryFn: func(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
			rows := make([]map[string]any, 0, 8)
			for i := range 4 {
				rows = append(rows, map[string]any{
					"id":     fmt.Sprintf("vpc-%d", i),
					"region": "us-east-1",
					"scope":  map[string]any{"account_id": "123456789012"},
					"native": map[string]any{"resource_type": "AWS::EC2::VPC"},
				})
			}
			for i := range 4 {
				rows = append(rows, map[string]any{
					"id":     fmt.Sprintf("arn:aws:ec2:us-east-1:123456789012:volume/vol-%d", i),
					"region": "us-east-1",
					"scope":  map[string]any{"account_id": "123456789012"},
					"native": map[string]any{"resource_type": "AWS::EC2::Volume"},
				})
			}
			return provider.Page{Rows: rows, Scanned: len(rows), Requests: 1}, nil
		},
		readFn: func(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
			detailCalls.Add(1)
			vid, _ := req.Params["volume_id"].(string)
			return provider.Page{
				Requests: 2,
				Scanned:  1,
				Rows: []map[string]any{{
					"id":     vid,
					"region": "us-east-1",
					"scope":  map[string]any{"account_id": "123456789012"},
					"attributes": map[string]any{
						"encrypted":              true,
						"encryption_key_manager": "platform",
					},
				}},
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	limits := config.Default().Limits
	limits.Concurrency = 8
	limits.MaxProviderRequests = 10
	eng := New(reg, limits)

	q, err := dsl.Parse(`resources | scope profile in ("aws-prod") | include posture | limit 20`, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.QueryAll(context.Background(), q)
	if err != nil {
		t.Fatalf("QueryAll: %v", err)
	}
	if res.Status != "ok" || len(res.Errors) != 0 || detailCalls.Load() != 4 {
		t.Fatalf("expected all 4 volumes enriched with 0 errors: status=%s calls=%d errors=%+v", res.Status, detailCalls.Load(), res.Errors)
	}
}

func TestEngineWorkerPanicRecoveredWithoutCrashingProcess(t *testing.T) {
	reg, err := provider.NewRegistry(
		&stubEngineAdapter{
			name:  "panicker",
			cloud: model.ProviderAWS,
			caps:  []provider.Capability{{Source: model.SourceResources, Operations: []string{"aws.resourceexplorer.search"}}},
			queryFn: func(context.Context, provider.QueryRequest) (provider.Page, error) {
				panic("unexpected SDK panic")
			},
		},
		&stubEngineAdapter{
			name:  "healthy",
			cloud: model.ProviderAWS,
			caps:  []provider.Capability{{Source: model.SourceResources, Operations: []string{"aws.resourceexplorer.search"}}},
			queryFn: func(context.Context, provider.QueryRequest) (provider.Page, error) {
				return provider.Page{
					Rows:     []map[string]any{{"id": "ok-1", "region": "us-east-1"}},
					Scanned:  1,
					Requests: 1,
				}, nil
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	eng := New(reg, config.Default().Limits)
	q, err := dsl.Parse(`resources | limit 10`, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.QueryAll(context.Background(), q)
	if err != nil {
		t.Fatalf("QueryAll returned err=%v", err)
	}
	if res.Status != "partial" || len(res.Rows) != 1 || res.Coverage.Failed != 1 || res.Coverage.Succeeded != 1 {
		t.Fatalf("unexpected panic recovery result: %+v", res)
	}
	if len(res.Errors) != 1 || res.Errors[0].Code != "internal_error" {
		t.Fatalf("expected internal_error for panicked worker, got %+v", res.Errors)
	}

	// Also verify enrichment worker panic recovery (wg.Go in enrichPageRows).
	var mu sync.Mutex
	seen := 0
	reg2, err := provider.NewRegistry(&stubEngineAdapter{
		name:  "enrich-panicker",
		cloud: model.ProviderAWS,
		caps:  []provider.Capability{{Source: model.SourceResources, Operations: []string{"aws.resourceexplorer.search"}}},
		ops: []provider.Operation{
			{Name: provider.AWSVolumePostureOperation, Provider: model.ProviderAWS, Service: "ec2", RequestsPerRead: 2},
		},
		queryFn: func(context.Context, provider.QueryRequest) (provider.Page, error) {
			return provider.Page{
				Requests: 1,
				Scanned:  2,
				Rows: []map[string]any{
					{"id": "arn:aws:ec2:us-east-1:123456789012:volume/vol-ok", "region": "us-east-1", "scope": map[string]any{"account_id": "123456789012"}, "native": map[string]any{"resource_type": "AWS::EC2::Volume"}},
					{"id": "arn:aws:ec2:us-east-1:123456789012:volume/vol-boom", "region": "us-east-1", "scope": map[string]any{"account_id": "123456789012"}, "native": map[string]any{"resource_type": "AWS::EC2::Volume"}},
				},
			}, nil
		},
		readFn: func(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
			mu.Lock()
			seen++
			mu.Unlock()
			if req.Params["volume_id"] == "vol-boom" {
				panic("enrichment boom")
			}
			return provider.Page{
				Requests: 2,
				Scanned:  1,
				Rows:     []map[string]any{{"id": "vol-ok", "region": "us-east-1", "scope": map[string]any{"account_id": "123456789012"}, "attributes": map[string]any{"encrypted": true}}},
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	eng2 := New(reg2, config.Default().Limits)
	q2, _ := dsl.Parse(`resources | include posture | limit 10`, time.Now())
	res2, err := eng2.QueryAll(context.Background(), q2)
	if err != nil {
		t.Fatalf("enrich QueryAll: %v", err)
	}
	if res2.Status != "partial" || len(res2.Rows) != 2 {
		t.Fatalf("unexpected enrich panic recovery result: %+v", res2)
	}
	foundInternal := false
	for _, e := range res2.Errors {
		if e.Code == "internal_error" {
			foundInternal = true
		}
	}
	if !foundInternal {
		t.Fatalf("expected internal_error from panicked enrichment worker, got %+v", res2.Errors)
	}
	_ = errors.New
}

func TestProviderPanicOnContinuationKeepsCompletedPages(t *testing.T) {
	adapter := &stubEngineAdapter{name: "db", cloud: model.ProviderAWS,
		queryFn: func(_ context.Context, req provider.QueryRequest) (provider.Page, error) {
			if req.PageToken != "" {
				panic("SDK failed to decode the second page")
			}
			return provider.Page{Rows: []map[string]any{{"id": "first"}}, NextToken: "next", Requests: 1}, nil
		},
	}
	e := newTestEngine(t, adapter)
	audit := &auditRecorder{}
	e.SetAuditSink(audit)
	q, err := e.Parse("resources | summarize count()")
	if err != nil {
		t.Fatal(err)
	}
	result, err := e.QueryAll(t.Context(), q)
	if err != nil || result.Status != "partial" || result.Coverage.Failed != 1 || !result.Stats.InputTruncated ||
		len(result.Rows) != 1 || result.Rows[0]["count"] != 1 || result.Stats.Requests != 2 || result.Stats.Scanned != 1 ||
		len(result.Errors) != 1 || result.Errors[0].Code != "internal_error" {
		t.Fatalf("continuation panic lost the subtotal or failed attempt: %+v, %v", result, err)
	}
	if events := audit.snapshot(); len(events) != 2 || events[1].ErrorCode != "internal_error" {
		t.Fatalf("provider attempts: %+v", events)
	}
}

type budgetBackupAdapter struct {
	*engineAdapter
	scanned atomic.Int32
}

func TestConcurrentTargetsDoNotSpendTheSameScanRemainder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limits := config.Default().Limits
		limits.Concurrency = 2
		limits.MaxScannedItems = 5
		var inspected atomic.Int32
		adapter := &stubEngineAdapter{name: "db", cloud: model.ProviderAWS,
			queryFn: func(_ context.Context, req provider.QueryRequest) (provider.Page, error) {
				time.Sleep(time.Second)
				inspected.Add(int32(req.Limit))
				return provider.Page{Scanned: req.Limit}, nil
			},
		}
		e := newTestEngineWithLimits(t, limits, adapter)
		q, err := e.Parse(`resources | scope region in ("east", "west")`)
		if err != nil {
			t.Fatal(err)
		}
		result, err := e.QueryAll(t.Context(), q)
		if err != nil || result.Status != "ok" || int(inspected.Load()) != limits.MaxScannedItems || result.Stats.Scanned != limits.MaxScannedItems {
			t.Fatalf("provider inspected %d records, result %+v, error %v", inspected.Load(), result, err)
		}
	})
}

func (a *budgetBackupAdapter) ReadDatabaseBackupPage(_ context.Context, req provider.DatabaseBackupRequest) (provider.DatabaseBackupPage, error) {
	time.Sleep(time.Second) // Let all concurrent requests start before any page completes.
	a.scanned.Add(int32(req.Limit))
	return provider.DatabaseBackupPage{Scanned: req.Limit}, nil
}

func TestConcurrentBackupReadsReserveScanBudgetBeforeCallingProvider(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limits := config.Default().Limits
		limits.Concurrency = 2
		limits.MaxScannedItems = 4
		a := &budgetBackupAdapter{engineAdapter: &engineAdapter{profile: "db", provider: model.ProviderGCP}}
		for _, id := range []string{"a", "b"} {
			a.rows = append(a.rows, map[string]any{"id": id, "region": "eu", "attributes": map[string]any{
				"posture": map[string]any{}, "evidence": map[string]any{},
			}})
		}
		e := newTestEngineWithLimits(t, limits, a)
		q, err := e.Parse("database_posture | include backups")
		if err != nil {
			t.Fatal(err)
		}
		result, err := e.QueryAll(t.Context(), q)
		inspected := len(a.rows) + int(a.scanned.Load())
		if err != nil || inspected != limits.MaxScannedItems || result.Stats.Scanned != inspected {
			t.Fatalf("provider inspected %d records, configured maximum %d, result %+v, error %v", inspected, limits.MaxScannedItems, result, err)
		}
	})
}
