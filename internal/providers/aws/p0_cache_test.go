package aws

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

func TestAWSSTSCallerIdentityCacheDeduplicatesAndReducesRequests(t *testing.T) {
	var stsCalls atomic.Int64
	var account atomic.Value
	account.Store("123456789012")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stsCalls.Add(1)
		w.Header().Set("Content-Type", "text/xml")
		acc := account.Load().(string)
		fmt.Fprintf(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Account>%s</Account><Arn>arn:aws:iam::%s:role/test</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`, acc, acc)
	}))
	defer srv.Close()

	t.Setenv("AWS_ACCESS_KEY_ID", "test-ak")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-sk")
	t.Setenv("AWS_ENDPOINT_URL_STS", srv.URL)

	adapter := newAWSAdapter("aws-sts-test", config.Profile{
		Provider:   model.ProviderAWS,
		Credential: config.Credential{Source: "env"},
		Scopes:     config.Scopes{Accounts: []string{"123456789012"}},
		Regions:    []string{"us-east-1"},
	})
	cfg, err := adapter.sdkConfig(context.Background(), "us-east-1", "test.op")
	if err != nil {
		t.Fatalf("sdkConfig: %v", err)
	}

	// 1. Concurrent cold start: singleflight must send strictly 1 STS RPC across 32 goroutines.
	var wg sync.WaitGroup
	var totalReqs atomic.Int64
	for range 32 {
		wg.Go(func() {
			_, reqs, err := adapter.verifyCallerAccount(context.Background(), cfg, "123456789012", "test.op")
			if err != nil {
				t.Errorf("verifyCallerAccount: %v", err)
				return
			}
			totalReqs.Add(int64(reqs))
		})
	}
	wg.Wait()
	if got := stsCalls.Load(); got != 1 {
		t.Fatalf("concurrent cold start STS calls = %d, want 1", got)
	}
	if got := totalReqs.Load(); got != 1 {
		t.Fatalf("concurrent cold start reported stsReqs = %d, want 1", got)
	}

	// 2. Subsequent calls within TTL hit cache with 0 STS requests.
	for range 10 {
		_, reqs, err := adapter.verifyCallerAccount(context.Background(), cfg, "123456789012", "test.op")
		if err != nil || reqs != 0 {
			t.Fatalf("cached call: reqs=%d err=%v", reqs, err)
		}
	}
	if got := stsCalls.Load(); got != 1 {
		t.Fatalf("post-cache STS calls = %d, want 1", got)
	}

	// 3. Mismatched account must fail and never be cached.
	account.Store("999999999999")
	if _, _, err := adapter.verifyCallerAccount(context.Background(), cfg, "222222222222", "test.op"); err == nil {
		t.Fatal("expected account mismatch error")
	}
	account.Store("222222222222")
	if _, reqs, err := adapter.verifyCallerAccount(context.Background(), cfg, "222222222222", "test.op"); err != nil || reqs != 1 {
		t.Fatalf("retry after failed account check must succeed: reqs=%d err=%v", reqs, err)
	}
}

func BenchmarkAWSSTSVerifiedCached(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprint(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
	}))
	defer srv.Close()
	b.Setenv("AWS_ACCESS_KEY_ID", "test-ak")
	b.Setenv("AWS_SECRET_ACCESS_KEY", "test-sk")
	b.Setenv("AWS_ENDPOINT_URL_STS", srv.URL)

	adapter := newAWSAdapter("aws-bench", config.Profile{
		Provider:   model.ProviderAWS,
		Credential: config.Credential{Source: "env"},
		Scopes:     config.Scopes{Accounts: []string{"123456789012"}},
		Regions:    []string{"us-east-1"},
	})
	cfg, err := adapter.sdkConfig(context.Background(), "us-east-1", "bench")
	if err != nil {
		b.Fatal(err)
	}
	if _, _, err := adapter.verifyCallerAccount(context.Background(), cfg, "123456789012", "bench"); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, reqs, err := adapter.verifyCallerAccount(context.Background(), cfg, "123456789012", "bench"); err != nil || reqs != 0 {
			b.Fatalf("reqs=%d err=%v", reqs, err)
		}
	}
}
