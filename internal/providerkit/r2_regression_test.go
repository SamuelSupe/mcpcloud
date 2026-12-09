package providerkit

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestKeyedCacheGetOrLoadContextNoLeaderPoisoning(t *testing.T) {
	c := NewKeyedCache[string, string](8, time.Minute)
	started := make(chan struct{})
	release := make(chan struct{})
	var loads atomic.Int32

	loader := func(ctx context.Context) (string, error) {
		loads.Add(1)
		close(started)
		select {
		case <-release:
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			return "healthy-value", nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)

	var err1 error
	go func() {
		defer wg.Done()
		_, _, err1 = c.GetOrLoadContext(ctx1, "k1", loader)
	}()

	<-started
	var val2 string
	var hit2 bool
	var err2 error
	go func() {
		defer wg.Done()
		val2, hit2, err2 = c.GetOrLoadContext(context.Background(), "k1", loader)
	}()

	// Give waiter a moment to join inflight, then cancel leader's context.
	time.Sleep(15 * time.Millisecond)
	cancel1()
	time.Sleep(10 * time.Millisecond)
	close(release)
	wg.Wait()

	if !errors.Is(err1, context.Canceled) {
		t.Fatalf("leader err = %v, want context.Canceled", err1)
	}
	if err2 != nil || val2 != "healthy-value" || !hit2 {
		t.Fatalf("waiter got (%q, %v, %v), want (healthy-value, true, nil)", val2, hit2, err2)
	}
	if loads.Load() != 1 {
		t.Fatalf("loader invocations = %d, want 1", loads.Load())
	}
	val3, hit3, err3 := c.GetOrLoadContext(context.Background(), "k1", loader)
	if err3 != nil || val3 != "healthy-value" || !hit3 {
		t.Fatalf("cached follow-up got (%q, %v, %v), want (healthy-value, true, nil)", val3, hit3, err3)
	}
}

func TestKeyedCacheGetOrLoadContextWaiterCancelsWithoutHang(t *testing.T) {
	c := NewKeyedCache[string, string](8, time.Minute)
	started := make(chan struct{})
	unblock := make(chan struct{})
	defer close(unblock)

	go func() {
		_, _, _ = c.GetOrLoadContext(context.Background(), "slow", func(context.Context) (string, error) {
			close(started)
			<-unblock
			return "done", nil
		})
	}()
	<-started

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, err := c.GetOrLoadContext(ctx, "slow", func(context.Context) (string, error) {
		return "unexpected", nil
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiter err = %v, want context.DeadlineExceeded", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("waiter hung for %v instead of honoring ctx deadline", time.Since(start))
	}
}

func TestKeyedCacheGetOrLoadContextPanicRecovers(t *testing.T) {
	c := NewKeyedCache[string, string](8, time.Minute)
	_, _, err := c.GetOrLoadContext(context.Background(), "boom", func(context.Context) (string, error) {
		panic("kaboom")
	})
	if !errors.Is(err, errCacheLoadPanicked) {
		t.Fatalf("panic err = %v, want errCacheLoadPanicked", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestNoRedirectTransportBlocksRedirectsHTTPAndTraversal(t *testing.T) {
	closed := false
	base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"https://evil.example/steal"}},
			Body:       &trackingCloser{ReadCloser: io.NopCloser(strings.NewReader("")), closed: &closed},
		}, nil
	})

	rt := NoRedirectTransport(base, true)
	reqHTTP, _ := http.NewRequest(http.MethodGet, "http://ecs.aliyuncs.com/", nil)
	if _, err := rt.RoundTrip(reqHTTP); err == nil || !strings.Contains(err.Error(), "non-HTTPS") {
		t.Fatalf("plaintext HTTP error = %v, want non-HTTPS refusal", err)
	}

	reqTrav, _ := http.NewRequest(http.MethodGet, "https://cce.cn-north-4.myhuaweicloud.com/api/v3/projects/p1/clusters/c1/../../other", nil)
	if _, err := rt.RoundTrip(reqTrav); err == nil || !strings.Contains(err.Error(), "traversal") {
		t.Fatalf("path traversal error = %v, want traversal refusal", err)
	}

	reqRedir, _ := http.NewRequest(http.MethodGet, "https://cvm.tencentcloudapi.com/", nil)
	if _, err := rt.RoundTrip(reqRedir); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("redirect error = %v, want blocked redirect", err)
	}
	if !closed {
		t.Fatal("blocked 3xx response body was not closed")
	}
}

type trackingCloser struct {
	io.ReadCloser
	closed *bool
}

func (c *trackingCloser) Close() error {
	*c.closed = true
	return c.ReadCloser.Close()
}
