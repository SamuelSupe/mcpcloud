package providerkit

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

func TestKeyedCacheBoundedConcurrentAndNoErrorCaching(t *testing.T) {
	c := NewKeyedCache[int, int](8, 0)
	var calls atomic.Int64
	if _, err := c.GetOrLoad(1, func() (int, error) {
		calls.Add(1)
		return 0, errors.New("transient")
	}); err == nil {
		t.Fatal("expected error")
	}
	// Errors must never be cached.
	v, hit, err := c.GetOrLoadWithHit(1, func() (int, error) {
		calls.Add(1)
		return 42, nil
	})
	if err != nil || hit || v != 42 || calls.Load() != 2 {
		t.Fatalf("v=%d hit=%v err=%v calls=%d", v, hit, err, calls.Load())
	}
	// Second read hits cache.
	v, hit, err = c.GetOrLoadWithHit(1, func() (int, error) {
		calls.Add(1)
		return 999, nil
	})
	if err != nil || !hit || v != 42 || calls.Load() != 2 {
		t.Fatalf("expected hit: v=%d hit=%v err=%v calls=%d", v, hit, err, calls.Load())
	}

	var wg sync.WaitGroup
	for g := range 16 {
		g := g
		wg.Go(func() {
			for i := range 50 {
				k := 100 + (g*50+i)%16
				got, err := c.GetOrLoad(k, func() (int, error) { return k * 10, nil })
				if err != nil || got != k*10 {
					t.Errorf("k=%d got=%d err=%v", k, got, err)
				}
			}
		})
	}
	wg.Wait()
	if size := c.Len(); size > 8 {
		t.Fatalf("cache size %d exceeded maxSize 8", size)
	}
	if size := c.Len(); size != 8 {
		t.Fatalf("single-entry CLOCK eviction must keep cache full (8), got %d", size)
	}
}

func TestKeyedCacheSingleflightDeduplicatesConcurrentMisses(t *testing.T) {
	c := NewKeyedCache[string, int](16, 0)
	var loads atomic.Int64
	gate := make(chan struct{})
	started := make(chan struct{}, 1)

	var wg sync.WaitGroup
	const callers = 32
	results := make([]int, callers)
	for i := range callers {
		i := i
		wg.Go(func() {
			v, err := c.GetOrLoad("shared-key", func() (int, error) {
				if loads.Add(1) == 1 {
					started <- struct{}{}
				}
				<-gate
				return 777, nil
			})
			if err != nil {
				t.Errorf("caller %d err=%v", i, err)
				return
			}
			results[i] = v
		})
	}
	<-started
	time.Sleep(10 * time.Millisecond)
	close(gate)
	wg.Wait()

	if got := loads.Load(); got != 1 {
		t.Fatalf("singleflight loads=%d, want 1", got)
	}
	for i, v := range results {
		if v != 777 {
			t.Fatalf("caller %d got %d, want 777", i, v)
		}
	}
}

func TestKeyedCacheTTLExpirationAndSingleEntryEviction(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	c := NewKeyedCache[int, int](3, 30*time.Second)
	c.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	var loads atomic.Int64
	for k := 1; k <= 3; k++ {
		v, err := c.GetOrLoad(k, func() (int, error) {
			loads.Add(1)
			return k * 100, nil
		})
		if err != nil || v != k*100 {
			t.Fatalf("insert k=%d: v=%d err=%v", k, v, err)
		}
	}
	// Touch keys 1 and 2 so key 3 is evicted only when a 4th key arrives (no avalanche!).
	if _, err := c.GetOrLoad(4, func() (int, error) { loads.Add(1); return 400, nil }); err != nil {
		t.Fatal(err)
	}
	if c.Len() != 3 {
		t.Fatalf("single-entry eviction must retain 3 entries, got %d", c.Len())
	}

	// Advance past TTL: existing key must expire and reload.
	mu.Lock()
	now = now.Add(31 * time.Second)
	mu.Unlock()

	v, hit, err := c.GetOrLoadWithHit(4, func() (int, error) {
		loads.Add(1)
		return 401, nil
	})
	if err != nil || hit || v != 401 {
		t.Fatalf("post-TTL reload: v=%d hit=%v err=%v", v, hit, err)
	}
}

func TestNativeRouterO1Dispatch(t *testing.T) {
	r := NewNativeRouter(4)
	r.Register(provider.Operation{Name: "op.a"}, func(context.Context, provider.NativeRequest) (provider.Page, error) {
		return provider.Page{Scanned: 7}, nil
	})
	if len(r.Operations()) != 1 {
		t.Fatalf("ops=%d", len(r.Operations()))
	}
	page, ok, err := r.Dispatch(context.Background(), provider.NativeRequest{Operation: "op.a"})
	if !ok || err != nil || page.Scanned != 7 {
		t.Fatalf("dispatch op.a: ok=%v err=%v page=%+v", ok, err, page)
	}
	if _, ok, _ := r.Dispatch(context.Background(), provider.NativeRequest{Operation: "op.missing"}); ok {
		t.Fatal("missing op unexpectedly matched")
	}
}
