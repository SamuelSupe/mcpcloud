package providerkit

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestKeyedCacheSingleflightPanicPropagatesErrorToWaiters(t *testing.T) {
	cache := NewKeyedCache[string, *int](8, 0)
	started := make(chan struct{})
	release := make(chan struct{})

	var wg sync.WaitGroup
	// Leader goroutine panics after a waiter has joined the inflight call.
	wg.Go(func() {
		defer func() { _ = recover() }()
		_, _, _ = cache.GetOrLoadWithHit("k", func() (*int, error) {
			close(started)
			<-release
			panic("boom")
		})
	})
	<-started

	waiterEntered := make(chan struct{})
	waiterDone := make(chan struct{})
	var waiterVal *int
	var waiterHit bool
	var waiterErr error
	wg.Go(func() {
		defer close(waiterDone)
		close(waiterEntered)
		waiterVal, waiterHit, waiterErr = cache.GetOrLoadWithHit("k", func() (*int, error) {
			v := 99
			return &v, nil
		})
	})

	<-waiterEntered
	// Give the waiter goroutine time to park on <-call.done before leader panics.
	time.Sleep(20 * time.Millisecond)
	close(release)
	<-waiterDone
	wg.Wait()

	if waiterErr == nil || !errors.Is(waiterErr, errCacheLoadPanicked) {
		t.Fatalf("waiter after leader panic got val=%v hit=%v err=%v, want errCacheLoadPanicked", waiterVal, waiterHit, waiterErr)
	}
	if waiterHit || waiterVal != nil {
		t.Fatalf("waiter after leader panic must not report hit or non-nil val: val=%v hit=%v", waiterVal, waiterHit)
	}

	// Subsequent call must succeed normally because inflight entry was cleaned up.
	want := 42
	got, hit, err := cache.GetOrLoadWithHit("k", func() (*int, error) { return &want, nil })
	if err != nil || hit || got == nil || *got != 42 {
		t.Fatalf("post-panic load failed: got=%v hit=%v err=%v", got, hit, err)
	}
}
