package providerkit

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

var errCacheLoadPanicked = errors.New("providerkit: cache loader panicked")

const (
	defaultCacheCap      = 32
	defaultLoadTimeout   = 30 * time.Second
	maxDetachedLoadBound = 2 * time.Minute
)

type cacheEntry[K comparable, V any] struct {
	key       K
	val       V
	expiresAt int64 // unix nanos; 0 means no expiration
	used      atomic.Bool
}

type flightCall[V any] struct {
	done chan struct{}
	val  V
	err  error
}

// KeyedCache is a bounded, concurrency-safe value cache with singleflight
// deduplication, optional TTL expiration, and single-entry CLOCK eviction.
// The zero value is ready for use (maxSize=32, no TTL).
type KeyedCache[K comparable, V any] struct {
	mu       sync.RWMutex
	maxSize  int
	ttl      time.Duration
	now      func() time.Time
	entries  map[K]*cacheEntry[K, V]
	ring     []K
	hand     int
	inflight map[K]*flightCall[V]
}

// NewKeyedCache creates a bounded KeyedCache with optional capacity and TTL.
// Non-positive maxSize uses the default cap (32); non-positive ttl disables expiry.
func NewKeyedCache[K comparable, V any](maxSize int, ttl time.Duration) *KeyedCache[K, V] {
	return &KeyedCache[K, V]{maxSize: maxSize, ttl: ttl}
}

func (c *KeyedCache[K, V]) nowNano() int64 {
	if c.now != nil {
		return c.now().UnixNano()
	}
	return time.Now().UnixNano()
}

func (c *KeyedCache[K, V]) limit() int {
	if c.maxSize > 0 {
		return c.maxSize
	}
	return defaultCacheCap
}

// GetOrLoad returns the cached value for key or invokes load once per concurrent
// miss (singleflight). Errors are never cached.
func (c *KeyedCache[K, V]) GetOrLoad(key K, load func() (V, error)) (V, error) {
	v, _, err := c.GetOrLoadWithHit(key, load)
	return v, err
}

// GetOrLoadWithHit behaves like GetOrLoad and additionally reports whether the
// caller was served without invoking load (cache hit or shared singleflight waiter).
func (c *KeyedCache[K, V]) GetOrLoadWithHit(key K, load func() (V, error)) (V, bool, error) {
	// Fast path: concurrent read lock without allocating or bouncing cache lines.
	var now int64
	if c.ttl > 0 {
		now = c.nowNano()
	}
	c.mu.RLock()
	if c.entries != nil {
		if e, ok := c.entries[key]; ok {
			if e.expiresAt == 0 || now < e.expiresAt {
				if !e.used.Load() {
					e.used.Store(true)
				}
				val := e.val
				c.mu.RUnlock()
				return val, true, nil
			}
		}
	}
	c.mu.RUnlock()

	// Slow path: acquire write lock, re-check cache, or join/start singleflight call.
	c.mu.Lock()
	if c.ttl > 0 {
		now = c.nowNano()
	}
	if c.entries != nil {
		if e, ok := c.entries[key]; ok {
			if e.expiresAt == 0 || now < e.expiresAt {
				e.used.Store(true)
				val := e.val
				c.mu.Unlock()
				return val, true, nil
			}
			c.deleteLocked(key)
		}
	}
	if c.inflight != nil {
		if call, ok := c.inflight[key]; ok {
			c.mu.Unlock()
			<-call.done
			return call.val, call.err == nil, call.err
		}
	} else {
		c.inflight = make(map[K]*flightCall[V], 4)
	}
	call := &flightCall[V]{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	var (
		val V
		err error
	)
	completed := false
	defer func() {
		if !completed {
			// Load panicked: publish an error and clean up inflight so waiters never
			// deadlock or receive a zero value with err == nil.
			c.mu.Lock()
			delete(c.inflight, key)
			call.err = errCacheLoadPanicked
			c.mu.Unlock()
			close(call.done)
		}
	}()

	val, err = load()

	c.mu.Lock()
	delete(c.inflight, key)
	if err == nil {
		var expiresAt int64
		if c.ttl > 0 {
			expiresAt = c.nowNano() + c.ttl.Nanoseconds()
		}
		c.insertLocked(key, val, expiresAt)
	}
	call.val = val
	call.err = err
	completed = true
	close(call.done)
	c.mu.Unlock()

	return val, false, err
}

// GetOrLoadContext returns the cached value for key or invokes load once per
// concurrent miss (singleflight). Waiters respect ctx cancellation while
// waiting on an in-flight load, and load executes with a detached bounded
// context so one caller's short deadline or disconnect cannot poison healthy
// concurrent callers sharing the same singleflight entry.
func (c *KeyedCache[K, V]) GetOrLoadContext(ctx context.Context, key K, load func(context.Context) (V, error)) (V, bool, error) {
	var zero V
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, false, err
	}
	var now int64
	if c.ttl > 0 {
		now = c.nowNano()
	}
	c.mu.RLock()
	if c.entries != nil {
		if e, ok := c.entries[key]; ok {
			if e.expiresAt == 0 || now < e.expiresAt {
				if !e.used.Load() {
					e.used.Store(true)
				}
				val := e.val
				c.mu.RUnlock()
				return val, true, nil
			}
		}
	}
	c.mu.RUnlock()

	c.mu.Lock()
	if c.ttl > 0 {
		now = c.nowNano()
	}
	if c.entries != nil {
		if e, ok := c.entries[key]; ok {
			if e.expiresAt == 0 || now < e.expiresAt {
				e.used.Store(true)
				val := e.val
				c.mu.Unlock()
				return val, true, nil
			}
			c.deleteLocked(key)
		}
	}
	if c.inflight != nil {
		if call, ok := c.inflight[key]; ok {
			c.mu.Unlock()
			select {
			case <-call.done:
				return call.val, call.err == nil, call.err
			case <-ctx.Done():
				return zero, false, ctx.Err()
			}
		}
	} else {
		c.inflight = make(map[K]*flightCall[V], 4)
	}
	call := &flightCall[V]{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	timeout := defaultLoadTimeout
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining > timeout {
			timeout = min(remaining, maxDetachedLoadBound)
		}
	}
	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	go func() {
		defer cancel()
		var (
			val V
			err error
		)
		completed := false
		defer func() {
			if !completed {
				_ = recover()
				c.mu.Lock()
				delete(c.inflight, key)
				call.err = errCacheLoadPanicked
				c.mu.Unlock()
				close(call.done)
			}
		}()

		val, err = load(loadCtx)

		c.mu.Lock()
		delete(c.inflight, key)
		if err == nil {
			var expiresAt int64
			if c.ttl > 0 {
				expiresAt = c.nowNano() + c.ttl.Nanoseconds()
			}
			c.insertLocked(key, val, expiresAt)
		}
		call.val = val
		call.err = err
		completed = true
		close(call.done)
		c.mu.Unlock()
	}()

	select {
	case <-call.done:
		return call.val, false, call.err
	case <-ctx.Done():
		return zero, false, ctx.Err()
	}
}

func (c *KeyedCache[K, V]) insertLocked(key K, val V, expiresAt int64) {
	if c.entries == nil {
		c.entries = make(map[K]*cacheEntry[K, V], 4)
	}
	if existing, ok := c.entries[key]; ok {
		existing.val = val
		existing.expiresAt = expiresAt
		existing.used.Store(true)
		return
	}
	limit := c.limit()
	if len(c.entries) >= limit {
		c.pruneExpiredLocked()
	}
	for len(c.entries) >= limit && len(c.ring) > 0 {
		c.evictOneLocked()
	}
	e := &cacheEntry[K, V]{key: key, val: val, expiresAt: expiresAt}
	e.used.Store(true)
	c.entries[key] = e
	c.ring = append(c.ring, key)
}

func (c *KeyedCache[K, V]) pruneExpiredLocked() {
	if c.ttl <= 0 || len(c.ring) == 0 {
		return
	}
	now := c.nowNano()
	kept := c.ring[:0]
	for _, k := range c.ring {
		e, ok := c.entries[k]
		if !ok || (e.expiresAt > 0 && now >= e.expiresAt) {
			delete(c.entries, k)
			continue
		}
		kept = append(kept, k)
	}
	c.ring = kept
	if len(c.ring) == 0 {
		c.hand = 0
	} else if c.hand >= len(c.ring) {
		c.hand %= len(c.ring)
	}
}

func (c *KeyedCache[K, V]) evictOneLocked() {
	n := len(c.ring)
	if n == 0 {
		return
	}
	if c.hand >= n {
		c.hand = 0
	}
	for range 2 * n {
		k := c.ring[c.hand]
		e, ok := c.entries[k]
		if !ok {
			c.removeRingAtLocked(c.hand)
			return
		}
		if e.used.Load() {
			e.used.Store(false)
			c.hand++
			if c.hand >= len(c.ring) {
				c.hand = 0
			}
			continue
		}
		delete(c.entries, k)
		c.removeRingAtLocked(c.hand)
		return
	}
	// Fallback (unreachable unless state mutated): evict at hand.
	k := c.ring[c.hand]
	delete(c.entries, k)
	c.removeRingAtLocked(c.hand)
}

func (c *KeyedCache[K, V]) deleteLocked(key K) {
	if _, ok := c.entries[key]; !ok {
		return
	}
	delete(c.entries, key)
	for i, k := range c.ring {
		if k == key {
			c.removeRingAtLocked(i)
			return
		}
	}
}

func (c *KeyedCache[K, V]) removeRingAtLocked(idx int) {
	last := len(c.ring) - 1
	if idx < last {
		c.ring[idx] = c.ring[last]
	}
	var zero K
	c.ring[last] = zero
	c.ring = c.ring[:last]
	if len(c.ring) == 0 {
		c.hand = 0
	} else if c.hand >= len(c.ring) {
		c.hand = 0
	}
}

// Delete removes key from the cache if present.
func (c *KeyedCache[K, V]) Delete(key K) {
	c.mu.Lock()
	c.deleteLocked(key)
	c.mu.Unlock()
}

// Len returns the number of currently stored entries.
func (c *KeyedCache[K, V]) Len() int {
	c.mu.RLock()
	n := len(c.entries)
	c.mu.RUnlock()
	return n
}
