package engine

import (
	"context"
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

type breakerKey struct {
	profile string
	region  string
}

type breakerEntry struct {
	consecutive int
	openUntil   time.Time
	lastTouched time.Time
}

const (
	maxBreakerEntries   = 256
	maxBreakerCooldown  = 2 * time.Second
	breakerBaseCooldown = 100 * time.Millisecond
)

// targetBreaker tracks per-(profile, region) retryable throttling/overload
// streaks and paces concurrent callers with bounded jittered cooldowns.
type targetBreaker struct {
	mu      sync.Mutex
	entries map[breakerKey]*breakerEntry
	now     func() time.Time
	jitter  func(time.Duration) time.Duration
}

func newTargetBreaker(now func() time.Time) *targetBreaker {
	if now == nil {
		now = time.Now
	}
	return &targetBreaker{
		entries: make(map[breakerKey]*breakerEntry, 16),
		now:     now,
		jitter:  equalJitter,
	}
}

// equalJitter spreads backoff uniformly across [base/2, base], avoiding both
// synchronized thundering-herd retries and zero-delay hammering on 429s.
func equalJitter(base time.Duration) time.Duration {
	if base <= 1 {
		return base
	}
	half := base / 2
	return half + time.Duration(rand.Int64N(int64(base-half)+1))
}

func isThrottleCode(code string) bool {
	lower := strings.ToLower(code)
	return strings.Contains(lower, "throttl") ||
		strings.Contains(lower, "rate_limit") ||
		strings.Contains(lower, "ratelimit") ||
		strings.Contains(lower, "requestlimit") ||
		strings.Contains(lower, "too_many_requests") ||
		strings.Contains(lower, "limitexceeded")
}

// Wait pauses briefly when (profile, region) is in cooldown after repeated
// retryable failures. If ctx's deadline would expire before cooldown ends,
// Wait fails fast with a retryable circuit_open error instead of sending a
// doomed upstream request.
func (b *targetBreaker) Wait(ctx context.Context, profile, region string) error {
	if b == nil {
		return nil
	}
	now := b.now()
	b.mu.Lock()
	e := b.entries[breakerKey{profile: profile, region: region}]
	var openUntil time.Time
	if e != nil && now.Before(e.openUntil) {
		openUntil = e.openUntil
	}
	b.mu.Unlock()
	if openUntil.IsZero() {
		return nil
	}
	if deadline, ok := ctx.Deadline(); ok && !deadline.After(openUntil) {
		return &provider.Error{
			Code:      "circuit_open",
			Message:   "provider target is temporarily throttled; retry after cooldown",
			Retryable: true,
		}
	}
	wait := openUntil.Sub(now)
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// RecordSuccess clears any consecutive failure streak for (profile, region).
func (b *targetBreaker) RecordSuccess(profile, region string) {
	if b == nil {
		return
	}
	key := breakerKey{profile: profile, region: region}
	b.mu.Lock()
	delete(b.entries, key)
	b.mu.Unlock()
}

// RecordRetryable records a retryable failure for (profile, region) and opens a
// short jittered cooldown once consecutive failures cross the threshold.
func (b *targetBreaker) RecordRetryable(profile, region, code string) {
	if b == nil {
		return
	}
	now := b.now()
	key := breakerKey{profile: profile, region: region}
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.entries[key]
	if e == nil {
		if len(b.entries) >= maxBreakerEntries {
			b.evictLocked(now)
		}
		e = &breakerEntry{}
		b.entries[key] = e
	}
	e.consecutive++
	e.lastTouched = now
	threshold := 3
	if isThrottleCode(code) {
		threshold = 2
	}
	if e.consecutive >= threshold {
		shift := min(e.consecutive-threshold, 4)
		base := min(maxBreakerCooldown, breakerBaseCooldown<<shift)
		cooldown := base
		if b.jitter != nil {
			cooldown = b.jitter(base)
		}
		if until := now.Add(cooldown); until.After(e.openUntil) {
			e.openUntil = until
		}
	}
}

func (b *targetBreaker) evictLocked(now time.Time) {
	for k, e := range b.entries {
		if !now.Before(e.openUntil) && now.Sub(e.lastTouched) > time.Minute {
			delete(b.entries, k)
		}
	}
	if len(b.entries) < maxBreakerEntries {
		return
	}
	var oldestKey breakerKey
	var oldest time.Time
	first := true
	for k, e := range b.entries {
		if first || e.lastTouched.Before(oldest) {
			oldestKey, oldest, first = k, e.lastTouched, false
		}
	}
	if !first {
		delete(b.entries, oldestKey)
	}
}
