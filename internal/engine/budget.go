package engine

import (
	"sync"
	"sync/atomic"
)

// sharedBudget enforces a global upper bound across concurrent targets while guaranteeing
// every planned target a fair base reservation (total / targets, at least 1) and pooling
// both the remainder and any unused quota released by finished targets for busy targets.
//
// Invariant: Across all targets i=1..N, sum(used_i) + sum(reserved_i) + sum(inFlight_i) + shared == total,
// so total consumption across all targets can never exceed total, no running target can
// starve another target below its fair base share, and borrowed shared units are returned
// directly to the shared pool rather than hoarded in a single target's private reservation.
type sharedBudget struct {
	shared atomic.Int64
}

type targetBudget struct {
	pool        *sharedBudget
	mu          sync.Mutex
	reserved    int64 // unspent guaranteed reservation for this target
	maxReserved int64 // initial fair base reservation cap
}

type budgetClaim struct {
	fromReserved int64
	fromShared   int64
}

func (c budgetClaim) total() int {
	return int(c.fromReserved + c.fromShared)
}

func newSharedBudget(total, targets int) (*sharedBudget, []targetBudget) {
	if targets <= 0 {
		return &sharedBudget{}, nil
	}
	base := int64(total / targets)
	rem := int64(total % targets)
	pool := &sharedBudget{}
	pool.shared.Store(rem)
	budgets := make([]targetBudget, targets)
	for i := range budgets {
		budgets[i] = targetBudget{pool: pool, reserved: base, maxReserved: base}
	}
	return pool, budgets
}

// available returns the maximum units currently available to this target (its own
// reservation plus whatever remains in the shared pool).
func (b *targetBudget) available() int {
	b.mu.Lock()
	res := b.reserved
	b.mu.Unlock()
	return int(res + max(0, b.pool.shared.Load()))
}

// acquireClaim claims up to want units atomically, tracking how much came from the
// target's private reservation versus the global shared pool.
func (b *targetBudget) acquireClaim(want int) budgetClaim {
	if want <= 0 {
		return budgetClaim{}
	}
	var claim budgetClaim
	b.mu.Lock()
	if b.reserved > 0 {
		take := min(int64(want), b.reserved)
		b.reserved -= take
		claim.fromReserved = take
	}
	b.mu.Unlock()
	need := int64(want) - claim.fromReserved
	if need <= 0 {
		return claim
	}
	for {
		cur := b.pool.shared.Load()
		if cur <= 0 {
			return claim
		}
		take := min(need, cur)
		if b.pool.shared.CompareAndSwap(cur, cur-take) {
			claim.fromShared = take
			return claim
		}
	}
}

// releaseClaim returns unused units from a prior claim, giving borrowed shared units
// back to the shared pool first so concurrent sibling targets are never starved.
func (b *targetBudget) releaseClaim(claim budgetClaim, unused int) {
	if unused <= 0 {
		return
	}
	rem := min(int64(unused), claim.fromReserved+claim.fromShared)
	if rem <= 0 {
		return
	}
	toShared := min(rem, claim.fromShared)
	toReserved := rem - toShared
	if toShared > 0 {
		b.pool.shared.Add(toShared)
	}
	if toReserved > 0 {
		b.mu.Lock()
		b.reserved += toReserved
		b.mu.Unlock()
	}
}

// acquire claims up to want units (at least 0) atomically.
func (b *targetBudget) acquire(want int) int {
	return b.acquireClaim(want).total()
}

// finishScan returns unused page capacity and charges any extra records from
// APIs with fixed or minimum page sizes against the remaining scan budget.
func (b *targetBudget) finishScan(claim budgetClaim, scanned int) int {
	scanned = max(0, scanned)
	if scanned > claim.total() {
		return claim.total() + b.acquire(scanned-claim.total())
	}
	b.releaseClaim(claim, claim.total()-scanned)
	return scanned
}

// release returns unused claimed units back to the target's reservation up to its
// initial fair share and returns any excess directly to the shared pool.
func (b *targetBudget) release(unused int) {
	if unused <= 0 {
		return
	}
	b.mu.Lock()
	room := max(0, b.maxReserved-b.reserved)
	toReserved := min(int64(unused), room)
	b.reserved += toReserved
	toShared := int64(unused) - toReserved
	b.mu.Unlock()
	if toShared > 0 {
		b.pool.shared.Add(toShared)
	}
}

// releaseRemaining returns any unspent reservation to the shared pool when a target finishes.
func (b *targetBudget) releaseRemaining() {
	b.mu.Lock()
	rem := b.reserved
	b.reserved = 0
	b.mu.Unlock()
	if rem > 0 {
		b.pool.shared.Add(rem)
	}
}
