package engine

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/dsl"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

// Property: sortTopRows(rows, fields, limit) produces the exact same prefix
// (including NULLS LAST and stable tie-break ordering) as full sortRows followed by slicing [:limit].
func TestPropertySortTopKMatchesFullStableSort(t *testing.T) {
	rng := rand.New(rand.NewPCG(77, 13))
	vals := []any{nil, "10", "2", "1a", "007", 0, 5, -3, 2.5, "alpha", "beta", ""}
	dirs := []string{"asc", "desc"}

	for iter := range 150 {
		n := 50 + rng.IntN(250)
		limit := 1 + rng.IntN(max(1, n/10))
		orig := make([]map[string]any, n)
		for i := range n {
			row := map[string]any{"_seq": i}
			if v := vals[rng.IntN(len(vals))]; v != nil || rng.IntN(2) == 0 {
				row["a"] = v
			}
			if v := vals[rng.IntN(len(vals))]; v != nil || rng.IntN(2) == 0 {
				row["b"] = v
			}
			orig[i] = row
		}
		fields := []dsl.SortField{{Field: "a", Direction: dirs[rng.IntN(2)]}}
		if rng.IntN(2) == 0 {
			fields = append(fields, dsl.SortField{Field: "b", Direction: dirs[rng.IntN(2)]})
		}

		full := slices.Clone(orig)
		sortRows(full, fields)
		want := full[:limit]

		got := sortTopRows(slices.Clone(orig), fields, limit)
		if len(got) != len(want) {
			t.Fatalf("iter %d len=%d want=%d", iter, len(got), len(want))
		}
		for i := range want {
			if got[i]["_seq"] != want[i]["_seq"] {
				t.Fatalf("iter %d pos %d: got seq=%v (a=%v b=%v), want seq=%v (a=%v b=%v)",
					iter, i, got[i]["_seq"], got[i]["a"], got[i]["b"], want[i]["_seq"], want[i]["a"], want[i]["b"])
			}
		}
	}
}

// Property: CursorStore enforces max entries, maxRows, and maxBytes in O(1),
// keeps storedRows and storedBytes strictly consistent with live elements,
// and guarantees single-use continuation tokens.
func TestPropertyCursorStoreO1ByteAndRowBounds(t *testing.T) {
	rng := rand.New(rand.NewPCG(88, 99))
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	store := NewCursorStore(10*time.Second, 8)
	store.maxRows = 25
	store.maxBytes = 4096
	store.clock = func() time.Time { return now }

	var tokens []string
	for iter := range 300 {
		if rng.IntN(6) == 0 {
			now = now.Add(time.Duration(1+rng.IntN(12)) * time.Second)
		}
		if rng.IntN(3) != 0 || len(tokens) == 0 {
			rowCount := 1 + rng.IntN(6)
			rows := make([]map[string]any, rowCount)
			for i := range rowCount {
				rows[i] = map[string]any{"id": fmt.Sprintf("r-%d-%d", iter, i), "pad": strings.Repeat("x", rng.IntN(200))}
			}
			tok := store.Put(cursorState{rows: rows, base: model.QueryResult{QueryID: fmt.Sprintf("q-%d", iter)}, pageSize: 2})
			tokens = append(tokens, tok)
		} else {
			idx := rng.IntN(len(tokens))
			tok := tokens[idx]
			tokens = append(tokens[:idx], tokens[idx+1:]...)
			res, ok := store.Next(tok)
			if ok && res.NextCursor != "" {
				tokens = append(tokens, res.NextCursor)
			}
			// Replaying a consumed cursor must always fail.
			if _, replay := store.Next(tok); replay {
				t.Fatalf("iter %d replayed cursor succeeded", iter)
			}
		}

		// Verify exact running counter invariants.
		store.mu.Lock()
		actualRows, actualBytes := 0, 0
		for elem := store.order.Front(); elem != nil; elem = elem.Next() {
			node := elem.Value.(*cursorNode)
			actualRows += len(node.state.rows)
			actualBytes += node.state.bytes
		}
		if len(store.entries) != store.order.Len() || store.storedRows != actualRows || store.storedBytes != actualBytes {
			store.mu.Unlock()
			t.Fatalf("iter %d counter drift: map=%d list=%d rows=%d/%d bytes=%d/%d",
				iter, len(store.entries), store.order.Len(), store.storedRows, actualRows, store.storedBytes, actualBytes)
		}
		if len(store.entries) > store.max || (len(store.entries) > 1 && (store.storedRows > store.maxRows || store.storedBytes > store.maxBytes)) {
			store.mu.Unlock()
			t.Fatalf("iter %d bounds exceeded: entries=%d rows=%d bytes=%d", iter, len(store.entries), store.storedRows, store.storedBytes)
		}
		store.mu.Unlock()
	}
}

func TestTargetBreakerCooldownFailFastAndRecovery(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	b := newTargetBreaker(func() time.Time { return now })
	b.jitter = func(d time.Duration) time.Duration { return d } // deterministic for unit test

	// Single throttling error must not trip cooldown yet.
	b.RecordRetryable("aws-prod", "us-east-1", "throttled")
	if err := b.Wait(context.Background(), "aws-prod", "us-east-1"); err != nil {
		t.Fatalf("unexpected wait error after 1 failure: %v", err)
	}

	// Second throttling error opens 100ms cooldown.
	b.RecordRetryable("aws-prod", "us-east-1", "throttled")
	// Context expiring before cooldown ends fails fast with circuit_open.
	shortCtx, cancel := context.WithDeadline(context.Background(), now.Add(50*time.Millisecond))
	defer cancel()
	err := b.Wait(shortCtx, "aws-prod", "us-east-1")
	var pe *provider.Error
	if !errors.As(err, &pe) || pe.Code != "circuit_open" || !pe.Retryable {
		t.Fatalf("expected retryable circuit_open, got %v", err)
	}

	// Unrelated region stays unaffected.
	if err := b.Wait(shortCtx, "aws-prod", "eu-west-1"); err != nil {
		t.Fatalf("unrelated region blocked: %v", err)
	}

	// Success clears breaker immediately.
	b.RecordSuccess("aws-prod", "us-east-1")
	if err := b.Wait(shortCtx, "aws-prod", "us-east-1"); err != nil {
		t.Fatalf("breaker did not reset on success: %v", err)
	}
}

func BenchmarkEngineSortTop50Of20k(b *testing.B) {
	rows := make([]map[string]any, 20_000)
	for i := range rows {
		rows[i] = map[string]any{
			"id":     fmt.Sprintf("r-%05d", i),
			"amount": fmt.Sprintf("%d.%02d", (i*7919)%100_000, i%100),
		}
	}
	fields := []dsl.SortField{{Field: "amount", Direction: "desc"}}

	b.Run("top50_heap", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			out := sortTopRows(rows, fields, 50)
			if len(out) != 50 {
				b.Fatal(len(out))
			}
		}
	})
	b.Run("full_sort_then_slice", func(b *testing.B) {
		buf := make([]map[string]any, len(rows))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			copy(buf, rows)
			sortRows(buf, fields)
			if len(buf[:50]) != 50 {
				b.Fatal("unexpected")
			}
		}
	})
}

func BenchmarkCursorStorePutEvict(b *testing.B) {
	store := NewCursorStore(time.Minute, 128)
	rows := make([]map[string]any, 50)
	for i := range rows {
		rows[i] = map[string]any{"id": fmt.Sprintf("r-%d", i), "state": "running"}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		store.Put(cursorState{rows: rows, pageSize: 10})
	}
}
