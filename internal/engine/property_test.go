package engine

import (
	"encoding/json"
	"fmt"
	"math/big"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/SamuelSupe/cloudinquire/internal/dsl"
	"github.com/SamuelSupe/cloudinquire/internal/numeric"
)

// Property 7: sortRows places missing/nil values strictly last (NULLS LAST) for both asc and desc,
// never confuses nil with the literal string "<nil>", and orders all present values monotonically.
func TestPropertySortRowsNullsLastAndMonotonic(t *testing.T) {
	rng := rand.New(rand.NewPCG(11, 22))
	for range 200 {
		n := 2 + rng.IntN(40)
		rows := make([]map[string]any, n)
		for i := range n {
			row := map[string]any{"id": i}
			switch rng.IntN(6) {
			case 0: // missing field
			case 1:
				row["v"] = nil
			case 2:
				row["v"] = "<nil>"
			case 3:
				row["v"] = rng.IntN(200) - 100
			case 4:
				row["v"] = json.Number(fmt.Sprintf("%d.%02d", rng.IntN(200)-100, rng.IntN(100)))
			case 5:
				row["v"] = fmt.Sprintf("str-%02d", rng.IntN(20))
			}
			rows[i] = row
		}
		for _, dir := range []string{"asc", "desc"} {
			cp := append([]map[string]any(nil), rows...)
			sortRows(cp, []dsl.SortField{{Field: "v", Direction: dir}})
			seenNil := false
			var prev numeric.Key
			hasPrev := false
			for i, r := range cp {
				v, ok := r["v"]
				if !ok || v == nil {
					seenNil = true
					continue
				}
				if seenNil {
					t.Fatalf("dir=%s: non-nil value %#v appeared after nil at index %d", dir, v, i)
				}
				cur := fastNum(v)
				if hasPrev {
					cmp := prev.Compare(cur)
					if (dir == "asc" && cmp > 0) || (dir == "desc" && cmp < 0) {
						t.Fatalf("dir=%s: monotonicity violated at %d: %q vs %q", dir, i, prev.Text(), cur.Text())
					}
				}
				prev = cur
				hasPrev = true
			}
		}
	}
}

// Property 8: splitInventoryFilter(expr) = (before, after) satisfies semantic equivalence:
// Eval(expr, E(r)) <=> Eval(before, r) && Eval(after, E(r)) for any enrichment E mutating only attributes.
func TestPropertySplitInventoryFilterEquivalence(t *testing.T) {
	rng := rand.New(rand.NewPCG(33, 44))
	var genExpr func(depth int) dsl.Expr
	genExpr = func(depth int) dsl.Expr {
		if depth == 0 || rng.IntN(3) == 0 {
			switch rng.IntN(4) {
			case 0:
				return dsl.Predicate{Field: "kind", Operator: "==", Value: []string{"disk", "instance"}[rng.IntN(2)]}
			case 1:
				return dsl.Predicate{Field: "region", Operator: "==", Value: []string{"us-east-1", "eu-west-1"}[rng.IntN(2)]}
			case 2:
				return dsl.Predicate{Field: "attributes.encrypted", Operator: "==", Value: rng.IntN(2) == 0}
			default:
				return dsl.Predicate{Field: "attributes.posture.audit_enabled", Operator: "exists"}
			}
		}
		switch rng.IntN(3) {
		case 0:
			return dsl.NotExpr{Inner: genExpr(depth - 1)}
		case 1:
			return dsl.LogicalExpr{Operator: "and", Left: genExpr(depth - 1), Right: genExpr(depth - 1)}
		default:
			return dsl.LogicalExpr{Operator: "or", Left: genExpr(depth - 1), Right: genExpr(depth - 1)}
		}
	}
	evalOpt := func(e dsl.Expr, r map[string]any) bool {
		if e == nil {
			return true
		}
		v, err := e.Eval(r)
		if err != nil {
			t.Fatalf("Eval error: %v", err)
		}
		return v
	}
	for range 500 {
		expr := genExpr(3)
		before, after := splitInventoryFilter(expr)
		for _, kind := range []string{"disk", "instance"} {
			for _, region := range []string{"us-east-1", "eu-west-1"} {
				inv := map[string]any{"kind": kind, "region": region, "attributes": map[string]any{}}
				for _, enc := range []bool{true, false} {
					for _, hasAudit := range []bool{true, false} {
						enriched := map[string]any{"kind": kind, "region": region, "attributes": map[string]any{"encrypted": enc}}
						if hasAudit {
							enriched["attributes"].(map[string]any)["posture"] = map[string]any{"audit_enabled": true}
						}
						want := evalOpt(expr, enriched)
						got := evalOpt(before, inv) && evalOpt(after, enriched)
						if got != want {
							t.Fatalf("equivalence failed for expr=%s before=%v after=%v inv=%v enriched=%v: got=%v want=%v",
								expr, before, after, inv, enriched, got, want)
						}
					}
				}
			}
		}
	}
	// Explicit regression: attributes on LHS of AND must still push down RHS inventory predicate.
	q, err := dsl.Parse(`resources | where attributes.encrypted == false and kind == "disk" | include posture`, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	before, after := splitInventoryFilter(q.Filter)
	if before == nil || after == nil {
		t.Fatalf("expected both before and after for mixed AND, got before=%v after=%v", before, after)
	}
	if match, _ := before.Eval(map[string]any{"kind": "instance"}); match {
		t.Fatal("before failed to exclude non-disk instance")
	}
}

// Property 9: fast-path fixed-point aggregation equals exact big.Rat reference aggregation.
func TestPropertyAggregateFastPathMatchesExactRat(t *testing.T) {
	rng := rand.New(rand.NewPCG(55, 66))
	for range 150 {
		n := 1 + rng.IntN(80)
		rows := make([]map[string]any, n)
		refSum := new(big.Rat)
		var refMin, refMax *big.Rat
		for i := range n {
			var val any
			var ratStr string
			switch rng.IntN(4) {
			case 0:
				s := fmt.Sprintf("%d.%02d", rng.IntN(20000)-10000, rng.IntN(100))
				val = json.Number(s)
				ratStr = s
			case 1:
				v := rng.IntN(10000) - 5000
				val = v
				ratStr = strconv.Itoa(v)
			case 2:
				s := fmt.Sprintf("%d.%06d", rng.IntN(1000)-500, rng.IntN(1000000))
				val = s
				ratStr = s
			default:
				// Large value forcing promotion to big.Rat
				s := fmt.Sprintf("%d.123456789", rng.IntN(1000000)+9007199254740992)
				val = json.Number(s)
				ratStr = s
			}
			rows[i] = map[string]any{"currency": "USD", "amount": val}
			r, ok := new(big.Rat).SetString(ratStr)
			if !ok {
				t.Fatalf("bad rat %s", ratStr)
			}
			refSum.Add(refSum, r)
			if refMin == nil || r.Cmp(refMin) < 0 {
				refMin = new(big.Rat).Set(r)
			}
			if refMax == nil || r.Cmp(refMax) > 0 {
				refMax = new(big.Rat).Set(r)
			}
		}
		aggs := []dsl.Aggregate{
			{Function: "sum", Field: "amount", Alias: "sum_amount"},
			{Function: "avg", Field: "amount", Alias: "avg_amount"},
			{Function: "min", Field: "amount", Alias: "min_amount"},
			{Function: "max", Field: "amount", Alias: "max_amount"},
			{Function: "count", Field: "missing_col", Alias: "count_missing"},
		}
		got, err := aggregateRows(rows, aggs, []string{"currency"})
		if err != nil || len(got) != 1 {
			t.Fatalf("aggregateRows failed: %v, len=%d", err, len(got))
		}
		wantSum, _ := numeric.JSON(refSum)
		refAvg := new(big.Rat).Quo(new(big.Rat).Set(refSum), big.NewRat(int64(n), 1))
		wantAvg, _ := numeric.JSON(refAvg)
		wantMin, _ := numeric.JSON(refMin)
		wantMax, _ := numeric.JSON(refMax)
		row := got[0]
		if row["sum_amount"] != wantSum || row["avg_amount"] != wantAvg || row["min_amount"] != wantMin || row["max_amount"] != wantMax || row["count_missing"] != 0 {
			t.Fatalf("mismatch: got=%v want sum=%s avg=%s min=%s max=%s", row, wantSum, wantAvg, wantMin, wantMax)
		}
	}
}

// Property 10: sanitizeError and safeAuditCode always produce valid UTF-8, honor length bounds,
// and redact every sensitive marker regardless of case or surrounding multi-byte runes.
func TestPropertyUTF8SafeSanitizationAndRedaction(t *testing.T) {
	rng := rand.New(rand.NewPCG(77, 88))
	runes := []rune("abcXYZ012_-:.错误权限不足数据库网络存储🔥🚀")
	markers := []string{"secret", "TOKEN", "Password", "Credential", "Access_Key", "Authorization", "Signature"}
	for range 500 {
		l := 1 + rng.IntN(400)
		buf := make([]rune, l)
		for i := range buf {
			buf[i] = runes[rng.IntN(len(runes))]
		}
		msg := string(buf)
		out := sanitizeError(msg)
		if !utf8.ValidString(out) {
			t.Fatalf("sanitizeError produced invalid UTF-8: %q", out)
		}
		// 512 bytes + 3-byte ellipsis "…"
		if len(out) > 515 {
			t.Fatalf("sanitizeError exceeded length bound: %d", len(out))
		}
		code := safeAuditCode(msg)
		if !utf8.ValidString(code) || len(code) > 128 {
			t.Fatalf("safeAuditCode invalid or oversized: len=%d valid=%v", len(code), utf8.ValidString(code))
		}
		// Inject sensitive marker anywhere (even past byte 512) and verify full redaction.
		m := markers[rng.IntN(len(markers))]
		pos := rng.IntN(len(buf) + 1)
		sensitive := string(buf[:pos]) + m + "=super-sensitive-val" + string(buf[pos:])
		redacted := sanitizeError(sensitive)
		if strings.Contains(redacted, "super-sensitive-val") || !strings.Contains(redacted, "redacted") {
			t.Fatalf("failed to redact sensitive error containing %q: %q", m, redacted)
		}
	}
}

// Property 11: sharedBudget preserves exact conservation sum(used) + shared == total
// under high concurrency and guarantees every target receives at least floor(total/N).
func TestPropertySharedBudgetConservationAndFairness(t *testing.T) {
	rng := rand.New(rand.NewPCG(99, 111))
	for range 100 {
		targets := 1 + rng.IntN(20)
		total := targets + rng.IntN(300)
		pool, budgets := newSharedBudget(total, targets)
		var totalUsed atomic.Int64
		var wg sync.WaitGroup
		for i := range targets {
			i := i
			seed := rng.Uint64()
			wg.Go(func() {
				lrng := rand.New(rand.NewPCG(seed, uint64(i+1)))
				b := &budgets[i]
				defer b.releaseRemaining()
				// Every target must be able to acquire at least its guaranteed fair share first.
				first := b.acquire(total / targets)
				if first < total/targets {
					t.Errorf("target %d starved: got %d < fair %d", i, first, total/targets)
				}
				spent := lrng.IntN(first + 1)
				b.release(first - spent)
				totalUsed.Add(int64(spent))
				for range 5 {
					want := 1 + lrng.IntN(10)
					got := b.acquire(want)
					use := lrng.IntN(got + 1)
					b.release(got - use)
					totalUsed.Add(int64(use))
				}
			})
		}
		wg.Wait()
		used := totalUsed.Load()
		rem := pool.shared.Load()
		if used > int64(total) || used+rem != int64(total) {
			t.Fatalf("conservation violated: total=%d targets=%d used=%d rem=%d", total, targets, used, rem)
		}
	}
}
