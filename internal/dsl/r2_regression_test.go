package dsl

import (
	"strings"
	"testing"
	"time"
)

func TestParseRejectsFlatLogicalDoSAndMultiWhereFlood(t *testing.T) {
	clauses := make([]string, 700)
	for i := range clauses {
		clauses[i] = "id == 1"
	}
	flat := "resources | where " + strings.Join(clauses, " or ")
	if _, err := Parse(flat, time.Now()); err == nil {
		t.Fatal("expected flat 700-clause logical OR expression to be rejected by node complexity limit")
	}

	var multi strings.Builder
	multi.WriteString("resources")
	for range 600 {
		multi.WriteString(" | where id == 1")
	}
	if _, err := Parse(multi.String(), time.Now()); err == nil {
		t.Fatal("expected 600 chained where stages to be rejected by node complexity limit")
	}
}

func TestLogicalExprStringIsLinear(t *testing.T) {
	clauses := make([]string, 400)
	for i := range clauses {
		clauses[i] = "id == 1"
	}
	q, err := Parse("resources | where "+strings.Join(clauses, " or "), time.Now())
	if err != nil {
		t.Fatalf("Parse valid 400-clause expression failed: %v", err)
	}
	out := q.Filter.String()
	if !strings.Contains(out, "id == 1 or id == 1") {
		t.Fatalf("unexpected formatted filter: %.80s", out)
	}
	allocs := testing.AllocsPerRun(5, func() {
		_ = q.Filter.String()
	})
	// O(N) strings.Builder formatting allocates far fewer blocks than O(N^2) concatenation (~160k allocs).
	if allocs > 2500 {
		t.Fatalf("Filter.String() allocated %.0f objects (expected O(N), <= 2500)", allocs)
	}
}
