package dsl

import (
	"encoding/json"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"
	"time"
)

func quoteSingle(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '\'':
			b.WriteString(`\'`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('\'')
	return b.String()
}

// Property 3: Arbitrary strings (including trailing escaped backslashes like `foo\\`,
// quotes, pipes, commas, brackets, and Unicode) round-trip cleanly through both
// double-quoted and single-quoted DSL pipelines without breaking stage splitting or lexing.
func TestPropertyEscapedStringPipelineRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewPCG(101, 202))
	pool := []rune(`abc012\|,"'()[]中文🙂`)
	fixed := []string{
		`foo\`, `foo\\`, `a'b`, `a"b`, `a\"b`, `a\'b`, `x | limit 1`, `a,b`, `\\\`, `'"|\`, `a"]b`, `a']b`,
	}
	samples := append([]string(nil), fixed...)
	for range 400 {
		l := rng.IntN(20)
		runes := make([]rune, l)
		for i := range runes {
			runes[i] = pool[rng.IntN(len(pool))]
		}
		samples = append(samples, string(runes))
	}
	now := time.Unix(1700000000, 0).UTC()
	for _, s := range samples {
		for _, lit := range []string{strconv.Quote(s), quoteSingle(s)} {
			queryStr := `resources | where name == ` + lit + ` | limit 10`
			q, err := Parse(queryStr, now)
			if err != nil {
				t.Fatalf("Parse(%q) failed for input %q: %v", queryStr, s, err)
			}
			ok, err := q.Filter.Eval(map[string]any{"name": s})
			if err != nil || !ok {
				t.Fatalf("Eval matched=false for %q (lit=%s): ok=%v err=%v", s, lit, ok, err)
			}
			ok2, err := q.Filter.Eval(map[string]any{"name": s + "!"})
			if err != nil || ok2 {
				t.Fatalf("Eval false positive for %q (lit=%s): ok=%v err=%v", s, lit, ok2, err)
			}
			field := "tags[" + lit + "]"
			q, err = Parse("resources | where "+field+" == 42 | sort "+field+" | fields "+field, now)
			if err != nil {
				t.Fatalf("quoted field %s: %v", field, err)
			}
			row := map[string]any{"tags": map[string]any{s: 42}}
			ok, err = q.Filter.Eval(row)
			value, found := ValueAt(row, field)
			if err != nil || !ok || !found || value != 42 {
				t.Fatalf("quoted field %s: matched=%v, value=%v, err=%v", field, ok, value, err)
			}
		}
	}
}

// Property 4: DSL ordering (<, <=, >, >=) satisfies strict total order and
// (a <= b && b <= a) <=> (a == b) across arbitrary strings (eliminating cycles like
// "2" < "10" < "1a" < "2" and leading-zero contradictions like "007" vs "7").
func TestPropertyStringComparisonStrictOrderAndEqualityCoherence(t *testing.T) {
	rng := rand.New(rand.NewPCG(303, 404))
	samples := []string{"0", "00", "007", "7", "2", "10", "1a", "-1", "1_000", "0x1p4", "", "abc", "ABC", "中文"}
	chars := "0129ab_-."
	for range 120 {
		l := rng.IntN(8)
		b := make([]byte, l)
		for i := range b {
			b[i] = chars[rng.IntN(len(chars))]
		}
		samples = append(samples, string(b))
	}
	cmpOp := func(a, op, b string) bool {
		v, err := compare(a, op, b)
		if err != nil {
			t.Fatalf("compare(%q, %q, %q) err=%v", a, op, b, err)
		}
		return v
	}
	for _, a := range samples {
		for _, b := range samples {
			lt := cmpOp(a, "<", b)
			gt := cmpOp(a, ">", b)
			le := cmpOp(a, "<=", b)
			ge := cmpOp(a, ">=", b)
			eq := cmpOp(a, "==", b)
			ne := cmpOp(a, "!=", b)
			if eq == ne {
				t.Fatalf("eq/ne contradiction for (%q, %q)", a, b)
			}
			if (le && ge) != eq {
				t.Fatalf("antisymmetry/equality coherence failed for (%q, %q): le=%v ge=%v eq=%v", a, b, le, ge, eq)
			}
			if lt && gt {
				t.Fatalf("both lt and gt true for (%q, %q)", a, b)
			}
			if (lt || eq || gt) != true {
				t.Fatalf("trichotomy failed for (%q, %q)", a, b)
			}
		}
	}
	for range 3000 {
		a := samples[rng.IntN(len(samples))]
		b := samples[rng.IntN(len(samples))]
		c := samples[rng.IntN(len(samples))]
		if cmpOp(a, "<", b) && cmpOp(b, "<", c) && !cmpOp(a, "<", c) {
			t.Fatalf("transitivity cycle found: %q < %q < %q but not %q < %q", a, b, c, a, c)
		}
	}
}

// Property 4b: Compiled predicate evaluation matches uncompiled compare() identically.
func TestPropertyCompiledEvalMatchesUncompiled(t *testing.T) {
	rng := rand.New(rand.NewPCG(505, 606))
	ops := []string{"==", "!=", ">", ">=", "<", "<=", "contains", "starts_with", "ends_with", "in", "exists"}
	vals := []any{"prod", "007", "7", "10", "2", "1a", json.Number("10"), json.Number("10.0"), int(10), int64(9007199254740993), true, false}
	for range 500 {
		op := ops[rng.IntN(len(ops))]
		var rhs any
		switch op {
		case "exists":
			rhs = nil
		case "in":
			rhs = []any{"prod", "007", json.Number("10"), true}
		case "contains", "starts_with", "ends_with":
			rhs = "pr"
		default:
			rhs = vals[rng.IntN(len(vals))]
		}
		compiled := newPredicate("attributes.x", op, rhs)
		uncompiled := Predicate{Field: "attributes.x", Operator: op, Value: rhs}
		row := map[string]any{"attributes": map[string]any{"x": vals[rng.IntN(len(vals))]}}
		gotC, errC := compiled.Eval(row)
		gotU, errU := uncompiled.Eval(row)
		if (errC != nil) != (errU != nil) || gotC != gotU {
			t.Fatalf("compiled vs uncompiled mismatch: op=%s rhs=%#v row=%#v -> compiled=(%v,%v) uncompiled=(%v,%v)", op, rhs, row, gotC, errC, gotU, errU)
		}
	}
}

// Property 5: Deeply nested expressions beyond maxExprDepth are rejected safely.
func TestPropertyExpressionDepthBounded(t *testing.T) {
	for _, depth := range []int{maxExprDepth + 1, maxExprDepth + 50, 300} {
		parens := strings.Repeat("(", depth) + `name == "a"` + strings.Repeat(")", depth)
		if _, err := parseExpression(parens); err == nil {
			t.Fatalf("expected depth rejection for %d nested parens", depth)
		}
		nots := strings.Repeat("not ", depth) + `name == "a"`
		if _, err := parseExpression(nots); err == nil {
			t.Fatalf("expected depth rejection for %d chained nots", depth)
		}
	}
}

// Property 6: MetricSelectors intersects metric sets across AND branches.
func TestPropertyMetricSelectorsIntersection(t *testing.T) {
	rng := rand.New(rand.NewPCG(707, 808))
	universe := []string{"cpu", "mem", "disk", "net", "iops", "err"}
	for range 200 {
		a := subset(rng, universe)
		b := subset(rng, universe)
		if len(a) == 0 || len(b) == 0 {
			continue
		}
		expr := LogicalExpr{
			Operator: "and",
			Left:     newPredicate("metric", "in", toAny(a)),
			Right:    newPredicate("metric", "in", toAny(b)),
		}
		got, ok := MetricSelectors(expr)
		if !ok {
			t.Fatalf("expected constrained selectors")
		}
		want := map[string]bool{}
		for _, x := range a {
			for _, y := range b {
				if x == y {
					want[x] = true
				}
			}
		}
		if len(got) != len(want) {
			t.Fatalf("A=%v B=%v -> got=%v want keys=%v", a, b, got, want)
		}
		for _, g := range got {
			if !want[g] {
				t.Fatalf("unexpected selector %q not in intersection of %v and %v", g, a, b)
			}
		}
	}
}

func subset(rng *rand.Rand, items []string) []string {
	var out []string
	for _, it := range items {
		if rng.IntN(2) == 1 {
			out = append(out, it)
		}
	}
	return out
}

func toAny(items []string) []any {
	out := make([]any, len(items))
	for i, s := range items {
		out[i] = s
	}
	return out
}
