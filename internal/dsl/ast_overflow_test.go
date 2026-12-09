package dsl

import (
	"testing"
	"time"
)

func TestCompiledPredicate19DigitInt64OverflowParity(t *testing.T) {
	// 19-digit positive integers > math.MaxInt64 (9223372036854775807) previously wrapped
	// signed int64 in parseStrictInt64 and inverted compiled comparisons.
	queries := []struct {
		query string
		rows  []map[string]any
		want  []bool
	}{
		{
			query: `resources | where attributes.bytes > 9223372036854775808`,
			rows: []map[string]any{
				{"attributes": map[string]any{"bytes": int64(0)}},
				{"attributes": map[string]any{"bytes": int64(9223372036854775807)}},
				{"attributes": map[string]any{"bytes": "9223372036854775809"}},
			},
			want: []bool{false, false, true},
		},
		{
			query: `resources | where attributes.bytes < 9999999999999999999`,
			rows: []map[string]any{
				{"attributes": map[string]any{"bytes": int(10)}},
				{"attributes": map[string]any{"bytes": int64(-5)}},
				{"attributes": map[string]any{"bytes": "9999999999999999999"}},
			},
			want: []bool{true, true, false},
		},
		{
			query: `resources | where attributes.id == 9223372036854775808`,
			rows: []map[string]any{
				{"attributes": map[string]any{"id": int64(-9223372036854775808)}},
				{"attributes": map[string]any{"id": "9223372036854775808"}},
			},
			want: []bool{false, true},
		},
		{
			query: `resources | where attributes.id == -9223372036854775808`,
			rows: []map[string]any{
				{"attributes": map[string]any{"id": int64(-9223372036854775808)}},
				{"attributes": map[string]any{"id": int64(0)}},
			},
			want: []bool{true, false},
		},
	}

	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	for _, tc := range queries {
		q, err := Parse(tc.query, now)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tc.query, err)
		}
		for i, row := range tc.rows {
			got, err := q.Filter.Eval(row)
			if err != nil {
				t.Fatalf("Eval(%q, row %d): %v", tc.query, i, err)
			}
			if got != tc.want[i] {
				t.Fatalf("Eval(%q, row %d = %#v) = %v, want %v", tc.query, i, row, got, tc.want[i])
			}
		}
	}
}
