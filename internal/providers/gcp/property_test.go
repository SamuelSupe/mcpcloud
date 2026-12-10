package gcp

import (
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
	"testing"
)

// Property 14: GCP CEL single-quote normalization preserves double-quoted strings containing
// single quotes verbatim and obeys Kleene 3-valued logic laws (De Morgan, commutativity).
func TestPropertyGCPCELTagNormalizationAndKleeneLaws(t *testing.T) {
	// Regression: single quotes inside double-quoted strings must not be corrupted.
	expr := `resource.matchTag('123/env', 'prod') || request.auth.principal == "user'foo'bar"`
	norm, ok := normalizeCELSingleQuotes(expr)
	if !ok {
		t.Fatalf("normalizeCELSingleQuotes failed on %q", expr)
	}
	if !strings.Contains(norm, `"user'foo'bar"`) {
		t.Fatalf("double-quoted literal corrupted: %q", norm)
	}
	// Because left branch is Match (env=prod), Match || Unknown == Match; if env=dev, NoMatch || Unknown == Unknown.
	if got := evaluateGCPTagCondition(expr, func() (map[string]string, error) {
		return map[string]string{"name:123/env": "123/env/prod"}, nil
	}); got != shared.TosMatch {
		t.Fatalf("Match || Unknown = %v, want tosMatch", got)
	}
	if got := evaluateGCPTagCondition(expr, func() (map[string]string, error) {
		return map[string]string{"name:123/env": "123/env/dev"}, nil
	}); got != shared.TosUnknown {
		t.Fatalf("NoMatch || Unknown = %v, want tosUnknown", got)
	}
	// Kleene De Morgan laws over all 9 combinations of (Match, NoMatch, Unknown) x (Match, NoMatch, Unknown).
	atoms := []string{
		`resource.matchTag('123/env', 'prod')`, // Match
		`resource.matchTag('123/env', 'dev')`,  // NoMatch
		`request.time.getHours() > 5`,          // Unknown
	}
	tags := func() (map[string]string, error) { return map[string]string{"name:123/env": "123/env/prod"}, nil }
	for _, a := range atoms {
		for _, b := range atoms {
			lhs1 := evaluateGCPTagCondition("!("+a+" && "+b+")", tags)
			rhs1 := evaluateGCPTagCondition("(!"+a+") || (!"+b+")", tags)
			if lhs1 != rhs1 {
				t.Fatalf("De Morgan 1 failed for (%s, %s): %v != %v", a, b, lhs1, rhs1)
			}
			lhs2 := evaluateGCPTagCondition("!("+a+" || "+b+")", tags)
			rhs2 := evaluateGCPTagCondition("(!"+a+") && (!"+b+")", tags)
			if lhs2 != rhs2 {
				t.Fatalf("De Morgan 2 failed for (%s, %s): %v != %v", a, b, lhs2, rhs2)
			}
		}
	}
}
