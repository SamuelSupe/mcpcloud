package providers

import (
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
	"testing"
)

func TestParseMetricSelectorRejectsAmbiguousOrInjectionLikeDimensions(t *testing.T) {
	tooManyDimensions := make([]string, 0, 17)
	for i := 0; i < 17; i++ {
		tooManyDimensions = append(tooManyDimensions, fmt.Sprintf("resource.id%d=value", i))
	}
	tests := []struct {
		name string
		raw  string
	}{
		{name: "malformed percent escape", raw: "namespace::metric?resource.id=%ZZ"},
		{name: "newline in dimension value", raw: "namespace::metric?resource.id=value%0Aother"},
		{name: "duplicate dimension", raw: "namespace::metric?resource.id=one&resource.id=two"},
		{name: "empty dimension value", raw: "namespace::metric?resource.id="},
		{name: "too many dimensions", raw: "namespace::metric?" + strings.Join(tooManyDimensions, "&")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := shared.ParseMetricSelector(tt.raw, 2, 2); err == nil {
				t.Fatalf("parseMetricSelector(%q) accepted an unsafe or ambiguous selector", tt.raw)
			}
		})
	}

	queryLike, err := shared.ParseMetricSelector("namespace::metric?resource.id=%22%20OR%201%3D1%3BResources", 2, 2)
	if err != nil {
		t.Fatalf("parseMetricSelector() rejected a bounded literal dimension value: %v", err)
	}
	if got, want := queryLike.Dimensions["resource.id"], `" OR 1=1;Resources`; got != want {
		t.Fatalf("parsed query-like dimension = %q, want literal %q", got, want)
	}

	selector, err := shared.ParseMetricSelector("namespace::metric?resource.id=i-123&metric.state=running", 2, 2)
	if err != nil {
		t.Fatalf("parseMetricSelector() rejected a valid scoped selector: %v", err)
	}
	if selector.Dimensions["resource.id"] != "i-123" || selector.Dimensions["metric.state"] != "running" {
		t.Fatalf("parsed dimensions = %#v, want both validated dimensions", selector.Dimensions)
	}
}
