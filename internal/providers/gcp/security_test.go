package gcp

import (
	"encoding/base64"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
	"testing"
)

func TestGCPMetricFilterRejectsUnscopedDimensionNames(t *testing.T) {
	for _, name := range []string{"label", "other.id", "metric.", "metric.label.with.dot", "resource.label\n"} {
		selector := shared.MetricSelector{
			Parts:      []string{"compute.googleapis.com/instance/cpu/utilization"},
			Dimensions: map[string]string{name: "value"},
		}
		if _, err := gcpMetricFilter(selector); err == nil {
			t.Errorf("gcpMetricFilter() accepted unscoped or malformed dimension %q", name)
		}
	}

	selector := shared.MetricSelector{
		Parts:      []string{"compute.googleapis.com/instance/cpu/utilization"},
		Dimensions: map[string]string{"resource.instance_id": "i-123"},
	}
	filter, err := gcpMetricFilter(selector)
	if err != nil {
		t.Fatalf("gcpMetricFilter() rejected a valid resource dimension: %v", err)
	}
	if !strings.Contains(filter, `resource.labels."instance_id" = "i-123"`) {
		t.Fatalf("gcpMetricFilter() = %q, want resource label constraint", filter)
	}
}

func TestProviderCursorsRejectMalformedAndNegativeState(t *testing.T) {
	periodTests := []struct {
		name  string
		token string
	}{
		{name: "malformed base64", token: "not-a-cursor"},
		{name: "negative offset", token: shared.EncodePeriodCursor(shared.PeriodCursor{Offset: -1})},
		{name: "negative page", token: shared.EncodePeriodCursor(shared.PeriodCursor{Page: -1})},
		{name: "oversized payload", token: base64.RawURLEncoding.EncodeToString([]byte(`{"p":"` + strings.Repeat("x", 260) + `"}`))},
	}
	for _, tt := range periodTests {
		t.Run("period/"+tt.name, func(t *testing.T) {
			if _, err := shared.DecodePeriodCursor(tt.token); err == nil {
				t.Fatalf("decodePeriodCursor() accepted %s", tt.name)
			}
		})
	}

	valid := shared.EncodePeriodCursor(shared.PeriodCursor{Period: "2026-08", Offset: 10, Page: 2})
	if cursor, err := shared.DecodePeriodCursor(valid); err != nil || cursor.Period != "2026-08" || cursor.Offset != 10 || cursor.Page != 2 {
		t.Fatalf("decodePeriodCursor(valid) = %#v, %v", cursor, err)
	}

	bigQueryTests := []struct {
		name  string
		value bigQueryCursor
	}{
		{name: "path traversal job id", value: bigQueryCursor{JobID: "../../jobs/1"}},
		{name: "invalid location", value: bigQueryCursor{JobID: "job-1", Location: "us west1"}},
	}
	for _, tt := range bigQueryTests {
		t.Run("bigquery/"+tt.name, func(t *testing.T) {
			if _, err := decodeBigQueryCursor(encodeBigQueryCursor(tt.value)); err == nil {
				t.Fatalf("decodeBigQueryCursor() accepted %s", tt.name)
			}
		})
	}

	if cursor, err := decodeBigQueryCursor(encodeBigQueryCursor(bigQueryCursor{JobID: "job-1", Location: "US", PageToken: "opaque"})); err != nil || cursor.JobID != "job-1" {
		t.Fatalf("decodeBigQueryCursor(valid) = %#v, %v", cursor, err)
	}
}
