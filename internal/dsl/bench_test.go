package dsl

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func benchmarkRows(n int) []map[string]any {
	regions := []string{"us-east-1", "us-west-2", "eu-west-1", "ap-southeast-1"}
	kinds := []string{"instance", "disk", "bucket", "database", "cluster"}
	envs := []string{"prod", "staging", "dev", "qa"}
	rows := make([]map[string]any, n)
	for i := range n {
		rows[i] = map[string]any{
			"provider": "aws",
			"profile":  "aws-prod",
			"domain":   "compute",
			"kind":     kinds[i%len(kinds)],
			"region":   regions[i%len(regions)],
			"id":       fmt.Sprintf("res-%06d", i),
			"name":     fmt.Sprintf("node-%06d", i),
			"state":    "running",
			"tags":     map[string]any{"env": envs[i%len(envs)], "app.kubernetes.io/name": "checkout"},
			"attributes": map[string]any{
				"posture": map[string]any{
					"encrypted":             i%5 != 0,
					"backup_retention_days": i % 30,
				},
				"amount": json.Number(fmt.Sprintf("%d.%02d", (i%1000)+1, i%100)),
			},
		}
	}
	return rows
}

func BenchmarkDSLEval50kRows(b *testing.B) {
	q, err := Parse(`resources | where provider in ("aws", "gcp", "azure", "alibaba") and region in ("us-east-1", "eu-west-1") and tags["env"] == "prod" and attributes.posture.encrypted == false and attributes.posture.backup_retention_days >= 10`, time.Now())
	if err != nil {
		b.Fatal(err)
	}
	rows := benchmarkRows(50_000)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		matched := 0
		for _, row := range rows {
			ok, err := q.Filter.Eval(row)
			if err != nil {
				b.Fatal(err)
			}
			if ok {
				matched++
			}
		}
		if matched == 0 {
			b.Fatal("expected matches")
		}
	}
}

func BenchmarkDSLValueAtNested(b *testing.B) {
	row := benchmarkRows(1)[0]
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		v, ok := ValueAt(row, `tags["app.kubernetes.io/name"]`)
		if !ok || v != "checkout" {
			b.Fatal("unexpected")
		}
		v2, ok2 := ValueAt(row, "attributes.posture.backup_retention_days")
		if !ok2 || v2 == nil {
			b.Fatal("unexpected")
		}
	}
}
