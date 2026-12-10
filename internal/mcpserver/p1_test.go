package mcpserver

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/SamuelSupe/cloudinquire/internal/cloudops"
	"github.com/SamuelSupe/cloudinquire/internal/model"
)

func fullSchemaValidate(raw []byte, resolved *jsonschema.Resolved) error {
	var check any
	if err := json.Unmarshal(raw, &check); err != nil {
		return err
	}
	return resolved.Validate(check)
}

// Property: fast typed row output validation accepts/rejects identically to
// full JSON unmarshal + jsonschema validation across randomized QueryResult
// and NativeOutput payloads.
func TestPropertyRowToolFastValidationMatchesFullJSONSchema(t *testing.T) {
	qSchema, err := jsonschema.For[model.QueryResult](nil)
	if err != nil {
		t.Fatal(err)
	}
	qResolved, err := qSchema.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	nSchema, err := jsonschema.For[cloudops.NativeOutput](nil)
	if err != nil {
		t.Fatal(err)
	}
	nResolved, err := nSchema.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}

	rng := rand.New(rand.NewPCG(42, 99))
	for iter := range 200 {
		var rows []map[string]any
		switch rng.IntN(4) {
		case 0:
			rows = nil
		case 1:
			rows = []map[string]any{}
		case 2:
			n := 1 + rng.IntN(5)
			rows = make([]map[string]any, n)
			for i := range n {
				rows[i] = map[string]any{
					"id":         fmt.Sprintf("res-%d-%d", iter, i),
					"amount":     json.Number(fmt.Sprintf("%d.%02d", rng.IntN(1000), rng.IntN(100))),
					"attributes": map[string]any{"public": rng.IntN(2) == 0, "tags": []string{"a", "b"}},
				}
			}
		case 3:
			// Deliberately include a nil map entry to test rejection parity.
			rows = []map[string]any{{"id": "ok"}, nil}
		}

		qr := model.QueryResult{
			QueryID:    fmt.Sprintf("q-%d", iter),
			Status:     "ok",
			Columns:    []string{"id", "amount"},
			Rows:       rows,
			NextCursor: "",
			Coverage:   model.Coverage{Planned: 1, Succeeded: 1},
			Stats:      model.QueryStats{Requests: 1, Scanned: len(rows), Returned: len(rows), ObservedAt: time.Now().UTC()},
		}
		rawQ, err := json.Marshal(qr)
		if err != nil {
			t.Fatalf("iter %d marshal QueryResult: %v", iter, err)
		}
		fastErr := validateRowToolOutput(qr, rawQ, qResolved)
		fullErr := fullSchemaValidate(rawQ, qResolved)
		if (fastErr == nil) != (fullErr == nil) {
			t.Fatalf("iter %d QueryResult mismatch: fastErr=%v fullErr=%v raw=%s", iter, fastErr, fullErr, rawQ)
		}

		no := cloudops.NativeOutput{
			RequestID: fmt.Sprintf("r-%d", iter),
			Rows:      rows,
			Scanned:   len(rows),
			Requests:  1,
		}
		rawN, err := json.Marshal(no)
		if err != nil {
			t.Fatalf("iter %d marshal NativeOutput: %v", iter, err)
		}
		fastErr = validateRowToolOutput(no, rawN, nResolved)
		fullErr = fullSchemaValidate(rawN, nResolved)
		if (fastErr == nil) != (fullErr == nil) {
			t.Fatalf("iter %d NativeOutput mismatch: fastErr=%v fullErr=%v raw=%s", iter, fastErr, fullErr, rawN)
		}
	}
}

func makeWideQueryResult(n int) model.QueryResult {
	rows := make([]map[string]any, n)
	for i := range n {
		rows[i] = map[string]any{
			"provider":    "aws",
			"profile":     "prod",
			"domain":      "storage",
			"service":     "s3",
			"kind":        "bucket",
			"id":          fmt.Sprintf("bucket-%04d", i),
			"name":        fmt.Sprintf("prod-data-bucket-%04d", i),
			"region":      "us-east-1",
			"state":       "active",
			"observed_at": "2026-12-09T00:00:00Z",
			"scope":       map[string]any{"account_id": "123456789012"},
			"tags":        map[string]any{"env": "prod", "team": "platform", "cost_center": "cc-42"},
			"attributes": map[string]any{
				"public_access":     false,
				"encryption":        "aws:kms",
				"versioning":        "Enabled",
				"logging_enabled":   true,
				"object_lock":       false,
				"block_public_acls": true,
				"policy_statements": []any{map[string]any{"effect": "Deny", "action": "s3:*"}},
			},
			"native": map[string]any{"arn": fmt.Sprintf("arn:aws:s3:::prod-data-bucket-%04d", i)},
		}
	}
	return model.QueryResult{
		QueryID:  "q-bench",
		Status:   "ok",
		Columns:  []string{"provider", "profile", "id", "name", "region", "state"},
		Rows:     rows,
		Coverage: model.Coverage{Planned: 1, Succeeded: 1},
		Stats:    model.QueryStats{Requests: 1, Scanned: n, Returned: n, ObservedAt: time.Now().UTC()},
	}
}

func BenchmarkMCPOutput500WideRowsFast(b *testing.B) {
	schema, _ := jsonschema.For[model.QueryResult](nil)
	resolved, _ := schema.Resolve(nil)
	out := makeWideQueryResult(500)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := encodeRowToolOutput(out, resolved); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMCPOutput500WideRowsFullUnmarshal(b *testing.B) {
	schema, _ := jsonschema.For[model.QueryResult](nil)
	resolved, _ := schema.Resolve(nil)
	out := makeWideQueryResult(500)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		raw, err := json.Marshal(out)
		if err != nil {
			b.Fatal(err)
		}
		if err := fullSchemaValidate(raw, resolved); err != nil {
			b.Fatal(err)
		}
	}
}
