package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/cloudops"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/engine"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

type readAdapter struct {
	profile    string
	cloud      model.Provider
	operations []provider.Operation
	query      func(context.Context, provider.QueryRequest) (provider.Page, error)
	native     func(provider.NativeRequest) (provider.Page, error)
}

func (a readAdapter) Provider() model.Provider { return a.cloud }
func (a readAdapter) Profile() string          { return a.profile }
func (a readAdapter) Operations() []provider.Operation {
	return a.operations
}
func (a readAdapter) Capabilities() []provider.Capability {
	return []provider.Capability{{Provider: a.cloud, Source: model.SourceResources, Status: "inventory"}}
}
func (a readAdapter) Readiness(context.Context) model.ProfileStatus {
	return model.ProfileStatus{Name: a.profile, Provider: a.cloud, Ready: true}
}
func (a readAdapter) Query(ctx context.Context, request provider.QueryRequest) (provider.Page, error) {
	return a.query(ctx, request)
}
func (a readAdapter) NativeRead(_ context.Context, request provider.NativeRequest) (provider.Page, error) {
	return a.native(request)
}

type countedTargetsAdapter struct {
	readAdapter
	resolutions int
}

func (a *countedTargetsAdapter) TargetRegions(model.Source, []string) ([]string, error) {
	a.resolutions++
	return []string{""}, nil
}

func readCLIWithAdapters(t *testing.T, adapters ...provider.Adapter) func(string, string, ...string) (string, string, error) {
	t.Helper()
	return func(command, input string, args ...string) (string, string, error) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := runReadCLI(ctx, command, args, strings.NewReader(input), &stdout, &stderr,
			func(path string, logger *slog.Logger) (*cloudops.Operations, error) {
				if path != "supplied.yaml" {
					t.Fatalf("config path = %q, want supplied.yaml", path)
				}
				registry, err := provider.NewRegistry(adapters...)
				if err != nil {
					return nil, err
				}
				limits := config.Default().Limits
				limits.MaxPageSize = 2
				limits.CursorTTL = time.Nanosecond
				return cloudops.New(registry, engine.New(registry, limits), limits, logger), nil
			})
		return stdout.String(), stderr.String(), err
	}
}

func TestReadCLIConfigSelection(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	var stdout bytes.Buffer
	run := func(args ...string) error {
		stdout.Reset()
		return runReadCLI(context.Background(), "profiles", args, nil, &stdout, &stdout, openCloudOperations)
	}
	if err := run(); err != nil {
		t.Fatalf("implicit config should allow a fresh install: %v", err)
	}
	var result cloudops.ProfilesOutput
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil || result.Profiles == nil || len(result.Profiles) != 0 {
		t.Fatalf("fresh install: %s, JSON error: %v", stdout.String(), err)
	}
	missing := filepath.Join(dir, "missing.yaml")
	if err := run("--config", missing); !errors.Is(err, os.ErrNotExist) || stdout.Len() != 0 {
		t.Fatalf("explicit missing config: output=%q, error=%v", stdout.String(), err)
	}
	if err := run("--config="); err == nil || stdout.Len() != 0 {
		t.Fatalf("explicit empty config: output=%q, error=%v", stdout.String(), err)
	}
}

func TestReadCLINativeReadValidatesBeforeConsumingStdin(t *testing.T) {
	unexpectedRead := &os.PathError{Op: "read", Path: "stdin", Err: errors.New("read attempted")}
	for _, args := range [][]string{
		{"--params-file", "-"},
		{"--profile", "profile", "--operation", "operation", "--page-size", "-1", "--params-file", "-"},
	} {
		var stdout, stderr bytes.Buffer
		err := runReadCLI(context.Background(), "native-read", args, iotest.ErrReader(unexpectedRead), &stdout, &stderr, openCloudOperations)
		var result readFailureReply
		if decodeErr := json.Unmarshal(stdout.Bytes(), &result); err == nil || decodeErr != nil ||
			result.RequestID == "" || result.SchemaVersion != 1 || result.Status != "failed" ||
			result.Error == nil || result.Error.Code != "invalid_arguments" || result.Error.Retryable {
			t.Fatalf("args %v: output=%q, error=%v", args, stdout.String(), err)
		}
	}
}

func TestReadCLIFatalErrorsHaveStructuredOutput(t *testing.T) {
	dir := t.TempDir()
	invalidConfig := filepath.Join(dir, "invalid.yaml")
	emptyConfig := filepath.Join(dir, "empty.yaml")
	const secret = "test-private-payload-123456"
	if err := os.WriteFile(invalidConfig, []byte("limits:\n  max_scanned_items: "+secret+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(emptyConfig, []byte("profiles: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, tc := range []struct {
		command string
		args    []string
		code    string
		profile string
	}{
		{"query", []string{"--timeout", secret, "resources"}, "invalid_arguments", ""},
		{"query", []string{"--config", invalidConfig, "resources"}, "invalid_config", ""},
		{"query", []string{"--config", invalidConfig, "--file", filepath.Join(dir, "missing.dsl")}, "input_unreadable", ""},
		{"query", []string{"--config", emptyConfig, secret}, "invalid_query", ""},
		{"query", []string{"--config", emptyConfig, `resources | scope profile in ("inventory")`}, "no_executable_targets", "inventory"},
		{"native-read", []string{"--profile", "inventory", "--operation", "aws.test.list", "--config", filepath.Join(dir, "missing.yaml")}, "config_not_found", "inventory"},
		{"native-read", []string{"--profile", "inventory", "--operation", "aws.test.list", "--params", secret}, "invalid_parameters", "inventory"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			err := runReadCLI(context.Background(), tc.command, tc.args, nil, &stdout, &stderr, openCloudOperations)
			var result readFailureReply
			if decodeErr := json.Unmarshal(stdout.Bytes(), &result); err == nil || decodeErr != nil ||
				result.RequestID == "" || seen[result.RequestID] || result.SchemaVersion != 1 ||
				result.Status != "failed" || result.Command != tc.command || result.Error == nil ||
				result.Error.Code != tc.code || result.Error.Retryable {
				t.Fatalf("unexpected %s response: output=%q, error=%v", tc.code, stdout.String(), err)
			}
			seen[result.RequestID] = true
			if tc.profile != "" && !reflect.DeepEqual(result.Scope.Profiles, []string{tc.profile}) {
				t.Fatalf("unexpected scope: %+v", result.Scope)
			}
			if strings.Contains(stdout.String()+stderr.String()+err.Error(), secret) {
				t.Fatal("raw input was exposed in diagnostics")
			}
		})
	}
}

func TestReadCLIQueryAcrossProvidersReturnsAllRows(t *testing.T) {
	aws := readAdapter{profile: "first", cloud: model.ProviderAWS}
	aws.query = func(_ context.Context, request provider.QueryRequest) (provider.Page, error) {
		if request.PageToken == "" {
			return provider.Page{Rows: []map[string]any{{"id": "b"}, {"id": "d"}}, NextToken: "next", Scanned: 2}, nil
		}
		if request.PageToken != "next" || request.Limit != 2 {
			return provider.Page{}, fmt.Errorf("unexpected provider continuation or page size")
		}
		return provider.Page{Rows: []map[string]any{{"id": "a"}}, Scanned: 1}, nil
	}
	gcp := readAdapter{profile: "second", cloud: model.ProviderGCP}
	gcp.query = func(context.Context, provider.QueryRequest) (provider.Page, error) {
		return provider.Page{Rows: []map[string]any{{"id": "c"}}, Scanned: 1}, nil
	}
	resolvedAWS := &countedTargetsAdapter{readAdapter: aws}
	runCLI := readCLIWithAdapters(t, resolvedAWS, gcp)
	stdout, stderr, err := runCLI("query", "\uFEFFresources | sort id asc | fields id | limit 10", "--config", "supplied.yaml", "--file", "-")
	if err != nil {
		t.Fatalf("query failed: %v\n%s", err, stderr)
	}
	var result readQueryReply
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatal(err)
	}
	var ids []any
	for _, row := range result.Rows {
		ids = append(ids, row["id"])
	}
	if !reflect.DeepEqual(ids, []any{"a", "b", "c", "d"}) || result.Status != "ok" ||
		result.Coverage.Succeeded != 2 || result.Stats.Returned != 4 || result.Stats.Requests != 3 ||
		result.Stats.Truncated || result.NextCursor != "" || result.SchemaVersion != 1 ||
		result.Command != "query" || result.RequestID != result.QueryID || result.Error != nil ||
		!reflect.DeepEqual(result.Scope.Profiles, []string{"first", "second"}) {
		t.Fatalf("unexpected full result: %s", stdout)
	}
	if !strings.Contains(stderr, "cloud provider call") {
		t.Fatalf("expected provider audit on stderr, got %q", stderr)
	}
	logs := strings.TrimSpace(stderr)
	var summary struct {
		QueryID  string `json:"query_id"`
		Profiles string `json:"profiles"`
	}
	summaryLine := logs[strings.LastIndex(logs, "\n")+1:]
	if err := json.Unmarshal([]byte(summaryLine), &summary); err != nil {
		t.Fatalf("invalid query audit summary: %v", err)
	}
	if resolvedAWS.resolutions != 1 || summary.QueryID != result.QueryID || summary.Profiles != "first,second" {
		t.Fatalf("expected one target resolution and a correlated audit of both profiles: resolutions=%d, summary=%+v", resolvedAWS.resolutions, summary)
	}
}

func TestReadCLIQueryRejectsPaginationCycles(t *testing.T) {
	for _, cursors := range [][]string{{"a", "a"}, {"a", "b", "a"}} {
		t.Run(strings.Join(cursors, "-"), func(t *testing.T) {
			var requests []string
			adapter := readAdapter{profile: "loop", cloud: model.ProviderAWS}
			adapter.query = func(_ context.Context, request provider.QueryRequest) (provider.Page, error) {
				requests = append(requests, request.PageToken)
				index := len(requests) - 1
				if index >= len(cursors) {
					return provider.Page{}, errors.New("unexpected extra request")
				}
				return provider.Page{
					Rows: []map[string]any{{"id": fmt.Sprint(index)}}, NextToken: cursors[index], Scanned: 1,
				}, nil
			}
			runCLI := readCLIWithAdapters(t, adapter)
			stdout, _, err := runCLI("query", "", "--config", "supplied.yaml", "resources | limit 10")
			if err == nil {
				t.Fatalf("looping provider returned a successful exit: %s", stdout)
			}
			var result readQueryReply
			if err := json.Unmarshal([]byte(stdout), &result); err != nil {
				t.Fatal(err)
			}
			expectedRows := len(cursors) - 1
			if result.Status != "partial" || result.Coverage.Failed != 1 || result.Coverage.Succeeded != 0 ||
				len(result.Rows) != expectedRows || result.Stats.Returned != expectedRows || !result.Stats.Truncated ||
				len(result.Errors) != 1 || result.Errors[0].Code != "invalid_provider_response" || result.Errors[0].Retryable {
				t.Fatalf("unexpected result: %s", stdout)
			}
			if !reflect.DeepEqual(requests, append([]string{""}, cursors[:expectedRows]...)) || result.Stats.Requests != len(requests) {
				t.Fatalf("unexpected pagination requests: %v, result: %s", requests, stdout)
			}
		})
	}
}

func TestReadCLIQueryPrintsPartialAndTimedOutResults(t *testing.T) {
	good := readAdapter{profile: "good", cloud: model.ProviderAWS}
	good.query = func(context.Context, provider.QueryRequest) (provider.Page, error) {
		return provider.Page{Rows: []map[string]any{{"id": "kept"}}, Scanned: 1}, nil
	}
	bad := readAdapter{profile: "bad", cloud: model.ProviderGCP}
	bad.query = func(context.Context, provider.QueryRequest) (provider.Page, error) {
		return provider.Page{}, fmt.Errorf("inventory lookup: %w", &provider.Error{Code: "permission_denied", Message: "inventory permission denied"})
	}
	slow := readAdapter{profile: "slow", cloud: model.ProviderGCP}
	slow.query = func(ctx context.Context, _ provider.QueryRequest) (provider.Page, error) {
		<-ctx.Done()
		return provider.Page{}, ctx.Err()
	}

	for _, tc := range []struct {
		name     string
		adapters []provider.Adapter
		status   string
		code     string
		rows     int
	}{
		{name: "partial", adapters: []provider.Adapter{good, bad}, status: "partial", code: "permission_denied", rows: 1},
		{name: "timeout", adapters: []provider.Adapter{slow}, status: "failed", code: "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runCLI := readCLIWithAdapters(t, tc.adapters...)
			stdout, _, err := runCLI("query", "", "--config", "supplied.yaml", "--timeout", "100ms", "resources")
			if err == nil || !strings.Contains(err.Error(), tc.status) {
				t.Fatalf("error = %v, want %s", err, tc.status)
			}
			var result readQueryReply
			if err := json.Unmarshal([]byte(stdout), &result); err != nil {
				t.Fatal(err)
			}
			if result.Status != tc.status || len(result.Rows) != tc.rows ||
				result.Coverage.Failed != 1 || len(result.Errors) != 1 || result.Errors[0].Code != tc.code ||
				result.SchemaVersion != 1 || result.RequestID == "" || result.RequestID != result.QueryID ||
				result.Error == nil || result.Error.Code != "query_"+tc.status ||
				result.Error.Retryable != (tc.code == "timeout") || result.Errors[0].Profile == "" {
				t.Fatalf("unexpected result: %s", stdout)
			}
		})
	}
}

func TestReadCLINativeReadAcceptsContinuationFromPreviousInvocation(t *testing.T) {
	operation := "aws.test.list"
	adapter := readAdapter{profile: "first", cloud: model.ProviderAWS, operations: []provider.Operation{{
		Name: operation, Provider: model.ProviderAWS,
		Parameters: map[string]any{"selector": map[string]any{"type": "string"}},
	}}}
	requests := 0
	adapter.native = func(request provider.NativeRequest) (provider.Page, error) {
		requests++
		if request.Operation != operation || request.Region != "us-west-2" ||
			request.Params["selector"] != "requested" || request.Limit != 2 {
			return provider.Page{}, fmt.Errorf("unexpected native request")
		}
		if request.PageToken == "" {
			return provider.Page{Rows: []map[string]any{{"id": "first"}}, NextToken: "opaque"}, nil
		}
		if request.PageToken != "opaque" {
			return provider.Page{}, fmt.Errorf("unexpected cursor")
		}
		return provider.Page{Rows: []map[string]any{{"id": "second"}}}, nil
	}
	runCLI := readCLIWithAdapters(t, adapter)
	args := []string{"--config", "supplied.yaml", "--profile", "first", "--region", "us-west-2", "--params-file", "-"}
	params := "\uFEFF" + `{"selector":"requested"}`
	stdout, _, err := runCLI("native-read", params, append(args, "--operation", operation)...)
	if err != nil {
		t.Fatal(err)
	}
	var first readNativeReply
	if err := json.Unmarshal([]byte(stdout), &first); err != nil || len(first.Rows) != 1 ||
		first.Rows[0]["id"] != "first" || first.NextCursor == "" || first.RequestID == "" ||
		first.SchemaVersion != 1 || first.Command != "native-read" || first.Status != "ok" ||
		first.Error != nil || first.Scope.Operation != operation ||
		!reflect.DeepEqual(first.Scope.Providers, []model.Provider{model.ProviderAWS}) {
		t.Fatalf("unexpected first native result: %s, error: %v", stdout, err)
	}

	stdout, _, err = runCLI("native-read", params, append(args, "--operation", operation, "--cursor", first.NextCursor)...)
	if err != nil {
		t.Fatal(err)
	}
	var second cloudops.NativeOutput
	if err := json.Unmarshal([]byte(stdout), &second); err != nil || len(second.Rows) != 1 ||
		second.Rows[0]["id"] != "second" || second.NextCursor != "" {
		t.Fatalf("unexpected second native result: %s, error: %v", stdout, err)
	}

	stdout, _, err = runCLI("native-read", params, append(args, "--operation", "aws.test.other")...)
	var failure readFailureReply
	if decodeErr := json.Unmarshal([]byte(stdout), &failure); err == nil || decodeErr != nil ||
		failure.Error == nil || failure.Error.Code != "operation_not_registered" || failure.Error.Retryable ||
		failure.Status != "failed" || failure.RequestID == "" || requests != 2 {
		t.Fatalf("unexpected rejected operation: requests=%d, output=%q, error=%v", requests, stdout, err)
	}
}

func TestReadCLINativeProviderErrorCorrelatesWithAudit(t *testing.T) {
	const operation = "aws.test.list"
	const secret = "password=one-off-private-value"
	adapter := readAdapter{
		profile: "inventory", cloud: model.ProviderAWS,
		operations: []provider.Operation{{Name: operation, Provider: model.ProviderAWS}},
		native: func(provider.NativeRequest) (provider.Page, error) {
			return provider.Page{}, &provider.Error{Code: "rate_limited", Message: secret, Retryable: true}
		},
	}
	runCLI := readCLIWithAdapters(t, adapter)
	stdout, stderr, err := runCLI("native-read", "", "--config", "supplied.yaml", "--profile", adapter.profile,
		"--region", "us-west-2", "--operation", operation)
	var result readFailureReply
	if decodeErr := json.Unmarshal([]byte(stdout), &result); err == nil || decodeErr != nil ||
		result.RequestID == "" || result.SchemaVersion != 1 || result.Status != "failed" ||
		result.Error == nil || result.Error.Code != "rate_limited" || !result.Error.Retryable {
		t.Fatalf("unexpected provider failure: %s, error=%v", stdout, err)
	}
	if result.Scope.Operation != operation || !reflect.DeepEqual(result.Scope.Profiles, []string{adapter.profile}) ||
		!reflect.DeepEqual(result.Scope.Providers, []model.Provider{model.ProviderAWS}) ||
		!reflect.DeepEqual(result.Scope.Regions, []string{"us-west-2"}) {
		t.Fatalf("unexpected provider failure scope: %+v", result.Scope)
	}
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected provider audit and request summary: %s", stderr)
	}
	var audit engine.AuditEvent
	if err := json.Unmarshal([]byte(lines[0]), &audit); err != nil || audit.CorrelationID != result.RequestID {
		t.Fatalf("provider audit does not match the failure response: %+v, error=%v", audit, err)
	}
	if strings.Contains(stdout+stderr+err.Error(), secret) {
		t.Fatal("provider secret was exposed in diagnostics")
	}
}

func TestReadCLIUnencodableEvidenceReturnsCorrelatedFailure(t *testing.T) {
	page := provider.Page{Rows: []map[string]any{{"attributes": map[string]any{"value": math.Inf(1)}}}}
	a := readAdapter{profile: "test", cloud: model.ProviderAWS, operations: []provider.Operation{{Name: "test.read"}},
		query:  func(context.Context, provider.QueryRequest) (provider.Page, error) { return page, nil },
		native: func(provider.NativeRequest) (provider.Page, error) { return page, nil },
	}
	run := readCLIWithAdapters(t, a)
	for _, tc := range []struct {
		command string
		args    []string
	}{
		{"query", []string{"resources"}},
		{"query", []string{"resources | summarize sum(attributes.value)"}},
		{"native-read", []string{"--profile", "test", "--operation", "test.read"}},
	} {
		out, audit, err := run(tc.command, "", append([]string{"--config", "supplied.yaml"}, tc.args...)...)
		var r readFailureReply
		if err == nil || json.Unmarshal([]byte(out), &r) != nil || r.Error == nil || r.Error.Code != "invalid_provider_response" || r.Status != "failed" || r.SchemaVersion != 1 || r.RequestID == "" || !strings.Contains(audit, r.RequestID) {
			t.Fatalf("%s %v: out=%s audit=%s err=%v", tc.command, tc.args, out, audit, err)
		}
	}
}
