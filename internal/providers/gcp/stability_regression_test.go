package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func writeTestGCPServiceAccount(t *testing.T) string {
	t.Helper()
	path := t.TempDir() + "/credentials.json"
	if err := os.WriteFile(path, []byte(`{"type":"authorized_user","client_id":"test","client_secret":"test","refresh_token":"test"}`), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMonitoringPreservesLargeIntegersAndSurfacesIncompleteResults(t *testing.T) {
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", writeTestGCPServiceAccount(t))
	prev := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = prev })
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "oauth2.googleapis.com" {
			return shared.ProviderTestHTTPResponse(r, `{"access_token":"tok","token_type":"Bearer","expires_in":3600}`), nil
		}
		return shared.ProviderTestHTTPResponse(r, `{"unit":"By","executionErrors":[{"code":13}],"timeSeries":[{"points":[
			{"interval":{"endTime":"2026-09-01T00:01:00Z"},"value":{"int64Value":"9007199254740993"}}]}]}`), nil
	})
	a := newGCPAdapter("metrics", config.Profile{Credential: config.Credential{Source: "env"}, Scopes: config.Scopes{Projects: []string{"test-project"}}})
	start := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	end := start.Add(time.Hour)
	page, err := a.Query(t.Context(), provider.QueryRequest{Source: model.SourceMetrics, Start: &start, End: &end, Metrics: []string{"custom.googleapis.com/bytes"}})
	if err != nil || len(page.Rows) != 1 || page.Incomplete == nil || page.Incomplete.Code != "incomplete_metrics" {
		t.Errorf("incomplete metric response: %+v, %v", page, err)
	}
	if len(page.Rows) == 1 {
		raw, err := json.Marshal(page.Rows[0]["value"])
		if err != nil || string(raw) != "9007199254740993" || page.Rows[0]["unit"] != "By" {
			t.Errorf("lost metric precision or unit: %s, %v", raw, page.Rows[0]["unit"])
		}
	}
}

func TestGCPConcurrentHTTPClientNoRedirectRace(t *testing.T) {
	prev := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = prev })
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Host == "oauth2.googleapis.com":
			return shared.ProviderTestHTTPResponse(r, `{"access_token":"tok","token_type":"Bearer","expires_in":3600}`), nil
		case strings.Contains(r.URL.Path, "queryTestablePermissions"):
			return shared.ProviderTestHTTPResponse(r, `{"permissions":[{"name":"storage.objects.get"}]}`), nil
		case strings.Contains(r.URL.Path, "/v1/projects/"):
			return shared.ProviderTestHTTPResponse(r, `{"projectId":"proj-1","projectNumber":"12345"}`), nil
		case strings.Contains(r.URL.Path, "/storage/v1/b/bucket-1/o"):
			return shared.ProviderTestHTTPResponse(r, `{"items":[]}`), nil
		case strings.Contains(r.URL.Path, "/storage/v1/b/bucket-1"):
			return shared.ProviderTestHTTPResponse(r, `{"name":"bucket-1","projectNumber":"12345","location":"US-CENTRAL1","iamConfiguration":{"uniformBucketLevelAccess":{"enabled":true}}}`), nil
		default:
			return shared.ProviderTestHTTPResponse(r, `{}`), nil
		}
	})

	credPath := writeTestGCPServiceAccount(t)
	t.Setenv("MCP_GCP_RACE_CRED", credPath)
	a := newGCPAdapter("gcp-race", config.Profile{
		Provider:   model.ProviderGCP,
		Credential: config.Credential{Source: "env", Env: map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": "MCP_GCP_RACE_CRED"}},
		Scopes:     config.Scopes{Projects: []string{"proj-1"}},
		Regions:    []string{"us-central1"},
	})

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, _ = a.NativeRead(context.Background(), provider.NativeRequest{
				Operation: "gcp.iam.query_testable_permissions",
				Region:    "us-central1",
				Params:    map[string]any{"full_resource_name": "//cloudresourcemanager.googleapis.com/projects/proj-1"},
			})
		})
		wg.Go(func() {
			_, _ = a.NativeRead(context.Background(), provider.NativeRequest{
				Operation: provider.GCPObjectACLOperation,
				Region:    "us-central1",
				Params:    map[string]any{"project_id": "proj-1", "bucket": "bucket-1", "object_key": "a.txt"},
			})
		})
		wg.Go(func() {
			_, _ = a.NativeRead(context.Background(), provider.NativeRequest{
				Operation: "gcp.storage.objects.list",
				Region:    "us-central1",
				Params:    map[string]any{"project_id": "proj-1", "bucket": "bucket-1"},
			})
		})
	}
	wg.Wait()
}

func TestGCPBigQueryMultiPollAndSameDayRange(t *testing.T) {
	prev := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = prev })

	var capturedStart, capturedEnd, pollTimeout string
	polls := 0
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "oauth2.googleapis.com" {
			return shared.ProviderTestHTTPResponse(r, `{"access_token":"tok","token_type":"Bearer","expires_in":3600}`), nil
		}
		if r.Method == http.MethodPost {
			var body struct {
				QueryParameters []struct {
					Name           string `json:"name"`
					ParameterValue struct {
						Value string `json:"value"`
					} `json:"parameterValue"`
				} `json:"queryParameters"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			for _, p := range body.QueryParameters {
				if p.Name == "start" {
					capturedStart = p.ParameterValue.Value
				}
				if p.Name == "end" {
					capturedEnd = p.ParameterValue.Value
				}
			}
			return shared.ProviderTestHTTPResponse(r, `{"jobComplete":false,"jobReference":{"jobId":"job-async","location":"US"}}`), nil
		}
		polls++
		pollTimeout = r.URL.Query().Get("timeoutMs")
		if polls == 1 {
			return shared.ProviderTestHTTPResponse(r, `{"jobComplete":false,"jobReference":{"jobId":"job-async","location":"US"}}`), nil
		}
		return shared.ProviderTestHTTPResponse(r, `{"jobComplete":true,"jobReference":{"jobId":"job-async","location":"US"},"schema":{"fields":[]},"rows":[]}`), nil
	})

	credPath := writeTestGCPServiceAccount(t)
	t.Setenv("MCP_GCP_BQ_CRED", credPath)
	a := newGCPAdapter("gcp-bq", config.Profile{
		Provider:   model.ProviderGCP,
		Credential: config.Credential{Source: "env", Env: map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": "MCP_GCP_BQ_CRED"}},
		Options:    map[string]string{"billing_table": "proj.ds.tbl", "billing_location": "US"},
	})

	// Same-day non-midnight query (e.g. last 12h): @end must advance to next UTC day.
	start := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)
	end := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	req := provider.QueryRequest{Start: &start, End: &end, Limit: 100}

	p1, err := a.queryCosts(context.Background(), "projects/proj-1", req)
	if err != nil || p1.NextToken == "" {
		t.Fatalf("p1 failed: %+v %v", p1, err)
	}
	if capturedStart != "2026-12-09" || capturedEnd != "2026-12-10" {
		t.Fatalf("same-day BigQuery bounds = [%s, %s), want [2026-12-09, 2026-12-10)", capturedStart, capturedEnd)
	}

	// Second incomplete poll must return a DISTINCT cursor token (Poll incremented) and send timeoutMs.
	req.PageToken = p1.NextToken
	p2, err := a.queryCosts(context.Background(), "projects/proj-1", req)
	if err != nil || p2.NextToken == "" {
		t.Fatalf("p2 failed: %+v %v", p2, err)
	}
	if p2.NextToken == p1.NextToken {
		t.Fatalf("repeated identical cursor on second incomplete BigQuery poll")
	}
	if pollTimeout != "30000" {
		t.Fatalf("GET poll missing timeoutMs=30000, got %q", pollTimeout)
	}

	req.PageToken = p2.NextToken
	p3, err := a.queryCosts(context.Background(), "projects/proj-1", req)
	if err != nil || p3.NextToken != "" {
		t.Fatalf("p3 failed: %+v %v", p3, err)
	}
}

func TestGCPRegionEnforcementAndAssetScopeProjects(t *testing.T) {
	a := newGCPAdapter("gcp-scope", config.Profile{
		Provider: model.ProviderGCP,
		Options:  map[string]string{"asset_scope": "projects/proj-from-opt"},
		Regions:  []string{"us-central1"},
	})
	// Out-of-region requests must fail with scope_not_allowed BEFORE any cloud API call.
	for _, req := range []provider.NativeRequest{
		{Operation: "gcp.container.node_pools.list", Params: map[string]any{"project_id": "proj-from-opt", "location": "europe-west1-b", "cluster": "c1"}},
		{Operation: "gcp.kubernetes.nodes.list", Params: map[string]any{"project_id": "proj-from-opt", "location": "europe-west1", "cluster": "c1"}},
		{Operation: "gcp.compute.backend_services.get_health", Params: map[string]any{"project_id": "proj-from-opt", "location": "europe-west1", "name": "bs-1"}},
		{Operation: "gcp.container.clusters.get", Params: map[string]any{"project_id": "proj-from-opt", "location": "europe-west1", "cluster": "c1"}},
	} {
		if _, err := a.NativeRead(context.Background(), req); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
			t.Fatalf("%s in forbidden region expected scope_not_allowed (and asset_scope project resolved), got %v", req.Operation, err)
		}
	}
}
