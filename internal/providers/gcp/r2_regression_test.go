package gcp

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

type r2GCPRT func(*http.Request) (*http.Response, error)

func (f r2GCPRT) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestGCPBackendHealthEnforcesNameAndRequestBudget(t *testing.T) {
	a := newGCPAdapter("gcp-r2", config.Profile{
		Provider:   model.ProviderGCP,
		Credential: config.Credential{Source: "default"},
		Scopes:     config.Scopes{Projects: []string{"demo-proj"}},
		Regions:    []string{"us-central1"},
	})

	// Path-unsafe backend service name rejected before any API call.
	if _, err := a.NativeRead(context.Background(), provider.NativeRequest{
		Operation: "gcp.compute.global_backend_services.get_health",
		Params:    map[string]any{"project_id": "demo-proj", "name": ".."},
	}); !shared.HasProviderErrorCode(err, "invalid_parameter") {
		t.Fatalf("dot-dot backend name err = %v, want invalid_parameter", err)
	}

	var calls atomic.Int32
	a.clientCache.GetOrLoad(gcpClientKey{source: "default"}, func() (*http.Client, error) {
		return &http.Client{Transport: r2GCPRT(func(req *http.Request) (*http.Response, error) {
			calls.Add(1)
			if req.Method == http.MethodGet {
				body := `{"name":"svc-1","backends":[` +
					`{"group":"https://compute.googleapis.com/compute/v1/projects/demo-proj/zones/us-central1-a/instanceGroups/ig-1"},` +
					`{"group":"https://compute.googleapis.com/compute/v1/projects/demo-proj/zones/us-central1-a/instanceGroups/ig-2"},` +
					`{"group":"https://compute.googleapis.com/compute/v1/projects/demo-proj/zones/us-central1-a/instanceGroups/ig-3"}]}`
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"healthStatus":[]}`))}, nil
		})}, nil
	})

	_, err := a.NativeRead(context.Background(), provider.NativeRequest{
		Operation:     "gcp.compute.global_backend_services.get_health",
		RequestBudget: 2,
		Params:        map[string]any{"project_id": "demo-proj", "name": "svc-1"},
	})
	if !shared.HasProviderErrorCode(err, "query_budget_exceeded") {
		t.Fatalf("backend health budget err = %v, want query_budget_exceeded", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("backend health made %d HTTP calls under RequestBudget=2, want 2", calls.Load())
	}
}

func TestGCPEffectiveAuditCapsFolderDepthWhenBudgetUnlimited(t *testing.T) {
	a := newGCPAdapter("gcp-depth", config.Profile{
		Provider:   model.ProviderGCP,
		Credential: config.Credential{Source: "default"},
		Scopes:     config.Scopes{Projects: []string{"123456"}},
		Options:    map[string]string{"audit_folder_ids": "1,2,3,4,5,6,7,8,9,10,11,12"},
	})
	var folderCalls atomic.Int32
	a.clientCache.GetOrLoad(gcpClientKey{source: "default"}, func() (*http.Client, error) {
		return &http.Client{Transport: r2GCPRT(func(req *http.Request) (*http.Response, error) {
			path := req.URL.Path
			switch {
			case path == "/v3/projects/123456":
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"name":"projects/123456","parent":"folders/1"}`))}, nil
			case strings.HasSuffix(path, ":getIamPolicy"):
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"auditConfigs":[]}`))}, nil
			case strings.HasPrefix(path, "/v3/folders/"):
				n := folderCalls.Add(1)
				body := fmt.Sprintf(`{"name":"folders/%d","parent":"folders/%d"}`, n, n+1)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
			default:
				return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			}
		})}, nil
	})

	page, err := a.NativeRead(context.Background(), provider.NativeRequest{
		Operation:     shared.GcpEffectiveAuditOperation,
		RequestBudget: 0, // unlimited budget must still cap folder ancestry depth!
		Params:        map[string]any{"project_id": "123456", "service": "storage.googleapis.com"},
	})
	if err != nil {
		t.Fatalf("unexpected hard err: %v", err)
	}
	if page.Incomplete == nil || !strings.Contains(page.Incomplete.Message, "maximum depth") {
		t.Fatalf("expected folder depth cap incomplete issue, got %#v", page.Incomplete)
	}
	if folderCalls.Load() > 10 {
		t.Fatalf("folder walk exceeded depth cap: %d calls", folderCalls.Load())
	}
}
