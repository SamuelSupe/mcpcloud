package gcp

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestGCPCostCursorBindsQueryAndAllowsPageSizeChanges(t *testing.T) {
	path := t.TempDir() + "/credentials.json"
	if err := os.WriteFile(path, []byte(`{"type":"authorized_user","client_id":"test","client_secret":"test","refresh_token":"test"}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MCP_GCP_COST_CREDENTIALS", path)
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	calls := 0
	lastPageSize := ""
	pollResult := `{"jobComplete":true,"jobReference":{"jobId":"job-1","location":"US"},"schema":{"fields":[]},"rows":[]}`
	initial := `{"jobComplete":false,"jobReference":{"jobId":"job-1","location":"US"}}`
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "oauth2.googleapis.com" {
			return shared.ProviderTestHTTPResponse(r, `{"access_token":"test","token_type":"Bearer","expires_in":3600}`), nil
		}
		if r.URL.Host != "bigquery.googleapis.com" {
			return nil, fmt.Errorf("unexpected host")
		}
		calls++
		if r.Method == "POST" {
			return shared.ProviderTestHTTPResponse(r, initial), nil
		}
		if !strings.HasSuffix(r.URL.Path, "/queries/job-1") {
			return nil, fmt.Errorf("unexpected continuation %s", r.URL)
		}
		lastPageSize = r.URL.Query().Get("maxResults")
		return shared.ProviderTestHTTPResponse(r, pollResult), nil
	})
	a := &gcpAdapter{name: "costs", profile: config.Profile{Credential: config.Credential{Source: "env", Env: map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": "MCP_GCP_COST_CREDENTIALS"}}, Options: map[string]string{"billing_table": "billing-project.dataset.export", "billing_location": "US"}}}
	start := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	req := provider.QueryRequest{Start: &start, End: &end, Limit: 300}
	page, err := a.queryCosts(context.Background(), "projects/project-a", req)
	if err != nil || page.NextToken == "" {
		t.Fatalf("initial query: %+v %v", page, err)
	}
	req.PageToken = page.NextToken
	for _, field := range []string{"profile", "scope", "table", "billing_project", "location", "start", "end", "legacy"} {
		t.Run(field, func(t *testing.T) {
			changed := *a
			changed.profile.Options = map[string]string{}
			for k, v := range a.profile.Options {
				changed.profile.Options[k] = v
			}
			changedReq := req
			scope := "projects/project-a"
			switch field {
			case "profile":
				changed.name = "other"
			case "scope":
				scope = "projects/project-b"
			case "table":
				changed.profile.Options["billing_table"] = "billing-project.dataset.other"
			case "billing_project":
				changed.profile.Options["billing_project"] = "other-project"
			case "location":
				changed.profile.Options["billing_location"] = "EU"
			case "start":
				v := start.Add(time.Hour)
				changedReq.Start = &v
			case "end":
				v := end.Add(time.Hour)
				changedReq.End = &v
			case "legacy":
				changedReq.PageToken = encodeBigQueryCursor(bigQueryCursor{JobID: "job-1", Location: "US"})
			}
			before := calls
			if _, err := changed.queryCosts(context.Background(), scope, changedReq); !shared.HasProviderErrorCode(err, "invalid_cursor") {
				t.Fatalf("changed query accepted: %v", err)
			}
			if calls != before {
				t.Fatal("invalid cursor reached BigQuery")
			}
		})
	}
	req.Limit = 1
	page, err = a.queryCosts(context.Background(), "projects/project-a", req)
	if err != nil || page.NextToken != "" || calls != 2 || lastPageSize != "1" {
		t.Fatalf("same query continuation: %+v %v calls=%d", page, err, calls)
	}
	const row = `"schema":{"fields":[{"name":"date"},{"name":"account"},{"name":"service"},{"name":"currency"},{"name":"amount"}]},"rows":[{"f":[{"v":"2026-09-01"},{"v":"project-a"},{"v":"compute"},{"v":"USD"},{"v":"0.12345678901234567"}]}]`
	pollResult = `{"jobComplete":true,"totalRows":"2","pageToken":"more",` + row + `}`
	page, err = a.queryCosts(t.Context(), "projects/project-a", req)
	if err != nil || len(page.Rows) != 1 || page.NextToken == "" {
		t.Fatalf("first results: %+v %v", page, err)
	}
	req.PageToken = page.NextToken
	for _, invalid := range []string{
		`{"jobComplete":true,"totalRows":"2",` + strings.Replace(row, "2026-09-01", "2026-02-31", 1) + `}`,
		`{"jobComplete":true,"totalRows":"2","rows":[]}`,
		`{"jobComplete":true,"totalRows":"3",` + row + `}`,
		`{"jobComplete":true,"totalRows":"2","pageToken":"more",` + row + `}`,
	} {
		pollResult = invalid
		if _, err := a.queryCosts(t.Context(), "projects/project-a", req); !shared.HasProviderErrorCode(err, "invalid_provider_response") {
			t.Errorf("inconsistent continuation accepted: %v", err)
		}
	}
	pollResult = `{"jobComplete":true,"totalRows":"2",` + strings.Replace(row, "compute", "storage", 1) + `}`
	page, err = a.queryCosts(t.Context(), "projects/project-a", req)
	if err != nil || len(page.Rows) != 1 || page.NextToken != "" || page.Rows[0]["service"] != "storage" {
		t.Fatalf("last results: %+v %v", page, err)
	}
	req.PageToken = ""
	initial = `{"jobComplete":false}`
	if _, err := a.queryCosts(t.Context(), "projects/project-a", req); !shared.HasProviderErrorCode(err, "invalid_provider_response") {
		t.Errorf("incomplete job without a job reference accepted: %v", err)
	}
}
