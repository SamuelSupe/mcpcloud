package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestGCPObjectsVerifyOwnershipBeforeListingAndDropSecrets(t *testing.T) {
	path := t.TempDir() + "/credentials.json"
	if err := os.WriteFile(path, []byte(`{"type":"authorized_user","client_id":"test-client","client_secret":"test-secret","refresh_token":"test-refresh"}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MCP_TEST_GCP_OBJECT_CREDENTIALS", path)
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	foreign := true
	objectCalls := 0
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "oauth2.googleapis.com":
			return shared.ProviderTestHTTPResponse(r, `{"access_token":"test-token","token_type":"Bearer","expires_in":3600}`), nil
		case "cloudresourcemanager.googleapis.com":
			return shared.ProviderTestHTTPResponse(r, `{"projectNumber":"123"}`), nil
		case "storage.googleapis.com":
			if r.URL.Path == "/storage/v1/b/bucket" {
				if foreign {
					return shared.ProviderTestHTTPResponse(r, `{"name":"bucket","projectNumber":"999","location":"ASIA-SOUTHEAST1"}`), nil
				}
				return shared.ProviderTestHTTPResponse(r, `{"name":"bucket","projectNumber":"123","location":"ASIA-SOUTHEAST1"}`), nil
			}
			objectCalls++
			if r.URL.Path != "/storage/v1/b/bucket/o" || r.URL.Query().Get("pageToken") != "opaque+next" || r.URL.Query().Get("maxResults") != "1" || r.URL.Query().Get("projection") != "noAcl" {
				return nil, fmt.Errorf("unexpected object request")
			}
			return shared.ProviderTestHTTPResponse(r, `{"items":[{"name":"nested/probe.txt","bucket":"bucket","size":"768","generation":"1234","metadata":{"password":"hidden"},"mediaLink":"hidden"}],"nextPageToken":"next2"}`), nil
		}
		return nil, fmt.Errorf("unexpected host")
	})
	a := &gcpAdapter{name: "test", profile: config.Profile{Credential: config.Credential{Source: "env", Env: map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": "MCP_TEST_GCP_OBJECT_CREDENTIALS"}}, Scopes: config.Scopes{Projects: []string{"project"}}}}
	spec, _ := shared.DeepDetailFor(model.ProviderGCP, "gcp.storage.objects.list")
	req := provider.NativeRequest{Params: map[string]any{"project_id": "project", "bucket": "bucket"}, Limit: 1, PageToken: "opaque+next"}
	_, err := a.readObjects(context.Background(), req, spec)
	if !shared.HasProviderErrorCode(err, "invalid_scope") || objectCalls != 0 {
		t.Fatalf("foreign ownership: %v calls=%d", err, objectCalls)
	}
	foreign = false
	page, err := a.readObjects(context.Background(), req, spec)
	if err != nil || len(page.Rows) != 1 || page.NextToken != "next2" || page.Rows[0]["attributes"].(map[string]any)["size_bytes"] != uint64(768) {
		t.Fatalf("objects: %+v %v", page, err)
	}
	raw, _ := json.Marshal(page)
	if strings.Contains(string(raw), "hidden") {
		t.Fatal("object metadata leaked")
	}
}
