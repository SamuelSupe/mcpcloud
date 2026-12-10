package azure

import (
	"context"
	"fmt"
	"io"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAzureActivityArchiveBindsDestinationAndRetainsPartialObservation(t *testing.T) {
	authority := httptest.NewTLSServer(nil)
	t.Cleanup(authority.Close)
	useAzureTestAuthority(t, authority)
	t.Setenv("AZURE_AUTHORITY_HOST", authority.URL)
	t.Setenv("AZURE_TENANT_ID", "adfs")
	t.Setenv("AZURE_CLIENT_ID", "fixture")
	t.Setenv("AZURE_CLIENT_SECRET", "fixture")
	authority.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, ".well-known/openid-configuration") {
			_, _ = io.WriteString(w, fmt.Sprintf(`{"authorization_endpoint":%q,"issuer":%q,"token_endpoint":%q}`, authority.URL+"/adfs/v2.0", authority.URL+"/adfs/v2.0", authority.URL+"/adfs/oauth2/v2.0/token"))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") && r.ParseForm() == nil {
			token := "arm-token"
			if strings.Contains(r.Form.Get("scope"), "https://storage.azure.com") || strings.Contains(r.Form.Get("resource"), "https://storage.azure.com") {
				token = "blob-token"
			}
			_, _ = io.WriteString(w, fmt.Sprintf(`{"access_token":%q,"token_type":"Bearer","expires_in":3600}`, token))
			return
		}
		http.NotFound(w, r)
	})
	const sub = "12345678-1234-1234-1234-123456789013"
	const account = "/subscriptions/" + sub + "/resourceGroups/audit/providers/Microsoft.Storage/storageAccounts/archive"
	const diagnostic = "/subscriptions/" + sub + "/providers/Microsoft.Insights/diagnosticSettings"
	const prefix = "resourceId=/SUBSCRIPTIONS/" + sub + "/y=2026/m=01/d=02/"
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	mode := "full"
	var blobReads int
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Host == strings.TrimPrefix(authority.URL, "https://"):
			return authority.Client().Transport.RoundTrip(r)
		case r.URL.Host == "management.azure.com" && r.URL.Path == diagnostic:
			if mode == "unconfigured" {
				return shared.ProviderTestHTTPResponse(r, `{"value":[]}`), nil
			}
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"value":[{"id":%q,"name":"export","properties":{"storageAccountId":%q}}]}`, diagnostic+"/export", account)), nil
		case r.URL.Host == "management.azure.com" && r.URL.Path == account:
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"id":%q,"location":"eastasia"}`, account)), nil
		case r.URL.Host == "archive.blob.core.windows.net" && r.URL.Path == "/insights-activity-logs":
			blobReads++
			params := r.URL.Query()
			if params.Get("prefix") != prefix || params.Get("comp") != "list" || r.Method != http.MethodGet ||
				r.Header.Get("Authorization") != "Bearer blob-token" || r.Header.Get("x-ms-date") == "" {
				return nil, fmt.Errorf("unsafe Azure archive list: %s", r.URL.RequestURI())
			}
			if mode == "empty" {
				res := shared.ProviderTestHTTPResponse(r, "")
				res.Header.Set("x-ms-error-code", "ContainerNotFound")
				res.StatusCode = http.StatusNotFound
				return res, nil
			}
			hour, modified, next := "05", "06", "continue"
			if params.Get("marker") == "continue" {
				if mode == "permission" {
					res := shared.ProviderTestHTTPResponse(r, "private provider response")
					res.StatusCode = http.StatusForbidden
					return res, nil
				}
				hour, modified, next = "07", "09", ""
			}
			return shared.ProviderTestHTTPResponse(r, `<EnumerationResults ContainerName="insights-activity-logs"><Prefix>`+prefix+`</Prefix><Blobs><Blob><Name>`+prefix+`h=`+hour+`/m=00/PT1H.json</Name><Properties><Last-Modified>Fri, 02 Jan 2026 `+modified+`:00:00 GMT</Last-Modified><Content-Length>17</Content-Length></Properties></Blob></Blobs><NextMarker>`+next+`</NextMarker></EnumerationResults>`), nil
		default:
			return nil, fmt.Errorf("unexpected Azure request: %s", r.URL)
		}
	})
	a := &azureAdapter{name: "fixture-azure", profile: config.Profile{
		Provider: model.ProviderAzure, Credential: config.Credential{Source: "env"}, Scopes: config.Scopes{Subscriptions: []string{sub}}, Regions: []string{"eastasia"}, Services: []string{"logging", "storage"},
	}}
	req := provider.NativeRequest{Operation: azureActivityArchiveOperation, Region: "eastasia", Params: map[string]any{"subscription_id": sub, "storage_account_resource_id": account, "utc_day": "2026-01-02"}}
	for _, tc := range []struct {
		mode, state, errorCode string
		budget, calls          int
		count                  any
	}{
		{"full", "collected", "", 8, 2, 2},
		{"empty", "collected", "", 8, 1, 0},
		{"unconfigured", "not_configured", "", 8, 0, nil},
		{"permission", "permission_denied", "permission_denied", 8, 2, 1},
		{"budget", "unavailable", "query_budget_exceeded", 3, 1, 1},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			mode, blobReads, req.RequestBudget = tc.mode, 0, tc.budget
			page, err := a.NativeRead(context.Background(), req)
			shared.CheckAuditArchiveResult(t, page, err, tc.state, tc.errorCode, tc.count)
			if blobReads != tc.calls {
				t.Fatalf("Azure archive read count = %d, want %d", blobReads, tc.calls)
			}
		})
	}
	t.Run("event-hub", func(t *testing.T) { testAzureEventHub(t, a, sub, diagnostic) })

}
