package azure

import (
	"context"
	"fmt"
	"io"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestSetupAzureSubscriptionDiscoveryDoesNotFollowNextLink(t *testing.T) {
	authority := httptest.NewTLSServer(nil)
	defer authority.Close()
	useAzureTestAuthority(t, authority)
	t.Setenv("AZURE_AUTHORITY_HOST", authority.URL)
	t.Setenv("AZURE_TENANT_ID", "adfs")
	t.Setenv("AZURE_CLIENT_ID", "test-client")
	t.Setenv("AZURE_CLIENT_SECRET", "test-secret")
	authority.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, ".well-known/openid-configuration") {
			fmt.Fprintf(w, `{"authorization_endpoint":%q,"issuer":%q,"token_endpoint":%q}`, authority.URL+"/adfs/v2.0", authority.URL+"/adfs/v2.0", authority.URL+"/adfs/oauth2/v2.0/token")
			return
		}
		io.WriteString(w, `{"access_token":"azure-test-token","token_type":"Bearer","expires_in":3600}`)
	})
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	calls := 0
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == strings.TrimPrefix(authority.URL, "https://") {
			return authority.Client().Transport.RoundTrip(r)
		}
		if r.URL.Host != "management.azure.com" || r.URL.Path != "/subscriptions" || r.URL.Query().Get("api-version") != "2022-12-01" {
			t.Fatalf("unexpected Azure URL: %s", r.URL)
		}
		if r.Header.Get("Authorization") != "Bearer azure-test-token" {
			t.Fatal("missing expected credential")
		}
		calls++
		return shared.ProviderTestHTTPResponse(r, `{"value":[{"subscriptionId":"sub-a","state":"Enabled"},{"subscriptionId":"sub-b","state":"Disabled"}],"nextLink":"https://untrusted.example/next"}`), nil
	})
	result, err := shared.DiscoverSetup(context.Background(), config.Profile{Provider: model.ProviderAzure, Credential: config.Credential{Source: "env"}})
	if err != nil || calls != 1 || !result.Incomplete || !reflect.DeepEqual(result.Scopes, []string{"sub-a"}) {
		t.Fatalf("result = %#v, err = %v, calls = %d", result, err, calls)
	}
}
