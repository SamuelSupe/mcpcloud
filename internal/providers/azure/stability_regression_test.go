package azure

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func TestAzureNSGInternetServiceTagAndDisplayRegionNormalization(t *testing.T) {
	a := &azureAdapter{name: "azure-prod"}
	prio := 100
	group := azureNSGRuleGroup{ID: "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/nsg-1", Location: "East US"}
	var rule azureNSGRule
	rule.ID = group.ID + "/securityRules/allow-ssh"
	rule.Name = "allow-ssh"
	rule.Properties.Priority = &prio
	rule.Properties.Direction = "Inbound"
	rule.Properties.Access = "Allow"
	rule.Properties.Protocol = "Tcp"
	rule.Properties.SourceAddressPrefix = "Internet"
	rule.Properties.DestinationPortRange = "22"
	rule.Properties.SourcePortRange = "*"
	rule.Properties.DestinationAddressPrefix = "*"

	rows := a.azureNSGRuleRows(group, rule, "sub-1", false)
	if len(rows) != 1 {
		t.Fatalf("expected 1 NSG rule row, got %d", len(rows))
	}
	attrs := rows[0]["attributes"].(map[string]any)
	if attrs["any_source_address"] != true {
		t.Fatalf("NSG rule with SourceAddressPrefix=Internet must set any_source_address=true, got %+v", attrs)
	}

	// ARM display-name locations with spaces must normalize cleanly in verifyAzureResourceRegion.
	for _, loc := range []string{"East US", "West US 2", "East Asia"} {
		norm, err := verifyAzureResourceRegion(loc, "", []string{"*"}, "azure.test")
		if err != nil || norm == "" {
			t.Fatalf("verifyAzureResourceRegion(%q) failed: norm=%q err=%v", loc, norm, err)
		}
	}
	if norm, err := verifyAzureResourceRegion("East Asia", "eastasia", []string{"eastasia"}, "azure.test"); err != nil || norm != "eastasia" {
		t.Fatalf("verifyAzureResourceRegion(East Asia, eastasia) = %q, %v", norm, err)
	}
}

func TestAzureStorageBlobsListEnforcesServiceAndRegionBeforeDataPlane(t *testing.T) {
	// Disallowed service must fail before any ARM or Blob call.
	aDisallowed := &azureAdapter{
		name: "azure-no-storage",
		profile: config.Profile{
			Provider: model.ProviderAzure,
			Scopes:   config.Scopes{Subscriptions: []string{"sub-1"}},
			Regions:  []string{"eastus"},
			Services: []string{"compute"},
		},
	}
	spec, _ := shared.DeepDetailFor(model.ProviderAzure, "azure.storage.blobs.list")
	if _, err := aDisallowed.readObjects(context.Background(), provider.NativeRequest{
		Operation: spec.Operation,
		Params:    map[string]any{"subscription_id": "sub-1", "resource_group": "rg", "account": "acct1234", "container": "logs"},
	}, spec); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("expected scope_not_allowed for disallowed storage service, got %v", err)
	}

	// Out-of-region storage account must fail after ARM GET and BEFORE any data-plane blob call.
	authority := httptest.NewTLSServer(nil)
	defer authority.Close()
	authority.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, ".well-known/openid-configuration") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, fmt.Sprintf(`{"authorization_endpoint":%q,"issuer":%q,"token_endpoint":%q}`, authority.URL+"/adfs/v2.0", authority.URL+"/adfs/v2.0", authority.URL+"/adfs/oauth2/v2.0/token"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"tok","token_type":"Bearer","expires_in":3600}`)
	})
	useAzureTestAuthority(t, authority)
	t.Setenv("AZURE_AUTHORITY_HOST", authority.URL+"/")
	t.Setenv("AZURE_TENANT_ID", "adfs")
	t.Setenv("AZURE_CLIENT_ID", "c1")
	t.Setenv("AZURE_CLIENT_SECRET", "s1")

	prev := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = prev })
	blobCalled := false
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "acct1234.blob.core.windows.net" {
			blobCalled = true
		}
		return shared.ProviderTestHTTPResponse(r, `{"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/acct1234","location":"West Europe"}`), nil
	})

	aRegion := newAzureAdapter("azure-eastus", config.Profile{
		Provider:   model.ProviderAzure,
		Credential: config.Credential{Source: "env"},
		Scopes:     config.Scopes{Subscriptions: []string{"sub-1"}},
		Regions:    []string{"eastus"},
	})
	_, err := aRegion.readObjects(context.Background(), provider.NativeRequest{
		Operation: spec.Operation,
		Params:    map[string]any{"subscription_id": "sub-1", "resource_group": "rg", "account": "acct1234", "container": "logs"},
	}, spec)
	if !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("expected scope_not_allowed for out-of-region storage account, got %v", err)
	}
	if blobCalled {
		t.Fatal("data-plane blob endpoint was called for an out-of-region storage account")
	}
}
