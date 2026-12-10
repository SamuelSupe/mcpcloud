package azure

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/engine"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func testAzureStorageAccess(t *testing.T, profile config.Profile) {
	const accountBase = "/subscriptions/sub-a/resourceGroups/rg-a/providers/Microsoft.Storage/storageAccounts/"
	const accountsPath = "/subscriptions/sub-a/providers/Microsoft.Storage/storageAccounts"
	account := func(name, location string, public bool) string {
		return fmt.Sprintf(`{"id":%q,"name":%q,"kind":"StorageV2","location":%q,"properties":{"isHnsEnabled":%t,"allowBlobPublicAccess":%t,"publicNetworkAccess":"Enabled","minimumTlsVersion":"TLS1_2","networkAcls":{"defaultAction":"Deny","ipRules":[{"value":"192.0.2.0/24","action":"Allow"}],"unlisted":"omit"}}}`, accountBase+name, name, location, name == "enabled", public)
	}
	container := func(parent, name, access string) string {
		return fmt.Sprintf(`{"id":%q,"name":%q,"properties":{"publicAccess":%q}}`, accountBase+parent+azureContainersPath+"/"+name, name, access)
	}
	next := func(path string) string { return azureStorageURL(path) + "&$skiptoken=next" }
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	var unsafeLink, omitAccountAccess, openNetwork, perimeterNetwork bool
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Host, ".dfs.core.windows.net") {
			if r.URL.Host != "enabled.dfs.core.windows.net" || r.Method != http.MethodHead || r.URL.Path != "/files/dir" || r.URL.Query().Get("action") != "getAccessControl" || r.Header.Get("Authorization") == "" {
				return nil, fmt.Errorf("unexpected Azure Data Lake ACL request %s", r.URL)
			}
			result := shared.ProviderTestHTTPResponse(r, "")
			result.Header.Set("x-ms-resource-type", "directory")
			result.Header.Set("x-ms-acl", "user::rwx,group::r-x,other::---,default:user::rwx,default:group::r-x,default:other::---")
			return result, nil
		}
		if r.URL.Host != "management.azure.com" {
			return previous.RoundTrip(r)
		}
		if r.Method != http.MethodGet || r.URL.Query().Get("api-version") != azureStorageAPIVersion {
			return nil, fmt.Errorf("unexpected Azure storage request: %s %s", r.Method, r.URL)
		}
		var body string
		switch r.URL.Path {
		case accountsPath:
			if r.URL.Query().Get("$skiptoken") == "" {
				body = fmt.Sprintf(`{"value":[%s,%s],"nextLink":%q}`, account("enabled", "eastasia", true), account("foreign", "westus", true), next(accountsPath))
			} else {
				body = fmt.Sprintf(`{"value":[%s,%s]}`, account("blocked", "eastasia", false), account("denied", "eastasia", true))
			}
		case accountBase + "enabled" + azureContainersPath:
			if r.URL.Query().Get("$skiptoken") == "" {
				link := next(r.URL.Path)
				if unsafeLink {
					link = strings.Replace(link, "sub-a", "different-subscription", 1)
				}
				body = fmt.Sprintf(`{"value":[%s],"nextLink":%q}`, container("enabled", "public", "Blob"), link)
			} else {
				body = fmt.Sprintf(`{"value":[%s]}`, container("enabled", "private", "None"))
			}
		case accountBase + "blocked" + azureContainersPath:
			body = fmt.Sprintf(`{"value":[%s]}`, container("blocked", "blocked", "Container"))
		case accountBase + "denied" + azureContainersPath:
			response := shared.ProviderTestHTTPResponse(r, `{}`)
			response.StatusCode = http.StatusForbidden
			return response, nil
		case accountBase + "enabled":
			body = account("enabled", "eastasia", true)
			if openNetwork {
				body = strings.Replace(body, `"defaultAction":"Deny"`, `"defaultAction":"Allow"`, 1)
			}
			if perimeterNetwork {
				body = strings.Replace(body, `"publicNetworkAccess":"Enabled"`, `"publicNetworkAccess":"SecuredByPerimeter"`, 1)
			}
			if omitAccountAccess {
				body = strings.Replace(body, `"allowBlobPublicAccess":true,`, "", 1)
			}
		case accountBase + "enabled" + azureContainersPath + "/public":
			body = container("enabled", "public", "Blob")
		default:
			return nil, fmt.Errorf("unexpected ARM path %s", r.URL)
		}
		return shared.ProviderTestHTTPResponse(r, body), nil
	})
	profile.Provider, profile.Regions, profile.Services = model.ProviderAzure, []string{"eastasia"}, []string{"microsoft.storage"}
	cfg := config.Default()
	cfg.Profiles = map[string]config.Profile{"azure-prod": profile}
	registry, err := provider.FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	executor := engine.New(registry, cfg.Limits)
	query, err := executor.Parse(`storage_access | sort name asc`)
	if err != nil {
		t.Fatal(err)
	}
	result, err := executor.QueryAll(context.Background(), query)
	if err != nil || result.Status != "partial" || result.Coverage.Incomplete != 1 || result.Stats.Requests != 6 || len(result.Rows) != 3 || len(result.Errors) != 1 ||
		result.Errors[0].Code != "permission_denied" || result.Errors[0].ResourceID != accountBase+"denied" {
		t.Fatalf("expected complete available container evidence and a scoped error: %+v, %v", result, err)
	}
	for i, want := range []struct {
		name             string
		acl, read, block bool
	}{{"blocked", true, false, true}, {"private", false, false, false}, {"public", true, true, false}} {
		row := result.Rows[i]
		attrs := row["attributes"].(map[string]any)
		rules := attrs["network_acls"].(map[string]any)
		if row["name"] != want.name || attrs["acl_anonymous_read"] != want.acl || attrs["anonymous_read"] != want.read || attrs["public_access_blocked"] != want.block ||
			attrs["anonymous_write"] != false || attrs["minimum_tls_version"] != "TLS1_2" || rules["unlisted"] != nil {
			t.Fatalf("wrong Blob access evidence for %s: %+v", want.name, attrs)
		}
	}
	query, err = executor.Parse(`storage_access | where attributes.anonymous_read == true | fields id`)
	if err != nil {
		t.Fatal(err)
	}
	result, err = executor.QueryAll(context.Background(), query)
	if err != nil || len(result.Rows) != 1 || result.Rows[0]["id"] != accountBase+"enabled"+azureContainersPath+"/public" {
		t.Fatalf("anonymous filter conflated ACL grants with account settings: %+v, %v", result, err)
	}
	request := provider.NativeRequest{Operation: "azure.storage.blob_containers.get", Params: map[string]any{
		"subscription_id": "sub-a", "resource_group": "rg-a", "account": "enabled", "container": "public",
	}}
	page, err := executor.NativeRead(context.Background(), "azure-prod", request)
	if err != nil || page.Incomplete != nil || len(page.Rows) != 1 || page.Rows[0]["attributes"].(map[string]any)["anonymous_read"] != true ||
		page.Rows[0]["attributes"].(map[string]any)["unrestricted_public_endpoint_anonymous_read"] != false {
		t.Fatalf("native Blob access did not match DSL: %+v, %v", page, err)
	}
	for _, test := range []struct {
		ip, decision string
		read         any
		perimeter    bool
	}{
		{"192.0.2.6", "allowed", true, false},
		{"198.51.100.6", "denied", false, false},
		{"192.0.2.6", "unknown", nil, true},
	} {
		request.Params["client_public_ipv4"], perimeterNetwork = test.ip, test.perimeter
		page, err := executor.NativeRead(context.Background(), "azure-prod", request)
		if err != nil || len(page.Rows) != 1 {
			t.Fatalf("unexpected source-scoped Blob evidence: %+v, %v", page, err)
		}
		attrs := page.Rows[0]["attributes"].(map[string]any)
		if attrs["source_ipv4_firewall_decision"] != test.decision || attrs["source_ipv4_anonymous_blob_read"] != test.read {
			t.Fatalf("wrong public endpoint verdict for %s: %+v", test.ip, attrs)
		}
	}
	perimeterNetwork = false
	delete(request.Params, "client_public_ipv4")
	openNetwork = true
	page, err = executor.NativeRead(context.Background(), "azure-prod", request)
	if err != nil || len(page.Rows) != 1 || page.Rows[0]["attributes"].(map[string]any)["unrestricted_public_endpoint_anonymous_read"] != true {
		t.Fatalf("public endpoint entitlement and firewall did not combine: %+v, %v", page, err)
	}
	pathRequest := provider.NativeRequest{Operation: provider.AzurePathACLOperation, Params: map[string]any{
		"subscription_id": "sub-a", "resource_group": "rg-a", "account": "enabled", "filesystem": "files", "object_key": "dir",
	}}
	page, err = executor.NativeRead(context.Background(), "azure-prod", pathRequest)
	if err != nil || page.Incomplete != nil || len(page.Rows) != 1 || page.Requests != 2 || page.Rows[0]["kind"] != "directory" {
		t.Fatalf("unexpected Data Lake directory ACL result: %+v %v", page, err)
	}
	acl := page.Rows[0]["attributes"].(map[string]any)
	if len(acl["access_acl"].([]map[string]any)) != 3 || len(acl["default_acl"].([]map[string]any)) != 3 || acl["anonymous_read"] != nil {
		t.Fatalf("POSIX ACLs were conflated or represented as anonymous authorization: %+v", acl)
	}
	omitAccountAccess = true
	page, err = executor.NativeRead(context.Background(), "azure-prod", request)
	if err != nil || page.Incomplete == nil || len(page.Rows) != 1 || page.Rows[0]["attributes"].(map[string]any)["anonymous_read"] != nil {
		t.Fatalf("missing parent settings were reported as a known access verdict: %+v, %v", page, err)
	}
	unsafeLink = true
	result, err = executor.QueryAll(context.Background(), query)
	if err != nil || result.Status != "partial" || len(result.Rows) != 1 || result.Rows[0]["id"] != accountBase+"enabled"+azureContainersPath+"/public" || !slices.ContainsFunc(result.Errors, func(issue model.QueryError) bool {
		return issue.ResourceID == accountBase+"enabled" && issue.Code == "invalid_provider_response"
	}) {
		t.Fatalf("out-of-scope continuation was accepted: %+v, %v", result, err)
	}
}
