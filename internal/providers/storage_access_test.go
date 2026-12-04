package providers

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"mcpcloud/internal/config"
	"mcpcloud/internal/engine"
	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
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
	http.DefaultTransport = providerTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Host, ".dfs.core.windows.net") {
			if r.URL.Host != "enabled.dfs.core.windows.net" || r.Method != http.MethodHead || r.URL.Path != "/files/dir" || r.URL.Query().Get("action") != "getAccessControl" || r.Header.Get("Authorization") == "" {
				return nil, fmt.Errorf("unexpected Azure Data Lake ACL request %s", r.URL)
			}
			result := providerTestHTTPResponse(r, "")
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
			response := providerTestHTTPResponse(r, `{}`)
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
		return providerTestHTTPResponse(r, body), nil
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

func testGCPStorageAccess(t *testing.T, profile config.Profile) {
	const bucketPath = "/storage/v1/b/"
	const uniform = `"uniformBucketLevelAccess":{"enabled":true}`
	const granular = `"uniformBucketLevelAccess":{"enabled":false}`
	bucket := func(name, mode string) string {
		return fmt.Sprintf(`{"name":%q,"location":"US-EAST1","projectNumber":"1234","iamConfiguration":{"publicAccessPrevention":"inherited",%s}}`, name, mode)
	}
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	var parentDenied, blockPublic, foreignProject, omitObjectACL, conditionalViewer bool
	blockPublic = true
	var policyCalls int
	var folderMode, denyMode string
	denyCalls := 0
	http.DefaultTransport = providerTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "oauth2.googleapis.com" {
			return previous.RoundTrip(r)
		}
		if denyMode == "inherited" && r.URL.Host == "cloudresourcemanager.googleapis.com" && strings.HasSuffix(r.URL.Path, ":getIamPolicy") {
			if r.Method != "POST" {
				return nil, fmt.Errorf("wrong IAM policy method")
			}
			switch r.URL.Path {
			case "/v3/organizations/123:getIamPolicy":
				return providerTestHTTPResponse(r, `{"bindings":[{"role":"organizations/123/roles/StorageAudit","members":["allUsers"]}]}`), nil
			}
		}
		if denyMode == "inherited" && r.URL.Host == "iam.googleapis.com" && r.URL.Path == "/v1/organizations/123/roles/StorageAudit" {
			return providerTestHTTPResponse(r, `{"name":"organizations/123/roles/StorageAudit","stage":"GA","includedPermissions":["storage.objects.get"]}`), nil
		}
		if strings.HasSuffix(r.URL.Host, "-cloudresourcemanager.googleapis.com") {
			denyCalls++
			if r.URL.Path != "/v3/effectiveTags" || r.URL.Query().Get("parent") != "//storage.googleapis.com/projects/_/buckets/first-bucket" || r.Header.Get("Authorization") != "Bearer test-token" {
				return nil, fmt.Errorf("wrong effective tag target %s", r.URL)
			}
			if denyMode == "tag-denied" {
				res := providerTestHTTPResponse(r, "")
				res.StatusCode = 403
				return res, nil
			}
			if denyMode == "tag-miss" {
				return providerTestHTTPResponse(r, `{}`), nil
			}
			if r.URL.Query().Get("pageToken") == "" {
				return providerTestHTTPResponse(r, `{"nextPageToken":"tags2"}`), nil
			}
			return providerTestHTTPResponse(r, `{"effectiveTags":[{"tagKey":"tagKeys/111","tagValue":"tagValues/222","namespacedTagKey":"123/env","namespacedTagValue":"123/env/prod"}]}`), nil
		}
		if r.URL.Host == "iam.googleapis.com" || strings.HasSuffix(r.URL.Path, ":getAncestry") {
			denyCalls++
			if r.Header.Get("Authorization") != "Bearer test-token" {
				return nil, fmt.Errorf("missing IAM credentials")
			}
			if r.Method == http.MethodPost && r.URL.Host == "cloudresourcemanager.googleapis.com" && r.URL.Path == "/v1/projects/project-a:getAncestry" {
				folder := ""
				if denyMode == "skipped-folder" {
					folder = `,{"resourceId":{"type":"folder","id":"999"}}`
				}
				return providerTestHTTPResponse(r, `{"ancestor":[{"resourceId":{"type":"project","id":"1234"}}`+folder+`,{"resourceId":{"type":"organization","id":"123"}}]}`), nil
			}
			if r.Method != http.MethodGet || r.URL.Host != "iam.googleapis.com" {
				return nil, fmt.Errorf("unexpected IAM request %s", r.URL)
			}
			project := "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F1234/denypolicies"
			org := "policies/cloudresourcemanager.googleapis.com%2Forganizations%2F123/denypolicies"
			switch r.URL.EscapedPath() {
			case "/v2/" + project:
				if denyMode == "forbidden" {
					res := providerTestHTTPResponse(r, "")
					res.StatusCode = http.StatusForbidden
					return res, nil
				}
				if denyMode == "foreign-policy" {
					return providerTestHTTPResponse(r, fmt.Sprintf(`{"policies":[{"name":%q}]}`, org+"/unrelated")), nil
				}
				return providerTestHTTPResponse(r, `{}`), nil
			case "/v2/" + org:
				if r.URL.Query().Get("pageToken") == "" {
					return providerTestHTTPResponse(r, `{"nextPageToken":"page2"}`), nil
				}
				if r.URL.Query().Get("pageToken") != "page2" {
					return nil, fmt.Errorf("invalid deny policy continuation")
				}
				return providerTestHTTPResponse(r, fmt.Sprintf(`{"policies":[{"name":%q}]}`, org+"/public-read")), nil
			case "/v2/" + org + "/public-read":
				exception := ""
				switch denyMode {
				case "except", "inherited":
					exception = `,"exceptionPermissions":["storage.googleapis.com/objects.get"]`
				case "combined-tags":
					exception = `,"denialCondition":{"expression":"(resource.hasTagKeyId(\"tagKeys/111\") && resource.matchTagId('tagKeys/111', 'tagValues/222')) || resource.hasTagKey('123/missing')"}`
				case "foreign-policy", "forbidden":
					exception = `,"denialCondition":{"expression":"customUnsupportedFunction('123/app')"}`
				case "conditional":
					exception = `,"denialCondition":{"expression":"resource.matchTag('123/env','prod') && customUnsupportedFunction('123/app')"}`
				case "tag-hit", "tag-miss", "tag-denied":
					exception = `,"denialCondition":{"expression":"resource.matchTag('123/env','prod')"}`
				}
				return providerTestHTTPResponse(r, fmt.Sprintf(`{"name":%q,"rules":[{"denyRule":{"deniedPrincipals":["principalSet://goog/public:all"],"deniedPermissions":["storage.googleapis.com/objects.*"]%s}}]}`, org+"/public-read", exception)), nil
			default:
				return nil, fmt.Errorf("unscoped IAM policy request: %s", r.URL)
			}
		}
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer test-token" {
			return nil, fmt.Errorf("unexpected Cloud Storage request: %s %s", r.Method, r.URL)
		}
		denied := func() *http.Response {
			response := providerTestHTTPResponse(r, `{}`)
			response.StatusCode = http.StatusForbidden
			return response
		}
		switch r.URL.Host + r.URL.Path {
		case "orgpolicy.googleapis.com/v2/projects/project-a/policies/storage.publicAccessPrevention:getEffectivePolicy":
			if parentDenied {
				return denied(), nil
			}
			return providerTestHTTPResponse(r, fmt.Sprintf(`{"spec":{"rules":[{"enforce":%t}]}}`, blockPublic)), nil
		case "storage.googleapis.com/storage/v1/b":
			if r.URL.Query().Get("project") != "project-a" || r.URL.Query().Get("projection") != "noAcl" {
				return nil, fmt.Errorf("unscoped GCP bucket list: %s", r.URL)
			}
			if r.URL.Query().Get("pageToken") == "" {
				return providerTestHTTPResponse(r, fmt.Sprintf(`{"items":[%s,%s],"nextPageToken":"next"}`, bucket("first-bucket", granular), bucket("denied-bucket", uniform))), nil
			}
			return providerTestHTTPResponse(r, fmt.Sprintf(`{"items":[%s]}`, bucket("last-bucket", uniform))), nil
		case "storage.googleapis.com" + bucketPath + "first-bucket/o/prefix/file.txt/acl":
			if !strings.Contains(r.URL.EscapedPath(), "prefix%2Ffile.txt") {
				return nil, fmt.Errorf("GCP ACL read did not encode the object name as one path segment")
			}
			if omitObjectACL {
				return providerTestHTTPResponse(r, `{}`), nil
			}
			return providerTestHTTPResponse(r, `{"items":[{"entity":"allUsers","role":"READER"},{"entity":"user:private@example.invalid","role":"OWNER"}]}`), nil
		case "storage.googleapis.com" + bucketPath + "last-bucket":
			return providerTestHTTPResponse(r, bucket("last-bucket", uniform)), nil
		case "storage.googleapis.com" + bucketPath + "first-bucket/acl":
			return providerTestHTTPResponse(r, `{"items":[{"entity":"allUsers","role":"WRITER"}]}`), nil
		case "storage.googleapis.com" + bucketPath + "first-bucket/iam":
			policyCalls++
			if r.URL.Query().Get("optionsRequestedPolicyVersion") != "3" {
				return nil, fmt.Errorf("policy version was not requested: %s", r.URL)
			}
			return providerTestHTTPResponse(r, `{"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers","user:private@example.invalid"]},{"role":"roles/storage.objectCreator","members":["allAuthenticatedUsers"],"condition":{"expression":"fixture"}}]}`), nil
		case "storage.googleapis.com" + bucketPath + "denied-bucket/iam":
			return denied(), nil
		case "storage.googleapis.com" + bucketPath + "last-bucket/managedFolders/prefix//iam":
			if folderMode == "denied" {
				return denied(), nil
			}
			res := providerTestHTTPResponse(r, `{}`)
			res.StatusCode = http.StatusNotFound
			return res, nil
		case "storage.googleapis.com" + bucketPath + "last-bucket/managedFolders/prefix/nested #1//iam":
			if !strings.HasSuffix(r.URL.EscapedPath(), "/prefix%2Fnested%20%231%2F/iam") || r.URL.Query().Get("optionsRequestedPolicyVersion") != "3" {
				return nil, fmt.Errorf("incorrectly encoded managed folder: %s", r.URL)
			}
			id := "projects/_/buckets/last-bucket/managedFolders/prefix/nested #1/"
			if folderMode == "mismatch" {
				id += "other/"
			}
			return providerTestHTTPResponse(r, fmt.Sprintf(`{"resourceId":%q,"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}`, id)), nil
		case "storage.googleapis.com" + bucketPath + "last-bucket/iam":
			if conditionalViewer {
				return providerTestHTTPResponse(r, `{"version":3,"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"],"condition":{"title":"limited","expression":"unused"}}]}`), nil
			}
			if r.URL.Query().Get("optionsRequestedPolicyVersion") == "3" && !blockPublic {
				return providerTestHTTPResponse(r, `{"version":3,"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}`), nil
			}
			return providerTestHTTPResponse(r, `{"version":1,"etag":"test"}`), nil
		case "storage.googleapis.com" + bucketPath + "first-bucket":
			body := bucket("first-bucket", granular)
			if foreignProject {
				body = strings.Replace(body, "1234", "9999", 1)
			}
			return providerTestHTTPResponse(r, strings.TrimSuffix(body, "}")+`,"acl":[{"entity":"allUsers","role":"WRITER"}]}`), nil
		case "cloudresourcemanager.googleapis.com/v1/projects/project-a":
			return providerTestHTTPResponse(r, `{"projectNumber":"1234"}`), nil
		}
		return nil, fmt.Errorf("unexpected GCP storage path %s", r.URL)
	})
	profile.Provider, profile.Regions, profile.Services = model.ProviderGCP, []string{"us-east1"}, []string{"storage"}
	profile.Scopes.Organizations = []string{"123"}
	cfg := config.Default()
	cfg.Profiles = map[string]config.Profile{"gcp-prod": profile}
	registry, err := provider.FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	exec := engine.New(registry, cfg.Limits)
	query, err := exec.Parse(`storage_access | sort name asc`)
	if err != nil {
		t.Fatal(err)
	}
	result, err := exec.QueryAll(context.Background(), query)
	if err != nil || result.Status != "partial" || result.Coverage.Planned != 1 || result.Stats.Requests != 7 || len(result.Rows) != 3 ||
		len(result.Errors) != 1 || result.Errors[0].Code != "permission_denied" || result.Errors[0].ResourceID != "//storage.googleapis.com/denied-bucket" {
		t.Fatalf("expected bucket rows and scoped policy denial: %+v, %v", result, err)
	}
	attrs := result.Rows[1]["attributes"].(map[string]any)
	if attrs["anonymous_read"] != false || attrs["anonymous_write"] != false || attrs["acl_anonymous_list"] != true || attrs["acl_anonymous_write"] != true ||
		attrs["policy_grants_anonymous"] != true || attrs["policy_grants_authenticated_public"] != true ||
		attrs["policy_conditional_public"] != true || !slices.Equal(attrs["policy_anonymous_roles"].([]string), []string{"roles/storage.objectViewer"}) ||
		!slices.Equal(attrs["policy_authenticated_public_roles"].([]string), []string{"roles/storage.objectCreator"}) {
		t.Fatalf("inherited policy and direct grants were conflated: %+v", attrs)
	}
	blockPublic = false
	limited := cfg.Limits
	limited.MaxProviderRequests = 2
	result, err = engine.New(registry, limited).QueryAll(context.Background(), query)
	if err != nil || result.Status != "partial" || !result.Stats.Truncated || result.Stats.Requests != 2 || len(result.Errors) != 1 || result.Errors[0].Code != "query_budget_exceeded" {
		t.Fatalf("request limit looked like complete bucket coverage: %+v, %v", result, err)
	}
	result, err = exec.QueryAll(context.Background(), query)
	if err != nil || len(result.Rows) != 3 {
		t.Fatalf("unexpected unblocked result: %+v %v", result, err)
	}
	attrs = result.Rows[1]["attributes"].(map[string]any)
	if attrs["public_access_blocked"] != false || attrs["anonymous_read"] != nil || attrs["anonymous_write"] != nil {
		t.Fatalf("an unblocked bucket was given an effective access verdict: %+v", attrs)
	}
	parentDenied = true
	result, err = exec.QueryAll(context.Background(), query)
	if err != nil || len(result.Rows) != 3 || len(result.Errors) != 2 || result.Status != "partial" {
		t.Fatalf("expected both bucket IAM and project policy errors: %+v %v", result, err)
	}
	attrs = result.Rows[1]["attributes"].(map[string]any)
	if attrs["public_access_blocked"] != nil || attrs["evidence"].(map[string]any)["parent_public_access_prevention"] != "permission_denied" {
		t.Fatalf("missing parent permission was rendered as unblocked: %+v", attrs)
	}
	request := provider.NativeRequest{Operation: provider.GCPBucketAccessOperation, Params: map[string]any{"project_id": "project-a", "bucket": "first-bucket"}}
	page, err := exec.NativeRead(context.Background(), "gcp-prod", request)
	if err != nil || len(page.Rows) != 1 || page.Requests != 3 || page.Incomplete != nil ||
		page.Rows[0]["attributes"].(map[string]any)["acl_anonymous_write"] != true {
		t.Fatalf("scoped native read lost direct bucket evidence: %+v, %v", page, err)
	}
	object := provider.NativeRequest{Operation: provider.GCPObjectACLOperation, Params: map[string]any{"project_id": "project-a", "bucket": "first-bucket", "object_key": "prefix/file.txt"}}
	page, err = exec.NativeRead(context.Background(), "gcp-prod", object)
	if err != nil || len(page.Rows) != 1 || page.Requests != 3 || page.Rows[0]["attributes"].(map[string]any)["acl_anonymous_read"] != true {
		t.Fatalf("unexpected object ACL evidence: %+v, %v", page, err)
	}
	omitObjectACL = true
	page, err = exec.NativeRead(context.Background(), "gcp-prod", object)
	if err != nil || len(page.Rows) != 1 || page.Incomplete == nil || page.Rows[0]["attributes"].(map[string]any)["acl_anonymous_read"] != nil {
		t.Fatalf("missing object ACL evidence was reported as an explicit deny: %+v, %v", page, err)
	}
	object.Params["bucket"] = "last-bucket"
	page, err = exec.NativeRead(context.Background(), "gcp-prod", object)
	if err != nil || len(page.Rows) != 1 || page.Requests != 2 || page.Rows[0]["attributes"].(map[string]any)["evidence"].(map[string]any)["object_acl"] != "not_applicable" {
		t.Fatalf("uniform bucket made an object ACL request: %+v, %v", page, err)
	}
	object.Params["access_check"] = "anonymous_read"
	parentDenied, omitObjectACL = false, false
	for _, tc := range []struct {
		bucket                     string
		block, conditional, denied bool
		grant, verdict             any
	}{
		{"first-bucket", true, false, false, nil, false},
		{"first-bucket", false, false, false, true, nil},
		{"last-bucket", false, false, false, true, nil},
		{"last-bucket", false, true, false, nil, nil},
		{"first-bucket", false, false, true, nil, nil},
	} {
		object.Params["bucket"] = tc.bucket
		blockPublic, conditionalViewer, parentDenied = tc.block, tc.conditional, tc.denied
		page, err = exec.NativeRead(context.Background(), "gcp-prod", object)
		if err != nil || len(page.Rows) != 1 || (tc.denied && (page.Incomplete == nil || page.Incomplete.Code != "permission_denied")) || (!tc.denied && page.Incomplete != nil) {
			t.Fatalf("GCS access check %+v: %+v %v", tc, page, err)
		}
		at := page.Rows[0]["attributes"].(map[string]any)
		if at["bucket_configuration_allows_anonymous_read"] != tc.grant || at["anonymous_read"] != tc.verdict || tc.block && (at["anonymous_read_denial_reason"] != "public_access_prevention" || at["acl_anonymous_read"] != true) {
			t.Fatalf("GCS object grant or prevention lost its scope: %+v %+v", tc, at)
		}
	}
	blockPublic, conditionalViewer, parentDenied = false, true, false
	object.Params["bucket"], object.Params["object_key"] = "last-bucket", "prefix/nested #1/object"
	for _, tc := range []struct {
		mode, code string
		grant      any
	}{
		{"missing-parent", "", true}, {"denied", "permission_denied", true}, {"mismatch", "invalid_provider_response", nil},
	} {
		folderMode = tc.mode
		page, err = exec.NativeRead(context.Background(), "gcp-prod", object)
		if err != nil || len(page.Rows) != 1 || page.Requests != 6 || (tc.code == "") != (page.Incomplete == nil) || tc.code != "" && page.Incomplete.Code != tc.code {
			t.Fatalf("managed folder %s: %+v %v", tc.mode, page, err)
		}
		attrs := page.Rows[0]["attributes"].(map[string]any)
		if attrs["managed_folder_configuration_allows_anonymous_read"] != tc.grant || attrs["bucket_configuration_allows_anonymous_read"] != nil || attrs["anonymous_read"] != nil {
			t.Fatalf("incorrect managed folder attribution: %+v", attrs)
		}
	}
	object.RequestBudget = 5
	budgetAdapter := &gcpAdapter{name: "gcp-prod", profile: profile}
	page, err = budgetAdapter.NativeRead(context.Background(), object)
	if err != nil || page.Incomplete == nil || page.Incomplete.Code != "query_budget_exceeded" || page.Requests != 5 || len(page.Rows) != 1 {
		t.Fatalf("folder scan exceeded budget or discarded object: %+v %v", page, err)
	}
	object.RequestBudget = 0
	object.Params["bucket"], object.Params["object_key"], object.Params["access_check"] = "first-bucket", "prefix/file.txt", "anonymous_read_with_deny"
	for _, tc := range []struct {
		mode, code, evidence string
		block                bool
		verdict              any
		calls                int
	}{
		{"deny", "", "collected", false, false, 5}, {"conditional", "", "insufficient_information", false, nil, 7}, {"combined-tags", "", "collected", false, false, 7},
		{"tag-hit", "", "collected", false, false, 7}, {"tag-miss", "", "collected", false, nil, 6}, {"tag-denied", "permission_denied", "permission_denied", false, nil, 6},
		{"except", "", "collected", false, nil, 5}, {"forbidden", "permission_denied", "permission_denied", false, nil, 5},
		{"foreign-policy", "invalid_provider_response", "unavailable", false, nil, 5}, {"skipped-folder", "scope_not_allowed", "collected", false, false, 5},
		{"blocked", "", "", true, false, 0},
	} {
		denyMode, blockPublic, denyCalls = tc.mode, tc.block, 0
		page, err = exec.NativeRead(context.Background(), "gcp-prod", object)
		if err != nil || len(page.Rows) != 1 || denyCalls != tc.calls || (tc.code == "") != (page.Incomplete == nil) || tc.code != "" && page.Incomplete.Code != tc.code {
			t.Fatalf("IAM deny %s: %+v %v; calls %d", tc.mode, page, err, denyCalls)
		}
		at := page.Rows[0]["attributes"].(map[string]any)
		state := at["evidence"].(map[string]any)
		if at["anonymous_read"] != tc.verdict || !tc.block && (at["acl_anonymous_read"] != true || state["iam_deny"] != tc.evidence) || !tc.block && tc.verdict == false && (at["iam_deny_scope"] != "organizations" || at["anonymous_read_denial_reason"] != "iam_deny") {
			t.Fatalf("IAM deny lost evidence or produced an unconditional verdict: %+v", at)
		}
	}
	denyMode, blockPublic = "inherited", false
	object.Params["access_check"] = "anonymous_read_with_hierarchy"
	page, err = exec.NativeRead(context.Background(), "gcp-prod", object)
	if err != nil || len(page.Rows) != 1 || page.Incomplete != nil {
		t.Fatalf("inherited grants: %+v %v", page, err)
	}
	inherited := page.Rows[0]["attributes"].(map[string]any)
	if inherited["evidence"].(map[string]any)["project_iam_public_binding"] != "not_applicable" || inherited["inherited_iam_allows_anonymous_read"] != true || inherited["inherited_iam_allow_scope"] != "organizations/123" || inherited["anonymous_read"] != nil {
		t.Fatalf("inherited role did not stay separate from effective access: %+v", inherited)
	}
	foreignProject = true
	before := policyCalls
	if _, err := exec.NativeRead(context.Background(), "gcp-prod", request); !hasProviderErrorCode(err, "scope_not_allowed") || policyCalls != before {
		t.Fatalf("native read accepted a foreign bucket or read IAM outside the project: %v", err)
	}
}

func TestOSSStorageAccessReadsOwnedBucketsAcrossRegions(t *testing.T) {
	const account = "123456789012"
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_ID", "test-oss-id")
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "test-oss-secret")
	t.Setenv("ALIBABA_CLOUD_SECURITY_TOKEN", "test-session-token")
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	var foreignOwner, accountBlocked bool
	bucketBlocked, bucketACL := true, "public-read-write"
	var bucketPolicy string
	var policyStatus int
	var bucketReads int
	block := func(value bool) string {
		return fmt.Sprintf(`<PublicAccessBlockConfiguration><BlockPublicAccess>%t</BlockPublicAccess></PublicAccessBlockConfiguration>`, value)
	}
	http.DefaultTransport = providerTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || !strings.HasPrefix(r.Header.Get("Authorization"), "OSS4-HMAC-SHA256 ") || r.Header.Get("x-oss-security-token") != "test-session-token" {
			return nil, fmt.Errorf("OSS access request was unsigned or not a read: %s %s", r.Method, r.URL)
		}
		query := r.URL.Query()
		if r.URL.Host == "oss-cn-hangzhou.aliyuncs.com" {
			if query.Has("publicAccessBlock") {
				return providerTestHTTPResponse(r, block(accountBlocked)), nil
			}
			owner := account
			if foreignOwner {
				owner = "222222222222"
			}
			prefix, marker := query.Get("prefix"), query.Get("marker")
			suffix := ""
			bucket := func(name, region string) string {
				return fmt.Sprintf(`<Bucket><Name>%s</Name><Location>oss-%s</Location><Region>%s</Region></Bucket>`, name, region, region)
			}
			var buckets string
			switch {
			case prefix == "bucket-blocked":
				buckets = bucket("bucket-blocked", "cn-hangzhou")
			case marker == "":
				buckets = bucket("bucket-blocked", "cn-hangzhou") + bucket("bucket-foreign-region", "cn-beijing")
				suffix = "<IsTruncated>true</IsTruncated><NextMarker>next</NextMarker>"
			case marker == "next":
				buckets = bucket("bucket-open", "cn-shanghai") + bucket("bucket-denied", "cn-hangzhou")
			default:
				return nil, fmt.Errorf("unexpected OSS marker %q", marker)
			}
			return providerTestHTTPResponse(r, fmt.Sprintf(`<ListAllMyBucketsResult><Owner><ID>%s</ID></Owner><Buckets>%s</Buckets>%s</ListAllMyBucketsResult>`, owner, buckets, suffix)), nil
		}
		if r.URL.Host != "bucket-open.oss-cn-shanghai.aliyuncs.com" && r.URL.Host != "bucket-blocked.oss-cn-hangzhou.aliyuncs.com" && r.URL.Host != "bucket-denied.oss-cn-hangzhou.aliyuncs.com" {
			return nil, fmt.Errorf("out-of-scope OSS bucket endpoint %q", r.URL.Host)
		}
		bucketReads++
		switch {
		case query.Has("acl") && r.URL.Path == "/folder/protected.txt":
			return providerTestHTTPResponse(r, fmt.Sprintf(`<AccessControlPolicy><Owner><ID>%s</ID></Owner><AccessControlList><Grant>default</Grant></AccessControlList></AccessControlPolicy>`, account)), nil
		case query.Has("acl") && r.URL.Path == "/":
			return providerTestHTTPResponse(r, fmt.Sprintf(`<AccessControlPolicy><Owner><ID>%s</ID><DisplayName>private-owner</DisplayName></Owner><AccessControlList><Grant>%s</Grant></AccessControlList></AccessControlPolicy>`, account, bucketACL)), nil
		case query.Has("publicAccessBlock"):
			return providerTestHTTPResponse(r, block(bucketBlocked && strings.HasPrefix(r.URL.Host, "bucket-blocked."))), nil
		case query.Has("policy") && r.URL.Path == "/" && r.URL.Host == "bucket-blocked.oss-cn-hangzhou.aliyuncs.com":
			body := bucketPolicy
			if policyStatus == http.StatusForbidden {
				body = `<Error><Code>AccessDenied</Code><Message>private-policy</Message></Error>`
			} else if policyStatus == http.StatusNotFound {
				body = `<Error><Code>NoSuchBucketPolicy</Code></Error>`
			}
			response := providerTestHTTPResponse(r, body)
			response.StatusCode = policyStatus
			return response, nil
		case query.Has("policyStatus"):
			if strings.HasPrefix(r.URL.Host, "bucket-denied.") {
				response := providerTestHTTPResponse(r, `<Error><Code>AccessDenied</Code><Message>private-policy</Message></Error>`)
				response.StatusCode = http.StatusForbidden
				return response, nil
			}
			return providerTestHTTPResponse(r, `<PolicyStatus><IsPublic>true</IsPublic></PolicyStatus>`), nil
		}
		return nil, fmt.Errorf("unexpected OSS subresource %s", r.URL)
	})
	cfg := config.Default()
	cfg.Profiles = map[string]config.Profile{"oss": {
		Provider: model.ProviderAlibaba, Credential: config.Credential{Source: "env"},
		Scopes: config.Scopes{Accounts: []string{account}}, Regions: []string{"cn-hangzhou", "cn-shanghai"}, Services: []string{"oss"},
	}}
	registry, err := provider.FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	exec := engine.New(registry, cfg.Limits)
	query, err := exec.Parse(`storage_access | scope profile in ("oss") | sort name asc`)
	if err != nil {
		t.Fatal(err)
	}
	result, err := exec.QueryAll(context.Background(), query)
	if err != nil || result.Status != "partial" || result.Coverage.Planned != 1 || result.Stats.Requests != 12 || len(result.Rows) != 3 ||
		len(result.Errors) != 1 || result.Errors[0].Code != "permission_denied" || result.Errors[0].ResourceID != "bucket-denied" {
		t.Fatalf("unexpected paginated OSS scan: %+v, %v", result, err)
	}
	blocked, open := result.Rows[0]["attributes"].(map[string]any), result.Rows[2]["attributes"].(map[string]any)
	if blocked["acl_anonymous_write"] != true || blocked["policy_is_public"] != true || blocked["anonymous_write"] != false ||
		open["public_access_blocked"] != false || open["acl_anonymous_read"] != true || open["anonymous_read"] != nil {
		t.Fatalf("OSS did not distinguish direct grants and effective blocking: blocked=%+v open=%+v", blocked, open)
	}
	accountBlocked = true
	result, err = exec.QueryAll(context.Background(), query)
	if err != nil || len(result.Rows) != 3 || result.Rows[2]["attributes"].(map[string]any)["anonymous_read"] != false {
		t.Fatalf("account public access block did not apply to the bucket: %+v, %v", result, err)
	}
	request := provider.NativeRequest{Operation: provider.AlibabaBucketAccessOperation, Region: "cn-hangzhou", Params: map[string]any{"bucket_name": "bucket-blocked"}}
	page, err := exec.NativeRead(context.Background(), "oss", request)
	if err != nil || page.Incomplete != nil || len(page.Rows) != 1 || page.Requests != 5 || page.Rows[0]["attributes"].(map[string]any)["anonymous_read"] != false {
		t.Fatalf("native OSS access did not verify the expected bucket: %+v, %v", page, err)
	}
	object := provider.NativeRequest{Operation: provider.AlibabaObjectACLOperation, Region: "cn-hangzhou", Params: map[string]any{"bucket_name": "bucket-blocked", "object_key": "folder/protected.txt"}}
	page, err = exec.NativeRead(context.Background(), "oss", object)
	if err != nil || page.Incomplete != nil || len(page.Rows) != 1 || page.Requests != 3 {
		t.Fatalf("could not resolve the inherited OSS object ACL: %+v, %v", page, err)
	}
	objectAttrs := page.Rows[0]["attributes"].(map[string]any)
	if objectAttrs["object_acl"] != "default" || objectAttrs["acl_source"] != "bucket" || objectAttrs["acl_anonymous_read"] != true || objectAttrs["anonymous_read"] != nil {
		t.Fatalf("unexpected OSS object ACL evidence: %+v", objectAttrs)
	}

	statement := func(effect, condition string) string {
		return fmt.Sprintf(`{"Effect":%q,"Principal":[],"Action":"oss:GetObject","Resource":"acs:oss:*:%s:bucket-blocked/folder/*","Condition":%s}`, effect, account, condition)
	}
	policy := func(statements ...string) string {
		return `{"Version":"1","Statement":[` + strings.Join(statements, ",") + `]}`
	}
	ipAllow := statement("Allow", `{"IpAddress":{"acs:SourceIp":["192.0.2.0/24"]},"Bool":{"acs:SecureTransport":"true"},"StringNotLike":{"acs:SourceVpc":"vpc-*"}}`)
	vpcDeny := statement("Deny", `{"StringEquals":{"acs:SourceVpc":"vpc-internal"}}`)
	anyAllow := statement("Allow", `{}`)
	timeDeny := statement("Deny", `{"DateLessThan":{"acs:CurrentTime":"private-condition"}}`)
	for _, test := range []struct {
		name, policy, ip, transport, source, acl, decision, denial, code string
		bucketBlock, accountBlock, localAllow                            bool
		status, budget                                                   int
	}{
		{name: "source conditions allow", policy: policy(ipAllow), transport: "https", source: "public", acl: "private", decision: "allows", localAllow: true},
		{name: "outside CIDR", policy: policy(ipAllow), ip: "198.51.100.11", transport: "https", source: "public", acl: "private", decision: "no_match", denial: "no_applicable_policy_or_acl_grant"},
		{name: "plaintext", policy: policy(ipAllow), transport: "http", source: "public", acl: "private", decision: "no_match", denial: "no_applicable_policy_or_acl_grant"},
		{name: "explicit VPC deny", policy: policy(anyAllow, vpcDeny), transport: "https", source: "vpc-internal", decision: "explicit_deny", denial: "bucket_policy_explicit_deny"},
		{name: "missing VPC context", policy: policy(anyAllow, vpcDeny), transport: "https", decision: "unknown"},
		{name: "bucket block", policy: policy(anyAllow), transport: "https", source: "public", decision: "allows", bucketBlock: true, denial: "bucket_public_access_block"},
		{name: "account block", policy: policy(anyAllow), transport: "https", source: "public", decision: "allows", accountBlock: true, denial: "account_public_access_block"},
		{name: "restricted policy with block", policy: policy(ipAllow), transport: "https", source: "public", decision: "allows", accountBlock: true},
		{name: "unsupported condition", policy: policy(anyAllow, timeDeny), transport: "https", source: "public", decision: "unknown"},
		{name: "permission denied", transport: "https", source: "public", status: http.StatusForbidden, decision: "unknown", code: "permission_denied"},
		{name: "policy absent", transport: "https", source: "public", status: http.StatusNotFound, decision: "no_match", localAllow: true},
		{name: "budget excludes block reads", policy: policy(anyAllow), transport: "https", source: "public", budget: 4, decision: "allows", code: "query_budget_exceeded"},
	} {
		t.Run(test.name, func(t *testing.T) {
			bucketPolicy, policyStatus = test.policy, test.status
			if policyStatus == 0 {
				policyStatus = http.StatusOK
			}
			bucketBlocked, accountBlocked = test.bucketBlock, test.accountBlock
			bucketACL = test.acl
			if bucketACL == "" {
				bucketACL = "public-read"
			}
			params := map[string]any{"bucket_name": "bucket-blocked", "object_key": "folder/protected.txt", "client_ip": "192.0.2.10", "transport": test.transport}
			if test.ip != "" {
				params["client_ip"] = test.ip
			}
			if test.source != "" {
				params["source_vpc"] = test.source
			}
			native := object
			native.Params = params
			limits, wantRequests := cfg.Limits, 6
			if test.budget != 0 {
				limits.MaxProviderRequests, wantRequests = test.budget, test.budget
			}
			page, err := engine.New(registry, limits).NativeRead(context.Background(), "oss", native)
			if err != nil || len(page.Rows) != 1 || page.Requests != wantRequests || (test.code == "") != (page.Incomplete == nil) ||
				(test.code != "" && !hasProviderErrorCode(page.Incomplete, test.code)) {
				t.Fatalf("unexpected OSS object analysis page: %+v, %v", page, err)
			}
			attrs := page.Rows[0]["attributes"].(map[string]any)
			evidence := attrs["evidence"].(map[string]any)
			if evidence["resource_directory_control_policy"] != "not_applicable" || attrs["policy_decision"] != test.decision || attrs["acl_source"] != "bucket" ||
				(attrs["bucket_configuration_allows_anonymous_read"] == true) != test.localAllow {
				t.Fatalf("unexpected OSS object analysis: %+v", attrs)
			}
			if test.denial != "" {
				if attrs["anonymous_read"] != false || attrs["anonymous_read_denial_reason"] != test.denial || evidence["effective_access"] != "collected" {
					t.Fatalf("missing OSS denial evidence: %+v", attrs)
				}
			} else if attrs["anonymous_read"] != nil || evidence["effective_access"] != "not_collected" {
				t.Fatalf("OSS analysis emitted an unsupported effective decision: %+v", attrs)
			}
			if test.status == http.StatusForbidden && (evidence["policy"] != "permission_denied" || evidence["account_public_access_block"] != "collected") ||
				test.budget != 0 && (evidence["policy"] != "collected" || evidence["public_access_block"] != "not_collected") {
				t.Fatalf("OSS analysis missed partial collection evidence: %+v", attrs)
			}
		})
	}
	invalid := object
	invalid.Params = map[string]any{"bucket_name": "bucket-blocked", "object_key": "folder/protected.txt", "client_ip": "192.0.2.10"}
	before := bucketReads
	if _, err := exec.NativeRead(context.Background(), "oss", invalid); !hasProviderErrorCode(err, "invalid_parameter") || bucketReads != before {
		t.Fatalf("incomplete anonymous request context was accepted: %v", err)
	}
	foreignOwner = true
	before = bucketReads
	if _, err = exec.NativeRead(context.Background(), "oss", request); !hasProviderErrorCode(err, "scope_not_allowed") || bucketReads != before {
		t.Fatalf("OSS native verification accessed a bucket outside the configured owner: %v", err)
	}
	if _, err = exec.NativeRead(context.Background(), "oss", object); !hasProviderErrorCode(err, "scope_not_allowed") || bucketReads != before {
		t.Fatalf("OSS object verification accessed a bucket outside the configured owner: %v", err)
	}
}
