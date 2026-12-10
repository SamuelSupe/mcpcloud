package gcp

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
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "oauth2.googleapis.com" {
			return previous.RoundTrip(r)
		}
		if denyMode == "inherited" && r.URL.Host == "cloudresourcemanager.googleapis.com" && strings.HasSuffix(r.URL.Path, ":getIamPolicy") {
			if r.Method != "POST" {
				return nil, fmt.Errorf("wrong IAM policy method")
			}
			switch r.URL.Path {
			case "/v3/organizations/123:getIamPolicy":
				return shared.ProviderTestHTTPResponse(r, `{"bindings":[{"role":"organizations/123/roles/StorageAudit","members":["allUsers"]}]}`), nil
			}
		}
		if denyMode == "inherited" && r.URL.Host == "iam.googleapis.com" && r.URL.Path == "/v1/organizations/123/roles/StorageAudit" {
			return shared.ProviderTestHTTPResponse(r, `{"name":"organizations/123/roles/StorageAudit","stage":"GA","includedPermissions":["storage.objects.get"]}`), nil
		}
		if strings.HasSuffix(r.URL.Host, "-cloudresourcemanager.googleapis.com") {
			denyCalls++
			if r.URL.Path != "/v3/effectiveTags" || r.URL.Query().Get("parent") != "//storage.googleapis.com/projects/_/buckets/first-bucket" || r.Header.Get("Authorization") != "Bearer test-token" {
				return nil, fmt.Errorf("wrong effective tag target %s", r.URL)
			}
			if denyMode == "tag-denied" {
				res := shared.ProviderTestHTTPResponse(r, "")
				res.StatusCode = 403
				return res, nil
			}
			if denyMode == "tag-miss" {
				return shared.ProviderTestHTTPResponse(r, `{}`), nil
			}
			if r.URL.Query().Get("pageToken") == "" {
				return shared.ProviderTestHTTPResponse(r, `{"nextPageToken":"tags2"}`), nil
			}
			return shared.ProviderTestHTTPResponse(r, `{"effectiveTags":[{"tagKey":"tagKeys/111","tagValue":"tagValues/222","namespacedTagKey":"123/env","namespacedTagValue":"123/env/prod"}]}`), nil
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
				return shared.ProviderTestHTTPResponse(r, `{"ancestor":[{"resourceId":{"type":"project","id":"1234"}}`+folder+`,{"resourceId":{"type":"organization","id":"123"}}]}`), nil
			}
			if r.Method != http.MethodGet || r.URL.Host != "iam.googleapis.com" {
				return nil, fmt.Errorf("unexpected IAM request %s", r.URL)
			}
			project := "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F1234/denypolicies"
			org := "policies/cloudresourcemanager.googleapis.com%2Forganizations%2F123/denypolicies"
			switch r.URL.EscapedPath() {
			case "/v2/" + project:
				if denyMode == "forbidden" {
					res := shared.ProviderTestHTTPResponse(r, "")
					res.StatusCode = http.StatusForbidden
					return res, nil
				}
				if denyMode == "foreign-policy" {
					return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"policies":[{"name":%q}]}`, org+"/unrelated")), nil
				}
				return shared.ProviderTestHTTPResponse(r, `{}`), nil
			case "/v2/" + org:
				if r.URL.Query().Get("pageToken") == "" {
					return shared.ProviderTestHTTPResponse(r, `{"nextPageToken":"page2"}`), nil
				}
				if r.URL.Query().Get("pageToken") != "page2" {
					return nil, fmt.Errorf("invalid deny policy continuation")
				}
				return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"policies":[{"name":%q}]}`, org+"/public-read")), nil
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
				return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"name":%q,"rules":[{"denyRule":{"deniedPrincipals":["principalSet://goog/public:all"],"deniedPermissions":["storage.googleapis.com/objects.*"]%s}}]}`, org+"/public-read", exception)), nil
			default:
				return nil, fmt.Errorf("unscoped IAM policy request: %s", r.URL)
			}
		}
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer test-token" {
			return nil, fmt.Errorf("unexpected Cloud Storage request: %s %s", r.Method, r.URL)
		}
		denied := func() *http.Response {
			response := shared.ProviderTestHTTPResponse(r, `{}`)
			response.StatusCode = http.StatusForbidden
			return response
		}
		switch r.URL.Host + r.URL.Path {
		case "orgpolicy.googleapis.com/v2/projects/project-a/policies/storage.publicAccessPrevention:getEffectivePolicy":
			if parentDenied {
				return denied(), nil
			}
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"spec":{"rules":[{"enforce":%t}]}}`, blockPublic)), nil
		case "storage.googleapis.com/storage/v1/b":
			if r.URL.Query().Get("project") != "project-a" || r.URL.Query().Get("projection") != "noAcl" {
				return nil, fmt.Errorf("unscoped GCP bucket list: %s", r.URL)
			}
			if r.URL.Query().Get("pageToken") == "" {
				return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"items":[%s,%s],"nextPageToken":"next"}`, bucket("first-bucket", granular), bucket("denied-bucket", uniform))), nil
			}
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"items":[%s]}`, bucket("last-bucket", uniform))), nil
		case "storage.googleapis.com" + bucketPath + "first-bucket/o/prefix/file.txt/acl":
			if !strings.Contains(r.URL.EscapedPath(), "prefix%2Ffile.txt") {
				return nil, fmt.Errorf("GCP ACL read did not encode the object name as one path segment")
			}
			if omitObjectACL {
				return shared.ProviderTestHTTPResponse(r, `{}`), nil
			}
			return shared.ProviderTestHTTPResponse(r, `{"items":[{"entity":"allUsers","role":"READER"},{"entity":"user:private@example.invalid","role":"OWNER"}]}`), nil
		case "storage.googleapis.com" + bucketPath + "last-bucket":
			return shared.ProviderTestHTTPResponse(r, bucket("last-bucket", uniform)), nil
		case "storage.googleapis.com" + bucketPath + "first-bucket/acl":
			return shared.ProviderTestHTTPResponse(r, `{"items":[{"entity":"allUsers","role":"WRITER"}]}`), nil
		case "storage.googleapis.com" + bucketPath + "first-bucket/iam":
			policyCalls++
			if r.URL.Query().Get("optionsRequestedPolicyVersion") != "3" {
				return nil, fmt.Errorf("policy version was not requested: %s", r.URL)
			}
			return shared.ProviderTestHTTPResponse(r, `{"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers","user:private@example.invalid"]},{"role":"roles/storage.objectCreator","members":["allAuthenticatedUsers"],"condition":{"expression":"fixture"}}]}`), nil
		case "storage.googleapis.com" + bucketPath + "denied-bucket/iam":
			return denied(), nil
		case "storage.googleapis.com" + bucketPath + "last-bucket/managedFolders/prefix//iam":
			if folderMode == "denied" {
				return denied(), nil
			}
			res := shared.ProviderTestHTTPResponse(r, `{}`)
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
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"resourceId":%q,"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}`, id)), nil
		case "storage.googleapis.com" + bucketPath + "last-bucket/iam":
			if conditionalViewer {
				return shared.ProviderTestHTTPResponse(r, `{"version":3,"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"],"condition":{"title":"limited","expression":"unused"}}]}`), nil
			}
			if r.URL.Query().Get("optionsRequestedPolicyVersion") == "3" && !blockPublic {
				return shared.ProviderTestHTTPResponse(r, `{"version":3,"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}`), nil
			}
			return shared.ProviderTestHTTPResponse(r, `{"version":1,"etag":"test"}`), nil
		case "storage.googleapis.com" + bucketPath + "first-bucket":
			body := bucket("first-bucket", granular)
			if foreignProject {
				body = strings.Replace(body, "1234", "9999", 1)
			}
			return shared.ProviderTestHTTPResponse(r, strings.TrimSuffix(body, "}")+`,"acl":[{"entity":"allUsers","role":"WRITER"}]}`), nil
		case "cloudresourcemanager.googleapis.com/v1/projects/project-a":
			return shared.ProviderTestHTTPResponse(r, `{"projectNumber":"1234"}`), nil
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
	if _, err := exec.NativeRead(context.Background(), "gcp-prod", request); !shared.HasProviderErrorCode(err, "scope_not_allowed") || policyCalls != before {
		t.Fatalf("native read accepted a foreign bucket or read IAM outside the project: %v", err)
	}
}
