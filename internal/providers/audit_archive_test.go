package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"mcpcloud/internal/config"
	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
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
	http.DefaultTransport = providerTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Host == strings.TrimPrefix(authority.URL, "https://"):
			return authority.Client().Transport.RoundTrip(r)
		case r.URL.Host == "management.azure.com" && r.URL.Path == diagnostic:
			if mode == "unconfigured" {
				return providerTestHTTPResponse(r, `{"value":[]}`), nil
			}
			return providerTestHTTPResponse(r, fmt.Sprintf(`{"value":[{"id":%q,"name":"export","properties":{"storageAccountId":%q}}]}`, diagnostic+"/export", account)), nil
		case r.URL.Host == "management.azure.com" && r.URL.Path == account:
			return providerTestHTTPResponse(r, fmt.Sprintf(`{"id":%q,"location":"eastasia"}`, account)), nil
		case r.URL.Host == "archive.blob.core.windows.net" && r.URL.Path == "/insights-activity-logs":
			blobReads++
			params := r.URL.Query()
			if params.Get("prefix") != prefix || params.Get("comp") != "list" || r.Method != http.MethodGet ||
				r.Header.Get("Authorization") != "Bearer blob-token" || r.Header.Get("x-ms-date") == "" {
				return nil, fmt.Errorf("unsafe Azure archive list: %s", r.URL.RequestURI())
			}
			if mode == "empty" {
				res := providerTestHTTPResponse(r, "")
				res.Header.Set("x-ms-error-code", "ContainerNotFound")
				res.StatusCode = http.StatusNotFound
				return res, nil
			}
			hour, modified, next := "05", "06", "continue"
			if params.Get("marker") == "continue" {
				if mode == "permission" {
					res := providerTestHTTPResponse(r, "private provider response")
					res.StatusCode = http.StatusForbidden
					return res, nil
				}
				hour, modified, next = "07", "09", ""
			}
			return providerTestHTTPResponse(r, `<EnumerationResults ContainerName="insights-activity-logs"><Prefix>`+prefix+`</Prefix><Blobs><Blob><Name>`+prefix+`h=`+hour+`/m=00/PT1H.json</Name><Properties><Last-Modified>Fri, 02 Jan 2026 `+modified+`:00:00 GMT</Last-Modified><Content-Length>17</Content-Length></Properties></Blob></Blobs><NextMarker>`+next+`</NextMarker></EnumerationResults>`), nil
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
			checkAuditArchiveResult(t, page, err, tc.state, tc.errorCode, tc.count)
			if blobReads != tc.calls {
				t.Fatalf("Azure archive read count = %d, want %d", blobReads, tc.calls)
			}
		})
	}
	t.Run("event-hub", func(t *testing.T) { testAzureEventHub(t, a, sub, diagnostic) })

}

func TestHuaweiCTSArchiveScopesMetadataToConfiguredTracker(t *testing.T) {
	t.Setenv("HUAWEICLOUD_SDK_AK", "fixture")
	t.Setenv("HUAWEICLOUD_SDK_SK", "fixture")
	const account, project, region = "account-a", "project-a", "cn-north-4"
	const prefix = "CloudTraces/" + region + "/2026/12/02/system/"
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	wrongOwner := false
	var bucketReads int
	http.DefaultTransport = providerTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "OBS fixture:") && !strings.Contains(r.Header.Get("Authorization"), "Access=fixture") {
			return nil, fmt.Errorf("request was not signed: %s", r.URL.Host)
		}
		switch r.URL.Host {
		case "cts." + region + ".myhuaweicloud.com":
			if r.URL.Path != "/v3/"+project+"/trackers" {
				return nil, fmt.Errorf("unexpected CTS project: %s", r.URL)
			}
			return providerTestHTTPResponse(r, `{"trackers":[{"id":"track-a","project_id":"project-a","tracker_name":"system","status":"enabled","obs_info":{"bucket_name":"archive","file_prefix_name":"trace"}}]}`), nil
		case "obs.cn-south-1.myhuaweicloud.com":
			owner := account
			if wrongOwner {
				owner = "other-account"
			}
			return providerTestHTTPResponse(r, `<ListAllMyBucketsResult><Owner><ID>`+owner+`</ID></Owner><Buckets><Bucket><Name>archive</Name><Location>`+region+`</Location><BucketType>OBJECT</BucketType></Bucket></Buckets></ListAllMyBucketsResult>`), nil
		case "archive.obs." + region + ".myhuaweicloud.com":
			bucketReads++
			selected := r.URL.Query().Get("prefix")
			if r.Method != http.MethodGet || r.URL.Path != "/" || r.URL.Query().Get("max-keys") != "100" ||
				selected != prefix && selected != strings.Replace(prefix, "/02/", "/2/", 1) {
				return nil, fmt.Errorf("unexpected OBS archive list: %s", r.URL)
			}
			objects := ""
			if selected == prefix {
				objects = `<Contents><Key>` + prefix + `ECS/trace_CloudTrace_` + region + `_2026-12-02T09-00-00Z_a123.json.gz</Key><Size>12</Size><LastModified>2026-12-02T09:00:00Z</LastModified></Contents>` +
					`<Contents><Key>` + prefix + `unrelated.json</Key><Size>12</Size><LastModified>2026-12-02T09:00:00Z</LastModified></Contents>`
			}
			return providerTestHTTPResponse(r, `<ListBucketResult><Name>archive</Name><Prefix>`+selected+`</Prefix><IsTruncated>false</IsTruncated>`+objects+`</ListBucketResult>`), nil
		default:
			return nil, fmt.Errorf("unexpected Huawei request: %s", r.URL.Host)
		}
	})
	a := &huaweiAdapter{name: "fixture-huawei", profile: config.Profile{Provider: model.ProviderHuawei, Credential: config.Credential{Source: "env"},
		Scopes: config.Scopes{Accounts: []string{account}, Projects: []string{project}}, Regions: []string{region}, Services: []string{"logging", "obs"},
	}}
	req := provider.NativeRequest{Operation: huaweiCTSArchiveOperation, Region: region, RequestBudget: 8, Params: map[string]any{"project_id": project, "tracker_id": "track-a", "utc_day": "2026-12-02"}}
	page, err := a.NativeRead(context.Background(), req)
	checkAuditArchiveResult(t, page, err, "collected", "", 1)
	if page.Requests != 4 || bucketReads != 2 {
		t.Fatalf("unexpected CTS archive request count: %d (%d lists)", page.Requests, bucketReads)
	}
	wrongOwner, bucketReads = true, 0
	page, err = a.NativeRead(context.Background(), req)
	checkAuditArchiveResult(t, page, err, "unavailable", "scope_not_allowed", nil)
	if bucketReads != 0 {
		t.Fatal("CTS archive listing ran after owner mismatch")
	}
	t.Run("lts", func(t *testing.T) { testCTSLTS(t, a, project, region) })
}

func TestTencentCloudAuditArchiveRejectsCrossAccountStorage(t *testing.T) {
	t.Setenv("TENCENTCLOUD_SECRET_ID", "fixture")
	t.Setenv("TENCENTCLOUD_SECRET_KEY", "fixture")
	const account, region, app = "123456789012", "ap-guangzhou", "1250000000"
	const bucket = "archive-" + app
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	storageAccount := account
	var bucketReads int
	http.DefaultTransport = providerTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "sts.tencentcloudapi.com":
			return providerTestHTTPResponse(r, `{"Response":{"AccountId":"`+account+`"}}`), nil
		case "cloudaudit.tencentcloudapi.com":
			var input struct{ TrackId int }
			if r.Header.Get("X-TC-Action") != "DescribeAuditTrack" || json.NewDecoder(r.Body).Decode(&input) != nil || input.TrackId != 5 {
				return nil, fmt.Errorf("unexpected CloudAudit read")
			}
			return providerTestHTTPResponse(r, `{"Response":{"Name":"audit","Status":1,"Storage":{"StorageType":"cos","StorageName":"archive","StorageRegion":"`+region+`","StoragePrefix":"audit","StorageAppId":"`+app+`","StorageAccountId":"`+storageAccount+`"}}}`), nil
		case bucket + ".cos." + region + ".myqcloud.com":
			bucketReads++
			if r.Method != http.MethodGet || r.URL.Path != "/" || r.Header.Get("Authorization") == "" {
				return nil, fmt.Errorf("unexpected COS read: %s", r.URL)
			}
			params := r.URL.Query()
			switch {
			case params.Has("acl"):
				return providerTestHTTPResponse(r, `<AccessControlPolicy><Owner><ID>qcs::cam::uin/`+account+`:uin/`+account+`</ID></Owner></AccessControlPolicy>`), nil
			case params.Has("location"):
				return providerTestHTTPResponse(r, `<LocationConstraint>`+region+`</LocationConstraint>`), nil
			}
			prefix := params.Get("prefix")
			objects := ""
			switch prefix {
			case "audit/2026/11/12/":
				objects = `<Contents><Key>` + prefix + `file.json.gz</Key><Size>12</Size><LastModified>2026-11-12T09:00:00Z</LastModified></Contents>`
			case "cloudaudit/audit/2026/11/12/":
			default:
				return nil, fmt.Errorf("COS archive list used an unexpected prefix: %s", prefix)
			}
			return providerTestHTTPResponse(r, `<ListBucketResult><Name>`+bucket+`</Name><Prefix>`+prefix+`</Prefix><IsTruncated>false</IsTruncated>`+objects+`</ListBucketResult>`), nil
		default:
			return nil, fmt.Errorf("unexpected Tencent request: %s", r.URL.Host)
		}
	})
	a := &tencentAdapter{name: "fixture-tencent", profile: config.Profile{Provider: model.ProviderTencent, Credential: config.Credential{Source: "env"},
		Scopes: config.Scopes{Accounts: []string{account}}, Regions: []string{region}, Services: []string{"logging", "cos"},
	}}
	req := provider.NativeRequest{Operation: tencentAuditArchiveOperation, Region: region, RequestBudget: 8, Params: map[string]any{"track_id": "5", "utc_day": "2026-11-12"}}
	page, err := a.NativeRead(context.Background(), req)
	checkAuditArchiveResult(t, page, err, "collected", "", 1)
	if page.Requests != 6 || bucketReads != 4 {
		t.Fatalf("unexpected CloudAudit archive request count: %d (%d COS reads)", page.Requests, bucketReads)
	}
	storageAccount, bucketReads = "other-account", 0
	page, err = a.NativeRead(context.Background(), req)
	checkAuditArchiveResult(t, page, err, "unavailable", "scope_not_allowed", nil)
	if bucketReads != 0 {
		t.Fatal("COS reads ran after CloudAudit reported a cross-account destination")
	}
	t.Run("cls", func(t *testing.T) { testCloudAuditCLS(t, a, account, region) })
	t.Run("ckafka", func(t *testing.T) { testCloudAuditKafka(t, a, account, region) })

}

func checkAuditArchiveResult(t *testing.T, page provider.Page, err error, state, errorCode string, count any) {
	t.Helper()
	if err != nil || len(page.Rows) != 1 || (errorCode == "") != (page.Incomplete == nil) ||
		page.Incomplete != nil && page.Incomplete.Code != errorCode {
		t.Fatalf("unexpected audit archive result: %+v %v", page, err)
	}
	attrs := page.Rows[0]["attributes"].(map[string]any)
	posture := attrs["posture"].(map[string]any)
	evidence := attrs["evidence"].(map[string]any)
	if evidence["delivery_status"] != state || posture["archive_objects_observed"] != count || page.NextToken != "" {
		t.Fatalf("unexpected archive evidence: %+v", attrs)
	}
	encoded, _ := json.Marshal(page.Rows)
	for _, raw := range []string{"PT1H.json", "trace_CloudTrace", "file.json.gz", "private provider response"} {
		if strings.Contains(string(encoded), raw) {
			t.Fatalf("archive output leaked object names or provider response: %s", encoded)
		}
	}
}
