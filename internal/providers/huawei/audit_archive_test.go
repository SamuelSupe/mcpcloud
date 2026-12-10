package huawei

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"strings"
	"testing"
)

func TestHuaweiCTSArchiveScopesMetadataToConfiguredTracker(t *testing.T) {
	t.Setenv("HUAWEICLOUD_SDK_AK", "fixture")
	t.Setenv("HUAWEICLOUD_SDK_SK", "fixture")
	const account, project, region = "account-a", "project-a", "cn-north-4"
	const prefix = "CloudTraces/" + region + "/2026/12/02/system/"
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	wrongOwner := false
	var bucketReads int
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "OBS fixture:") && !strings.Contains(r.Header.Get("Authorization"), "Access=fixture") {
			return nil, fmt.Errorf("request was not signed: %s", r.URL.Host)
		}
		switch r.URL.Host {
		case "cts." + region + ".myhuaweicloud.com":
			if r.URL.Path != "/v3/"+project+"/trackers" {
				return nil, fmt.Errorf("unexpected CTS project: %s", r.URL)
			}
			return shared.ProviderTestHTTPResponse(r, `{"trackers":[{"id":"track-a","project_id":"project-a","tracker_name":"system","status":"enabled","obs_info":{"bucket_name":"archive","file_prefix_name":"trace"}}]}`), nil
		case "obs.cn-south-1.myhuaweicloud.com":
			owner := account
			if wrongOwner {
				owner = "other-account"
			}
			return shared.ProviderTestHTTPResponse(r, `<ListAllMyBucketsResult><Owner><ID>`+owner+`</ID></Owner><Buckets><Bucket><Name>archive</Name><Location>`+region+`</Location><BucketType>OBJECT</BucketType></Bucket></Buckets></ListAllMyBucketsResult>`), nil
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
			return shared.ProviderTestHTTPResponse(r, `<ListBucketResult><Name>archive</Name><Prefix>`+selected+`</Prefix><IsTruncated>false</IsTruncated>`+objects+`</ListBucketResult>`), nil
		default:
			return nil, fmt.Errorf("unexpected Huawei request: %s", r.URL.Host)
		}
	})
	a := &huaweiAdapter{name: "fixture-huawei", profile: config.Profile{Provider: model.ProviderHuawei, Credential: config.Credential{Source: "env"},
		Scopes: config.Scopes{Accounts: []string{account}, Projects: []string{project}}, Regions: []string{region}, Services: []string{"logging", "obs"},
	}}
	req := provider.NativeRequest{Operation: huaweiCTSArchiveOperation, Region: region, RequestBudget: 8, Params: map[string]any{"project_id": project, "tracker_id": "track-a", "utc_day": "2026-12-02"}}
	page, err := a.NativeRead(context.Background(), req)
	shared.CheckAuditArchiveResult(t, page, err, "collected", "", 1)
	if page.Requests != 4 || bucketReads != 2 {
		t.Fatalf("unexpected CTS archive request count: %d (%d lists)", page.Requests, bucketReads)
	}
	wrongOwner, bucketReads = true, 0
	page, err = a.NativeRead(context.Background(), req)
	shared.CheckAuditArchiveResult(t, page, err, "unavailable", "scope_not_allowed", nil)
	if bucketReads != 0 {
		t.Fatal("CTS archive listing ran after owner mismatch")
	}
	t.Run("lts", func(t *testing.T) { testCTSLTS(t, a, project, region) })
}
