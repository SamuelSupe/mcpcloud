package tencent

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"testing"
)

func TestTencentCloudAuditArchiveRejectsCrossAccountStorage(t *testing.T) {
	t.Setenv("TENCENTCLOUD_SECRET_ID", "fixture")
	t.Setenv("TENCENTCLOUD_SECRET_KEY", "fixture")
	const account, region, app = "123456789012", "ap-guangzhou", "1250000000"
	const bucket = "archive-" + app
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	storageAccount := account
	var bucketReads int
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "sts.tencentcloudapi.com":
			return shared.ProviderTestHTTPResponse(r, `{"Response":{"AccountId":"`+account+`"}}`), nil
		case "cloudaudit.tencentcloudapi.com":
			var input struct{ TrackId int }
			if r.Header.Get("X-TC-Action") != "DescribeAuditTrack" || json.NewDecoder(r.Body).Decode(&input) != nil || input.TrackId != 5 {
				return nil, fmt.Errorf("unexpected CloudAudit read")
			}
			return shared.ProviderTestHTTPResponse(r, `{"Response":{"Name":"audit","Status":1,"Storage":{"StorageType":"cos","StorageName":"archive","StorageRegion":"`+region+`","StoragePrefix":"audit","StorageAppId":"`+app+`","StorageAccountId":"`+storageAccount+`"}}}`), nil
		case bucket + ".cos." + region + ".myqcloud.com":
			bucketReads++
			if r.Method != http.MethodGet || r.URL.Path != "/" || r.Header.Get("Authorization") == "" {
				return nil, fmt.Errorf("unexpected COS read: %s", r.URL)
			}
			params := r.URL.Query()
			switch {
			case params.Has("acl"):
				return shared.ProviderTestHTTPResponse(r, `<AccessControlPolicy><Owner><ID>qcs::cam::uin/`+account+`:uin/`+account+`</ID></Owner></AccessControlPolicy>`), nil
			case params.Has("location"):
				return shared.ProviderTestHTTPResponse(r, `<LocationConstraint>`+region+`</LocationConstraint>`), nil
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
			return shared.ProviderTestHTTPResponse(r, `<ListBucketResult><Name>`+bucket+`</Name><Prefix>`+prefix+`</Prefix><IsTruncated>false</IsTruncated>`+objects+`</ListBucketResult>`), nil
		default:
			return nil, fmt.Errorf("unexpected Tencent request: %s", r.URL.Host)
		}
	})
	a := &tencentAdapter{name: "fixture-tencent", profile: config.Profile{Provider: model.ProviderTencent, Credential: config.Credential{Source: "env"},
		Scopes: config.Scopes{Accounts: []string{account}}, Regions: []string{region}, Services: []string{"logging", "cos"},
	}}
	req := provider.NativeRequest{Operation: tencentAuditArchiveOperation, Region: region, RequestBudget: 8, Params: map[string]any{"track_id": "5", "utc_day": "2026-11-12"}}
	page, err := a.NativeRead(context.Background(), req)
	shared.CheckAuditArchiveResult(t, page, err, "collected", "", 1)
	if page.Requests != 6 || bucketReads != 4 {
		t.Fatalf("unexpected CloudAudit archive request count: %d (%d COS reads)", page.Requests, bucketReads)
	}
	storageAccount, bucketReads = "other-account", 0
	page, err = a.NativeRead(context.Background(), req)
	shared.CheckAuditArchiveResult(t, page, err, "unavailable", "scope_not_allowed", nil)
	if bucketReads != 0 {
		t.Fatal("COS reads ran after CloudAudit reported a cross-account destination")
	}
	t.Run("cls", func(t *testing.T) { testCloudAuditCLS(t, a, account, region) })
	t.Run("ckafka", func(t *testing.T) { testCloudAuditKafka(t, a, account, region) })

}
