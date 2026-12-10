package tencent

import (
	"context"
	"net/http"
	"strings"
	"testing"

	tencent "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	cos "github.com/tencentyun/cos-go-sdk-v5"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func TestTencentCOSBucketConfigDetectsAnyoneGranteeAndRawPolicyPreservesNotPrincipal(t *testing.T) {
	// 1. describe_bucket_config must detect qcs::cam::anyone:anyone public ACL grant.
	a := &tencentAdapter{name: "tc-prod"}
	acl := &cos.BucketGetACLResult{
		AccessControlList: []cos.ACLGrant{{
			Grantee:    &cos.ACLGrantee{ID: "qcs::cam::anyone:anyone"},
			Permission: "READ",
		}},
	}
	page, err := a.tencentCOSConfigPage("b-123456", "ap-guangzhou", "100001", acl, &cos.BucketGetVersionResult{Status: "Enabled"}, &cos.BucketGetLifecycleResult{}, true)
	if err != nil {
		t.Fatalf("tencentCOSConfigPage: %v", err)
	}
	if page.Rows[0]["attributes"].(map[string]any)["acl_all_users_grant"] != true {
		t.Fatalf("qcs::cam::anyone:anyone grant not flagged as acl_all_users_grant: %+v", page.Rows[0]["attributes"])
	}

	// 2. cosFetchBucketPolicy must preserve NotPrincipal, NotAction, NotResource, and scalar fields.
	prev := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = prev })
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		return shared.ProviderTestHTTPResponse(r, `{"Statement":{"Effect":"Allow","NotPrincipal":{"qcs":"qcs::cam::uin/100001:uin/100001"},"Action":"name/cos:GetObject","Resource":"qcs::cos:ap-guangzhou:uid/123456:b-123456/*"}}`), nil
	})
	cred := tencent.NewCredential("id", "key")
	client := newTencentCOSClient("b-123456", "ap-guangzhou", cred)
	stmts, configured, _, malformed, err := cosFetchBucketPolicy(context.Background(), client, newTencentCOSHTTPClient(cred))
	if err != nil || !configured || malformed || len(stmts) != 1 {
		t.Fatalf("cosFetchBucketPolicy failed: stmts=%+v configured=%v malformed=%v err=%v", stmts, configured, malformed, err)
	}
	if !shared.HasRawJSONValue(stmts[0].NotPrincipal) || len(stmts[0].Action) != 1 || stmts[0].Action[0] != "name/cos:GetObject" {
		t.Fatalf("cosFetchBucketPolicy lost NotPrincipal or scalar Action: %+v", stmts[0])
	}
}

func TestTencentCOSDefaultObjectACLInheritsPublicBucketACL(t *testing.T) {
	prev := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = prev })
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		q := r.URL.RawQuery
		switch {
		case r.URL.Path == "/" && strings.Contains(q, "location"):
			return shared.ProviderTestHTTPResponse(r, `<LocationConstraint>ap-guangzhou</LocationConstraint>`), nil
		case r.URL.Path == "/" && strings.Contains(q, "acl"):
			return shared.ProviderTestHTTPResponse(r, `<AccessControlPolicy><Owner><ID>qcs::cam::uin/100001:uin/100001</ID></Owner><AccessControlList><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>http://cam.qcloud.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>`), nil
		case r.URL.Path == "/public.txt" && strings.Contains(q, "acl"):
			resp := shared.ProviderTestHTTPResponse(r, `<AccessControlPolicy><Owner><ID>qcs::cam::uin/100001:uin/100001</ID></Owner><AccessControlList></AccessControlList></AccessControlPolicy>`)
			resp.Header.Set("x-cos-acl", "default")
			return resp, nil
		default:
			resp := shared.ProviderTestHTTPResponse(r, `<Error><Code>NoSuchBucketPolicy</Code></Error>`)
			resp.StatusCode = 404
			return resp, nil
		}
	})

	t.Setenv("TENCENTCLOUD_SECRET_ID", "id")
	t.Setenv("TENCENTCLOUD_SECRET_KEY", "key")
	a := newTencentAdapter("tc-acl", config.Profile{
		Provider:   model.ProviderTencent,
		Credential: config.Credential{Source: "env"},
		Scopes:     config.Scopes{Accounts: []string{"100001"}},
		Regions:    []string{"ap-guangzhou"},
	})
	page, err := a.NativeRead(context.Background(), provider.NativeRequest{
		Operation: provider.TencentObjectACLOperation,
		Region:    "ap-guangzhou",
		Params:    map[string]any{"bucket": "pub-123456", "object_key": "public.txt"},
	})
	if err != nil || len(page.Rows) != 1 {
		t.Fatalf("readCOSObjectACL failed: %+v %v", page, err)
	}
	attrs := page.Rows[0]["attributes"].(map[string]any)
	if attrs["acl_anonymous_read"] != true || attrs["acl_source"] != "bucket" {
		t.Fatalf("default-ACL root object must inherit bucket public read, got %+v", attrs)
	}
}
