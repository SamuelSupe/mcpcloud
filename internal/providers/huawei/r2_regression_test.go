package huawei

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	vpcmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v3/model"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

type r2HuaweiRT func(*http.Request) (*http.Response, error)

func (f r2HuaweiRT) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestHuaweiRejectsURLPathInjectionAndEnforcesAuditService(t *testing.T) {
	a := newHuaweiAdapter("hw-sec", config.Profile{
		Provider:   model.ProviderHuawei,
		Credential: config.Credential{Source: "env"},
		Scopes:     config.Scopes{Projects: []string{"proj-1"}},
		Regions:    []string{"cn-north-4"},
		Services:   []string{"ecs"},
	})

	traversal := "id1/../../other-project/clusters"
	cases := []provider.NativeRequest{
		{Operation: "huawei.cce.show_cluster", Region: "cn-north-4", Params: map[string]any{"project_id": "proj-1", "cluster_id": traversal}},
		{Operation: huaweiCCENodesOperation, Region: "cn-north-4", Params: map[string]any{"project_id": "proj-1", "cluster_id": traversal}},
		{Operation: huaweiCCENodePoolsOperation, Region: "cn-north-4", Params: map[string]any{"project_id": "proj-1", "cluster_id": traversal}},
		{Operation: huaweiELBMembersOperation, Region: "cn-north-4", Params: map[string]any{"project_id": "proj-1", "pool_id": traversal}},
		{Operation: "huawei.ecs.show_server", Region: "cn-north-4", Params: map[string]any{"project_id": "proj-1", "server_id": traversal}},
	}
	for _, req := range cases {
		_, err := a.NativeRead(context.Background(), req)
		if !shared.HasProviderErrorCode(err, "invalid_parameter") {
			t.Fatalf("%s path injection err = %v, want invalid_parameter", req.Operation, err)
		}
	}

	_, err := a.NativeRead(context.Background(), provider.NativeRequest{
		Operation: shared.HuaweiAuditOperation,
		Region:    "cn-north-4",
		Params:    map[string]any{"project_id": "proj-1"},
	})
	if !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("huawei CTS disallowed service err = %v, want scope_not_allowed", err)
	}
}

func TestHuaweiOBSRestrictPublicBucketsAnd404BPA(t *testing.T) {
	t.Setenv("HUAWEICLOUD_SDK_AK", "hw-ak")
	t.Setenv("HUAWEICLOUD_SDK_SK", "hw-sk")
	const account = "domain-123"
	const region = "cn-north-4"

	orig := http.DefaultClient.Transport
	t.Cleanup(func() { http.DefaultClient.Transport = orig })

	makeAdapter := func() *huaweiAdapter {
		return newHuaweiAdapter("hw-obs", config.Profile{
			Provider:   model.ProviderHuawei,
			Credential: config.Credential{Source: "env"},
			Scopes:     config.Scopes{Accounts: []string{account}},
			Regions:    []string{region},
			Services:   []string{"obs"},
		})
	}

	xmlResp := func(status int, body string) *http.Response {
		return &http.Response{
			StatusCode: status,
			Header:     http.Header{"Content-Type": []string{"application/xml"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}
	}
	jsonResp := func(status int, body string) *http.Response {
		return &http.Response{
			StatusCode: status,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}
	}

	bucketList := `<ListAllMyBucketsResult><Owner><ID>` + account + `</ID></Owner><Buckets><Bucket><Name>my-bucket</Name><Location>` + region + `</Location></Bucket></Buckets></ListAllMyBucketsResult>`
	publicObjACL := `<AccessControlPolicy><Owner><ID>` + account + `</ID></Owner><Delivered>false</Delivered><AccessControlList><Grant><Grantee><Canned>Everyone</Canned></Grantee><Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>`
	unknownObjACL := `<AccessControlPolicy><Owner><ID>` + account + `</ID></Owner><Delivered>true</Delivered><AccessControlList><Grant><Grantee><ID>` + account + `</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant></AccessControlList></AccessControlPolicy>`
	bucketPolicy := `{"Statement":[{"Effect":"Allow","Principal":{"ID":["*"]},"Action":["GetObject"],"Resource":["my-bucket/public/*"]}]}`
	bpaRestrictOnly := `<PublicAccessBlockConfiguration><BlockPublicAcls>false</BlockPublicAcls><IgnorePublicAcls>false</IgnorePublicAcls><BlockPublicPolicy>false</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>`
	policyStatusPublic := `<PolicyStatus><IsPublic>true</IsPublic></PolicyStatus>`
	bpa404 := `<Error><Code>NoSuchPublicAccessBlockConfiguration</Code></Error>`
	noPolicy404 := `<Error><Code>NoSuchBucketPolicy</Code></Error>`

	t.Run("restrict_public_buckets_does_not_certify_private_when_object_acl_is_public", func(t *testing.T) {
		http.DefaultClient.Transport = r2HuaweiRT(func(req *http.Request) (*http.Response, error) {
			q := req.URL.RawQuery
			switch {
			case req.URL.Path == "/" && q == "":
				return xmlResp(200, bucketList), nil
			case strings.Contains(req.URL.Path, "secret.txt") && q == "acl":
				return xmlResp(200, publicObjACL), nil
			case q == "policy":
				return jsonResp(200, bucketPolicy), nil
			case q == "publicAccessBlock":
				return xmlResp(200, bpaRestrictOnly), nil
			case q == "policyStatus":
				return xmlResp(200, policyStatusPublic), nil
			default:
				return xmlResp(404, `<Error><Code>Unknown</Code></Error>`), nil
			}
		})
		page, err := makeAdapter().NativeRead(context.Background(), provider.NativeRequest{
			Operation: shared.ObjectACLOperation(model.ProviderHuawei).Name,
			Region:    region,
			Params:    map[string]any{"bucket_name": "my-bucket", "object_key": "secret.txt", "client_ip": "198.51.100.1", "transport": "https"},
		})
		if err != nil || len(page.Rows) != 1 {
			t.Fatalf("read error=%v rows=%d", err, len(page.Rows))
		}
		attrs := page.Rows[0]["attributes"].(map[string]any)
		if attrs["anonymous_read"] == false {
			t.Fatalf("P0 false negative: certified anonymous_read=false for object with public ACL when IgnorePublicAcls=false: %#v", attrs)
		}
		if attrs["bucket_configuration_allows_anonymous_read"] != true {
			t.Fatalf("expected bucket_configuration_allows_anonymous_read=true, got %#v", attrs)
		}
	})

	t.Run("restrict_public_buckets_does_not_certify_private_when_acl_unknown", func(t *testing.T) {
		http.DefaultClient.Transport = r2HuaweiRT(func(req *http.Request) (*http.Response, error) {
			q := req.URL.RawQuery
			switch {
			case req.URL.Path == "/" && q == "":
				return xmlResp(200, bucketList), nil
			case strings.Contains(req.URL.Path, "secret.txt") && q == "acl":
				return xmlResp(200, unknownObjACL), nil
			case req.URL.Path == "/" && q == "acl":
				return xmlResp(403, `<Error><Code>AccessDenied</Code></Error>`), nil
			case q == "policy":
				return jsonResp(200, bucketPolicy), nil
			case q == "publicAccessBlock":
				return xmlResp(200, bpaRestrictOnly), nil
			case q == "policyStatus":
				return xmlResp(200, policyStatusPublic), nil
			default:
				return xmlResp(404, `<Error><Code>Unknown</Code></Error>`), nil
			}
		})
		page, err := makeAdapter().NativeRead(context.Background(), provider.NativeRequest{
			Operation: shared.ObjectACLOperation(model.ProviderHuawei).Name,
			Region:    region,
			Params:    map[string]any{"bucket_name": "my-bucket", "object_key": "secret.txt", "client_ip": "198.51.100.1", "transport": "https"},
		})
		if err != nil || len(page.Rows) != 1 {
			t.Fatalf("read error=%v rows=%d", err, len(page.Rows))
		}
		attrs := page.Rows[0]["attributes"].(map[string]any)
		if attrs["anonymous_read"] == false {
			t.Fatalf("P0 false negative: certified anonymous_read=false when ACL status was unknown: %#v", attrs)
		}
	})

	t.Run("bpa_404_treated_as_not_configured_in_object_and_bucket_reads", func(t *testing.T) {
		http.DefaultClient.Transport = r2HuaweiRT(func(req *http.Request) (*http.Response, error) {
			q := req.URL.RawQuery
			switch {
			case req.URL.Path == "/" && q == "":
				return xmlResp(200, bucketList), nil
			case strings.Contains(req.URL.Path, "open.txt") && q == "acl":
				return xmlResp(200, publicObjACL), nil
			case req.URL.Path == "/" && q == "acl":
				return xmlResp(200, `<AccessControlPolicy><Owner><ID>`+account+`</ID></Owner><AccessControlList></AccessControlList></AccessControlPolicy>`), nil
			case q == "policy":
				return xmlResp(404, noPolicy404), nil
			case q == "publicAccessBlock":
				return xmlResp(404, bpa404), nil
			case q == "policyStatus":
				return xmlResp(404, noPolicy404), nil
			default:
				return xmlResp(404, `<Error><Code>Unknown</Code></Error>`), nil
			}
		})
		objPage, err := makeAdapter().NativeRead(context.Background(), provider.NativeRequest{
			Operation: shared.ObjectACLOperation(model.ProviderHuawei).Name,
			Region:    region,
			Params:    map[string]any{"bucket_name": "my-bucket", "object_key": "open.txt", "client_ip": "198.51.100.1", "transport": "https"},
		})
		if err != nil || objPage.Incomplete != nil || len(objPage.Rows) != 1 {
			t.Fatalf("object read with 404 BPA failed: err=%v incomplete=%v", err, objPage.Incomplete)
		}
		attrs := objPage.Rows[0]["attributes"].(map[string]any)
		ev := attrs["evidence"].(map[string]any)
		if ev["public_access_block"] != "not_configured" || attrs["bucket_configuration_allows_anonymous_read"] != true {
			t.Fatalf("object 404 BPA attrs=%#v", attrs)
		}

		bucketPage, err := makeAdapter().NativeRead(context.Background(), provider.NativeRequest{
			Operation: provider.HuaweiBucketAccessOperation,
			Region:    region,
			Params:    map[string]any{"bucket_name": "my-bucket"},
		})
		if err != nil || bucketPage.Incomplete != nil || len(bucketPage.Rows) != 1 {
			t.Fatalf("bucket read with 404 BPA failed: err=%v incomplete=%v", err, bucketPage.Incomplete)
		}
		bAttrs := bucketPage.Rows[0]["attributes"].(map[string]any)
		bEv := bAttrs["evidence"].(map[string]any)
		if bEv["public_access_block"] != "not_configured" {
			t.Fatalf("bucket 404 BPA evidence=%#v, want not_configured", bEv)
		}
	})
}

func TestHuaweiNetworkRulesDoNotStampFalseForAddressGroup(t *testing.T) {
	a := newHuaweiAdapter("hw-net", config.Profile{Provider: model.ProviderHuawei})
	enabled := true
	rows := a.huaweiSecurityGroupRuleRows(huaweiNetworkRule{
		SecurityGroupRule: vpcmodel.SecurityGroupRule{
			Id:                   "rule-1",
			SecurityGroupId:      "sg-1",
			Direction:            "ingress",
			Action:               "allow",
			Protocol:             "tcp",
			Multiport:            "22",
			Priority:             1,
			Ethertype:            "IPv4",
			RemoteAddressGroupId: "ag-internet",
		},
		Enabled: &enabled,
	}, "cn-north-4", "proj-1")
	if len(rows) != 1 {
		t.Fatalf("expected 1 rule row, got %d", len(rows))
	}
	attrs := rows[0]["attributes"].(map[string]any)
	if _, exists := attrs["any_source_address"]; exists {
		t.Fatalf("unexpanded RemoteAddressGroupId must not stamp any_source_address, got %#v", attrs["any_source_address"])
	}
}
