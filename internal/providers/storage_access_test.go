//go:build !no_aws && !no_gcp && !no_azure && !no_alibaba && !no_huawei && !no_tencent && !no_volcengine

package providers

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/engine"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"strings"
	"testing"
)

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
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || !strings.HasPrefix(r.Header.Get("Authorization"), "OSS4-HMAC-SHA256 ") || r.Header.Get("x-oss-security-token") != "test-session-token" {
			return nil, fmt.Errorf("OSS access request was unsigned or not a read: %s %s", r.Method, r.URL)
		}
		query := r.URL.Query()
		if r.URL.Host == "oss-cn-hangzhou.aliyuncs.com" {
			if query.Has("publicAccessBlock") {
				return shared.ProviderTestHTTPResponse(r, block(accountBlocked)), nil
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
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`<ListAllMyBucketsResult><Owner><ID>%s</ID></Owner><Buckets>%s</Buckets>%s</ListAllMyBucketsResult>`, owner, buckets, suffix)), nil
		}
		if r.URL.Host != "bucket-open.oss-cn-shanghai.aliyuncs.com" && r.URL.Host != "bucket-blocked.oss-cn-hangzhou.aliyuncs.com" && r.URL.Host != "bucket-denied.oss-cn-hangzhou.aliyuncs.com" {
			return nil, fmt.Errorf("out-of-scope OSS bucket endpoint %q", r.URL.Host)
		}
		bucketReads++
		switch {
		case query.Has("acl") && r.URL.Path == "/folder/protected.txt":
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`<AccessControlPolicy><Owner><ID>%s</ID></Owner><AccessControlList><Grant>default</Grant></AccessControlList></AccessControlPolicy>`, account)), nil
		case query.Has("acl") && r.URL.Path == "/":
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`<AccessControlPolicy><Owner><ID>%s</ID><DisplayName>private-owner</DisplayName></Owner><AccessControlList><Grant>%s</Grant></AccessControlList></AccessControlPolicy>`, account, bucketACL)), nil
		case query.Has("publicAccessBlock"):
			return shared.ProviderTestHTTPResponse(r, block(bucketBlocked && strings.HasPrefix(r.URL.Host, "bucket-blocked."))), nil
		case query.Has("policy") && r.URL.Path == "/" && r.URL.Host == "bucket-blocked.oss-cn-hangzhou.aliyuncs.com":
			body := bucketPolicy
			if policyStatus == http.StatusForbidden {
				body = `<Error><Code>AccessDenied</Code><Message>private-policy</Message></Error>`
			} else if policyStatus == http.StatusNotFound {
				body = `<Error><Code>NoSuchBucketPolicy</Code></Error>`
			}
			response := shared.ProviderTestHTTPResponse(r, body)
			response.StatusCode = policyStatus
			return response, nil
		case query.Has("policyStatus"):
			if strings.HasPrefix(r.URL.Host, "bucket-denied.") {
				response := shared.ProviderTestHTTPResponse(r, `<Error><Code>AccessDenied</Code><Message>private-policy</Message></Error>`)
				response.StatusCode = http.StatusForbidden
				return response, nil
			}
			return shared.ProviderTestHTTPResponse(r, `<PolicyStatus><IsPublic>true</IsPublic></PolicyStatus>`), nil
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
				(test.code != "" && !shared.HasProviderErrorCode(page.Incomplete, test.code)) {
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
	if _, err := exec.NativeRead(context.Background(), "oss", invalid); !shared.HasProviderErrorCode(err, "invalid_parameter") || bucketReads != before {
		t.Fatalf("incomplete anonymous request context was accepted: %v", err)
	}
	foreignOwner = true
	before = bucketReads
	if _, err = exec.NativeRead(context.Background(), "oss", request); !shared.HasProviderErrorCode(err, "scope_not_allowed") || bucketReads != before {
		t.Fatalf("OSS native verification accessed a bucket outside the configured owner: %v", err)
	}
	if _, err = exec.NativeRead(context.Background(), "oss", object); !shared.HasProviderErrorCode(err, "scope_not_allowed") || bucketReads != before {
		t.Fatalf("OSS object verification accessed a bucket outside the configured owner: %v", err)
	}
}
