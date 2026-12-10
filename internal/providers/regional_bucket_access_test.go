//go:build !no_aws && !no_gcp && !no_azure && !no_alibaba && !no_huawei && !no_tencent && !no_volcengine

package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/engine"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestRegionalBucketAccessEvidence(t *testing.T) {
	const account = "123456789012"
	for _, tt := range []struct {
		cloud                         model.Provider
		service, region, listHost, op string
		accessKey, secretKey, arg     string
	}{
		{model.ProviderHuawei, "obs", "cn-south-1", "obs.cn-south-1.myhuaweicloud.com", provider.HuaweiBucketAccessOperation, "HUAWEICLOUD_SDK_AK", "HUAWEICLOUD_SDK_SK", "bucket_name"},
		{model.ProviderTencent, "cos", "ap-guangzhou", "service.cos.myqcloud.com", provider.TencentBucketAccessOperation, "TENCENTCLOUD_SECRET_ID", "TENCENTCLOUD_SECRET_KEY", "bucket"},
		{model.ProviderVolcengine, "tos", "cn-beijing", "tos-cn-beijing.volces.com", provider.VolcengineBucketAccessOperation, "VOLCENGINE_ACCESS_KEY_ID", "VOLCENGINE_SECRET_ACCESS_KEY", "bucket_name"},
	} {
		t.Run(string(tt.cloud), func(t *testing.T) {
			t.Setenv(tt.accessKey, "fixture-id")
			t.Setenv(tt.secretKey, "fixture-secret")
			old := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = old })
			region, service := tt.region, tt.service
			const good = "bucket-a-123456"
			const denied = "bucket-b-123456"
			ownerMismatch, sawMarker, bucketCalls := false, false, 0
			var tosPolicy, requestPolicy string
			var tosPrivateACL bool
			http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodGet || r.Header.Get("Authorization") == "" || (r.URL.Path != "/" && r.URL.Path != "/folder/report.json" && r.URL.Path != "/folder/" && r.URL.Path != "/folder/child/") {
					return nil, fmt.Errorf("unexpected storage request: %s %s", r.Method, r.URL)
				}
				owner := account
				if ownerMismatch {
					owner = "222222222222"
				}
				reply := func(body string) (*http.Response, error) { return shared.ProviderTestHTTPResponse(r, body), nil }
				params := r.URL.Query()
				if r.URL.Host == tt.listHost {
					switch service {
					case "obs":
						if r.Header.Get("x-obs-bucket-type") != "OBJECT" {
							return nil, fmt.Errorf("OBS did not request standard buckets")
						}
						return reply(fmt.Sprintf(`<ListAllMyBucketsResult><Owner><ID>%s</ID></Owner><Buckets><Bucket><Name>%s</Name><Location>%s</Location></Bucket><Bucket><Name>%s</Name><Location>%s</Location></Bucket></Buckets></ListAllMyBucketsResult>`, owner, good, region, denied, region))
					case "cos":
						if params.Get("region") != region {
							return nil, fmt.Errorf("COS list was outside region scope")
						}
						name, suffix := good, "<NextMarker>marker-b</NextMarker><IsTruncated>true</IsTruncated>"
						if params.Get("marker") == "marker-b" {
							name, suffix, sawMarker = denied, "", true
						}
						return reply(fmt.Sprintf(`<ListAllMyBucketsResult><Owner><ID>qcs::cam::uin/%s:uin/%s</ID></Owner><Buckets><Bucket><Name>%s</Name><Location>%s</Location></Bucket></Buckets>%s</ListAllMyBucketsResult>`, owner, owner, name, region, suffix))
					case "tos":
						return reply(fmt.Sprintf(`{"Owner":{"ID":%q},"Buckets":[{"Name":%q,"Location":%q},{"Name":%q,"Location":%q}]}`, owner, good, region, denied, region))
					}
				}
				name, host, _ := strings.Cut(r.URL.Host, ".")
				wantHost := map[string]string{
					"obs": "obs." + region + ".myhuaweicloud.com",
					"cos": "cos." + region + ".myqcloud.com",
					"tos": "tos-" + region + ".volces.com",
				}[service]
				if host != wantHost || name != good && name != denied {
					return nil, fmt.Errorf("out-of-scope bucket endpoint %s", r.URL.Host)
				}
				bucketCalls++
				if params.Has("acl") && r.URL.Path == "/folder/report.json" {
					switch service {
					case "obs":
						return reply(fmt.Sprintf(`<AccessControlPolicy><Owner><ID>%s</ID></Owner><Delivered>true</Delivered><AccessControlList><Grant><Grantee><Canned>Everyone</Canned></Grantee><Permission>READ_ACP</Permission></Grant></AccessControlList></AccessControlPolicy>`, owner))
					case "cos":
						return reply(fmt.Sprintf(`<AccessControlPolicy><Owner><ID>qcs::cam::uin/%s:uin/%s</ID></Owner><AccessControlList><Grant><Grantee><URI>http://cam.qcloud.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant><Grant><Grantee><URI>http://cam.qcloud.com/groups/global/AuthenticatedUsers</URI></Grantee><Permission>READ_ACP</Permission></Grant></AccessControlList></AccessControlPolicy>`, owner, owner))
					case "tos":
						return reply(fmt.Sprintf(`{"Owner":{"ID":%q},"IsDefault":true}`, owner))
					}
				}
				if service == "cos" && params.Has("acl") && (r.URL.Path == "/folder/" || r.URL.Path == "/folder/child/") {
					return reply(fmt.Sprintf(`<AccessControlPolicy><Owner><ID>qcs::cam::uin/%s:uin/%s</ID></Owner><AccessControlList><Grant><Grantee><URI>http://cam.qcloud.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>`, owner, owner))
				}
				if (params.Has("policy") || params.Has("policyStatus")) && name == denied {
					body := `<Error><Code>AccessDenied</Code><Message>sensitive-diagnostic</Message></Error>`
					if service == "tos" {
						body = `{"Code":"AccessDenied","Message":"sensitive-diagnostic"}`
					}
					response := shared.ProviderTestHTTPResponse(r, body)
					response.StatusCode = http.StatusForbidden
					return response, nil
				}
				switch service + "/" + strings.TrimSuffix(r.URL.RawQuery, "=") {
				case "obs/acl":
					return reply(fmt.Sprintf(`<AccessControlPolicy><Owner><ID>%s</ID></Owner><AccessControlList><Grant><Grantee><Canned>Everyone</Canned></Grantee><Permission>READ</Permission><Delivered>true</Delivered></Grant></AccessControlList></AccessControlPolicy>`, owner))
				case "obs/publicAccessBlock":
					return reply(`<PublicAccessBlockConfiguration><BlockPublicAcls>false</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>false</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>`)
				case "obs/policyStatus":
					return reply(`<PolicyStatus><IsPublic>true</IsPublic></PolicyStatus>`)
				case "cos/acl":
					return reply(fmt.Sprintf(`<AccessControlPolicy><Owner><ID>qcs::cam::uin/%s:uin/%s</ID></Owner><AccessControlList><Grant><Grantee><URI>http://cam.qcloud.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>`, owner, owner))
				case "cos/location":
					return reply("<LocationConstraint>" + region + "</LocationConstraint>")
				case "obs/policy":
					return reply(requestPolicy)
				case "cos/policy":
					if requestPolicy != "" {
						return reply(requestPolicy)
					}
					return reply(`{"Statement":[{"Principal":{"qcs":["qcs::cam::anyone:anyone"]},"Effect":"allow","Action":["name/cos:GetObject"],"Condition":{"string_equal":{"cos:referer":["hidden-value"]}}},{"Principal":{"qcs":["qcs::cam::uin/999999999999:uin/999999999999"]},"Effect":"allow","Action":["name/cos:PutObject"]}]}`)
				case "tos/acl":
					if tosPrivateACL {
						return reply(fmt.Sprintf(`{"Owner":{"ID":%q},"Grants":[]}`, owner))
					}
					return reply(fmt.Sprintf(`{"Owner":{"ID":%q},"BucketAclDelivered":true,"Grants":[{"Grantee":{"Type":"Group","Canned":"AllUsers"},"Permission":"READ_NON_LIST"}]}`, owner))
				case "tos/policy":
					if tosPolicy != "" {
						return reply(tosPolicy)
					}
					return reply(`{"Statement":[{"Principal":"*","Effect":"Allow","Action":["tos:GetObject"],"Condition":{"StringEquals":{"volc:PrincipalTrn":["hidden-value"]},"IpAddress":{"SourceIp":["192.0.2.9/24"]}}},{"NotPrincipal":["*"],"Effect":"Deny","NotAction":"tos:ListBucket"}]}`)
				case "tos/encryption":
					return reply(`{"Rule":{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"kms","KMSMasterKeyID":"hidden-value"}}}`)
				}
				return nil, fmt.Errorf("unexpected storage API %s", r.URL)
			})
			cfg := config.Default()
			profile := config.Profile{Provider: tt.cloud, Credential: config.Credential{Source: "env"}, Scopes: config.Scopes{Accounts: []string{account}}, Regions: []string{region}, Services: []string{service}}
			if service == "obs" {
				profile.Scopes.Projects = []string{"unrelated-project"}
			}
			cfg.Profiles = map[string]config.Profile{"fixture": profile}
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
			if err != nil || result.Status != "partial" || !result.Stats.Truncated || len(result.Rows) != 2 || len(result.Errors) != 1 ||
				result.Errors[0].ResourceID != denied || result.Errors[0].Code != "permission_denied" || service == "cos" && !sawMarker {
				t.Fatalf("expected bucket rows plus a scoped policy failure: %+v (%v)", result, err)
			}
			attrs := result.Rows[0]["attributes"].(map[string]any)
			evidence := attrs["evidence"].(map[string]any)
			if evidence["object_acl"] != "not_collected" || evidence["policy"] != "collected" {
				t.Fatalf("missing evidence ownership: %+v", attrs)
			}
			switch service {
			case "obs":
				block := attrs["bucket_public_access_block"].(map[string]any)
				if attrs["acl_anonymous_read"] != true || attrs["acl_public_grant_delivered"] != true || attrs["anonymous_read"] != false ||
					block["ignore_public_acls"] != true || block["block_public_acls"] != false {
					t.Fatalf("OBS ACL and block evidence disagreed: %+v", attrs)
				}
			case "cos":
				if attrs["acl_all_users_grant"] != true || attrs["policy_has_public_allow"] != true || attrs["policy_has_cross_account_allow"] != true || attrs["anonymous_read"] != nil {
					t.Fatalf("COS policy scopes were lost: %+v", attrs)
				}
			case "tos":
				statements := attrs["policy_statements"].([]map[string]any)
				sourceIPs := statements[0]["condition_source_ips"].(map[string]any)["IpAddress"].(map[string]any)["SourceIp"]
				if attrs["acl_anonymous_read"] != true || attrs["acl_anonymous_list"] != false || attrs["server_side_encryption_algorithm"] != "kms" ||
					evidence["public_access_block"] != "not_collected" || attrs["public_access_blocked"] != nil ||
					attrs["policy_has_public_deny"] != false || len(statements) != 2 || statements[1]["action_exclusion"] != true ||
					!reflect.DeepEqual(statements[0]["conditions"].(map[string]any)["StringEquals"], []string{"volc:PrincipalTrn"}) ||
					!reflect.DeepEqual(sourceIPs, []string{"192.0.2.0/24"}) {
					t.Fatalf("TOS evidence lost ACL semantics or policy statement fields: %+v", attrs)
				}
			}
			raw, _ := json.Marshal(result)
			if strings.Contains(string(raw), "hidden-value") || strings.Contains(string(raw), "sensitive-diagnostic") {
				t.Fatalf("raw policy, key or diagnostics were exposed")
			}
			req := provider.NativeRequest{Operation: tt.op, Region: region, Params: map[string]any{tt.arg: good}}
			native, err := exec.NativeRead(context.Background(), "fixture", req)
			if err != nil || native.Incomplete != nil || len(native.Rows) != 1 || !reflect.DeepEqual(native.Rows[0]["attributes"], attrs) {
				t.Fatalf("CLI native path returned different evidence: %+v (%v)", native, err)
			}
			if service == "cos" || service == "tos" || service == "obs" {
				op := shared.ObjectACLOperation(tt.cloud)
				page, err := exec.NativeRead(context.Background(), "fixture", provider.NativeRequest{
					Operation: op.Name, Region: region, Params: map[string]any{tt.arg: good, "object_key": "folder/report.json"},
				})
				if err != nil || page.Incomplete != nil || len(page.Rows) != 1 || page.Requests != 3 {
					t.Fatalf("named object read did not resolve the scoped ACL: %+v (%v)", page, err)
				}
				attrs := page.Rows[0]["attributes"].(map[string]any)
				if attrs["acl_anonymous_read"] != true || attrs["anonymous_read"] != nil ||
					(service == "tos" && attrs["acl_source"] != "bucket") ||
					(service == "cos" && attrs["acl_authenticated_public_read"] != false) ||
					(service == "obs" && (attrs["object_acl_inherits_bucket"] != true || attrs["object_acl_anonymous_read"] != false)) {
					t.Fatalf("incorrect named object ACL grants: %+v", attrs)
				}
			}
			if service == "cos" || service == "obs" {
				req := provider.NativeRequest{Operation: shared.ObjectACLOperation(tt.cloud).Name, Region: region, Params: map[string]any{tt.arg: good, "object_key": "folder/report.json", "transport": "https"}}
				switch service {
				case "cos":
					requestPolicy = `{"Statement":[{"Effect":"Deny","Principal":{"qcs":["qcs::cam::anyone:anyone"]},"Action":["name/cos:GetObject"],"Resource":["qcs::cos:` + region + `:uid/123456:bucket-a-123456/folder/*"],"Condition":{"ip_equal":{"qcs:ip":["192.0.2.0/24"]}}}]}`
				case "obs":
					requestPolicy = `{"Statement":[{"Effect":"Deny","Principal":{"ID":"*"},"Action":"GetObject","Resource":"bucket-a-123456/folder/*","Condition":{"IpAddress":{"g:SourceIp":"192.0.2.0/24"}}}]}`
				}
				for _, ip := range []string{"192.0.2.10", "198.51.100.9"} {
					req.Params["client_ip"] = ip
					page, err := exec.NativeRead(context.Background(), "fixture", req)
					if err != nil || len(page.Rows) != 1 || page.Incomplete != nil {
						t.Fatalf("%s request: %+v %v", service, page, err)
					}
					at := page.Rows[0]["attributes"].(map[string]any)
					if ip == "192.0.2.10" && (at["policy_decision"] != "explicit_deny" || at["anonymous_read"] != false) || ip != "192.0.2.10" && (at["policy_decision"] != "no_match" || (at["bucket_configuration_allows_anonymous_read"] == true) != (service == "cos") || service == "obs" && at["anonymous_read"] != false) {
						t.Fatalf("%s incorrect anonymous response for %s: %+v", service, ip, at)
					}
				}
				if service == "obs" {
					const endpoint = "ed52eaf1-7b6f-42a3-9dd4-ff2a673e66cf"
					requestPolicy = `{"Statement":[{"Effect":"Deny","Principal":{"ID":"*"},"Action":"GetObject","Resource":"bucket-a-123456/folder/*","Condition":{"StringEquals":{"g:SourceVpce":"` + endpoint + `"}}}]}`
					for _, tc := range []struct{ endpoint, decision string }{{"", "unknown"}, {endpoint, "explicit_deny"}, {"ed52eaf1-7b6f-42a3-9dd4-ff2a673e66ce", "no_match"}} {
						if tc.endpoint != "" {
							req.Params["source_vpce"] = tc.endpoint
						}
						page, err := exec.NativeRead(context.Background(), "fixture", req)
						if err != nil || len(page.Rows) != 1 || page.Rows[0]["attributes"].(map[string]any)["policy_decision"] != tc.decision {
							t.Fatalf("OBS endpoint condition: %+v %v", page, err)
						}
					}
				}
				requestPolicy = ""
			}

			if service == "cos" {
				folder := provider.NativeRequest{Operation: provider.TencentFolderACLChainOperation, Region: region, Params: map[string]any{"bucket": good, "object_key": "folder/child/report.json"}}
				for i, want := range []string{"folder/child/", "folder/"} {
					page, err := exec.NativeRead(context.Background(), "fixture", folder)
					if err != nil || len(page.Rows) != 1 || page.Rows[0]["name"] != want || (i == 0) != (page.NextToken != "") {
						t.Fatalf("incorrect COS parent ACL page: %+v %v", page, err)
					}
					folder.PageToken = page.NextToken
				}
			}
			if service == "tos" {
				const allow = `{"Effect":"Allow","Principal":["*"],"Action":"tos:Get*","Resource":"trn:tos:::bucket-a-123456/folder/*","Condition":{"Bool":{"SecureTransport":"true"}}}`
				const deny = `{"Effect":"Deny","Principal":["*"],"Action":"tos:GetObject","Resource":"trn:tos:::bucket-a-123456/folder/report.json","Condition":{"NotIpAddress":{"tos:sourceip":["192.0.2.0/24"]}}}`
				const publicDeny = `{"Effect":"Deny","Principal":["*"],"Action":"tos:GetObject","Resource":"trn:tos:::bucket-a-123456/folder/*","Condition":{"StringEquals":{"tos:NetPlane":"public"}}}`
				const conditionalDeny = `{"Effect":"Deny","Principal":["*"],"Action":"tos:GetObject","Resource":"trn:tos:::bucket-a-123456/folder/*","Condition":{"StringEquals":{"Referer":"private-condition-value"}}}`
				policyRequest := provider.NativeRequest{Operation: provider.VolcengineAnonymousPolicyOperation, Region: region, Params: map[string]any{"bucket_name": good, "object_key": "folder/report.json", "client_ip": "192.0.2.3", "transport": "https"}}
				for _, test := range []struct{ policy, ip, transport, decision string }{
					{allow + "," + deny, "192.0.2.3", "https", "allows"},
					{allow + "," + deny, "198.51.100.2", "https", "explicit_deny"},
					{allow + "," + deny, "192.0.2.3", "http", "no_match"},
					{allow + "," + conditionalDeny, "192.0.2.3", "https", "unknown"},
				} {
					tosPolicy = `{"Statement":[` + test.policy + `]}`
					policyRequest.Params["client_ip"], policyRequest.Params["transport"] = test.ip, test.transport
					page, err := exec.NativeRead(context.Background(), "fixture", policyRequest)
					if err != nil || len(page.Rows) != 1 || page.Requests != 2 {
						t.Fatalf("unexpected TOS policy evaluation: %+v %v", page, err)
					}
					attrs := page.Rows[0]["attributes"].(map[string]any)
					if attrs["policy_decision"] != test.decision || attrs["evidence"].(map[string]any)["effective_access"] != "not_collected" || strings.Contains(fmt.Sprint(attrs), "private-condition-value") {
						t.Fatalf("wrong TOS decision for source %s and transport %s: %+v", test.ip, test.transport, attrs)
					}
				}
				objectRequest := policyRequest
				objectRequest.Operation = provider.VolcengineObjectACLOperation
				for _, test := range []struct {
					name, policy, network, decision, denial, issue string
					aclPrivate, localAllow, denied                 bool
					budget                                         int
				}{
					{name: "deny overrides inherited public ACL", policy: allow + "," + publicDeny, network: "public", decision: "explicit_deny", denial: "bucket_policy_explicit_deny"},
					{name: "unknown network keeps unknown decision", policy: allow + "," + publicDeny, decision: "unknown"},
					{name: "inherited grant cannot confirm effective access", decision: "no_match", localAllow: true},
					{name: "private ACL with no policy grant", decision: "no_match", aclPrivate: true, denial: "no_applicable_policy_or_acl_grant"},
					{name: "permission issue preserves inherited ACL", denied: true, decision: "unknown", issue: "permission_denied"},
					{name: "budget preserves inherited ACL", policy: allow, decision: "unknown", issue: "query_budget_exceeded", budget: 3},
				} {
					t.Run(test.name, func(t *testing.T) {
						tosPolicy = `{"Statement":[` + test.policy + `]}`
						tosPrivateACL = test.aclPrivate
						name := good
						if test.denied {
							name = denied
						}
						objectRequest.Params = map[string]any{"bucket_name": name, "object_key": "folder/report.json", "client_ip": "192.0.2.3", "transport": "https"}
						if test.network != "" {
							objectRequest.Params["network_plane"] = test.network
						}
						limits, requests := cfg.Limits, 4
						if test.budget != 0 {
							limits.MaxProviderRequests, requests = test.budget, test.budget
						}
						page, err := engine.New(registry, limits).NativeRead(context.Background(), "fixture", objectRequest)
						if err != nil || len(page.Rows) != 1 || page.Requests != requests || (test.issue == "") != (page.Incomplete == nil) ||
							(test.issue != "" && !shared.HasProviderErrorCode(page.Incomplete, test.issue)) {
							t.Fatalf("unexpected TOS object evaluation: %+v %v", page, err)
						}
						attrs := page.Rows[0]["attributes"].(map[string]any)
						evidence := attrs["evidence"].(map[string]any)
						if attrs["policy_decision"] != test.decision || attrs["acl_anonymous_read"] != !test.aclPrivate || evidence["public_access_block"] != "not_collected" ||
							(attrs["bucket_configuration_allows_anonymous_read"] == true) != test.localAllow {
							t.Fatalf("invalid TOS object evidence: %+v", attrs)
						}
						if test.denial != "" {
							if attrs["anonymous_read"] != false || attrs["anonymous_read_denial_reason"] != test.denial || evidence["effective_access"] != "collected" {
								t.Fatalf("missing TOS denial: %+v", attrs)
							}
						} else if attrs["anonymous_read"] != nil || evidence["effective_access"] != "not_collected" {
							t.Fatalf("unsupported effective decision in TOS object evidence: %+v", attrs)
						}
					})
				}
			}
			ownerMismatch = true
			before := bucketCalls
			_, err = exec.NativeRead(context.Background(), "fixture", req)
			allowedCalls := 0
			if service == "cos" {
				allowedCalls = 1
			}
			if !shared.HasProviderErrorCode(err, "scope_not_allowed") || bucketCalls-before != allowedCalls {
				t.Fatalf("owner mismatch contacted a bucket detail API: %v", err)
			}
		})
	}
}
