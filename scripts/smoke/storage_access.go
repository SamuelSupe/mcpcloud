package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
)

func cliStorageAccessSmoke(dir string, run func(...string) *exec.Cmd) error {
	const account = "123456789012"
	const blockPath = "/v20180820/configuration/publicAccessBlock"
	const pointsPath = "/v20180820/accesspoint"
	const pointARN = "arn:aws:s3:us-east-1:123456789012:accesspoint/"
	var wrongAccount atomic.Bool
	var productRequests atomic.Int32
	block := func(ignore, restrict bool) string {
		return fmt.Sprintf(`<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>%t</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>%t</RestrictPublicBuckets></PublicAccessBlockConfiguration>`, ignore, restrict)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		fail := func(status int, code string) {
			w.WriteHeader(status)
			fmt.Fprintf(w, `<Error><Code>%s</Code><Message>do-not-print</Message></Error>`, code)
		}
		if r.Method == http.MethodPost {
			if r.ParseForm() != nil || r.Form.Get("Action") != "GetCallerIdentity" {
				fail(http.StatusBadRequest, "InvalidRequest")
				return
			}
			caller := account
			if wrongAccount.Load() {
				caller = "222222222222"
			}
			fmt.Fprintf(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>%s</Account><Arn>arn:aws:iam::%s:role/role-fixture</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`, caller, caller)
			return
		}
		productRequests.Add(1)
		if r.Method != http.MethodGet || strings.HasPrefix(r.URL.Path, "/v20180820/") && r.Header.Get("x-amz-account-id") != account ||
			!strings.HasPrefix(r.URL.Path, "/v20180820/") && r.URL.Path != "/" && r.Header.Get("x-amz-expected-bucket-owner") != account {
			fail(http.StatusForbidden, "AccessDenied")
			return
		}
		params := r.URL.Query()
		switch r.URL.Path {
		case blockPath:
			fmt.Fprint(w, block(false, true))
		case "/":
			if params.Get("bucket-region") != "us-east-1" || params.Get("max-buckets") == "" {
				fail(http.StatusBadRequest, "InvalidRequest")
				return
			}
			if params.Get("continuation-token") == "" {
				fmt.Fprint(w, `<ListAllMyBucketsResult><Buckets><Bucket><Name>bucket-blocked</Name><BucketRegion>us-east-1</BucketRegion></Bucket></Buckets><ContinuationToken>more-buckets</ContinuationToken></ListAllMyBucketsResult>`)
			} else {
				fmt.Fprint(w, `<ListAllMyBucketsResult><Buckets><Bucket><Name>bucket-granted</Name><BucketRegion>us-east-1</BucketRegion></Bucket><Bucket><Name>bucket-denied</Name><BucketRegion>us-east-1</BucketRegion></Bucket></Buckets></ListAllMyBucketsResult>`)
			}
		case pointsPath:
			name, next := "point-one", "<NextToken>more-points</NextToken>"
			if params.Get("nextToken") != "" {
				name, next = "point-two", ""
			}
			fmt.Fprintf(w, `<ListAccessPointsResult><AccessPointList><AccessPoint><Name>%s</Name><AccessPointArn>%s%s</AccessPointArn><Bucket>bucket-blocked</Bucket></AccessPoint></AccessPointList>%s</ListAccessPointsResult>`, name, pointARN, name, next)
		case pointsPath + "/point-one", pointsPath + "/point-two":
			name := strings.TrimPrefix(r.URL.Path, pointsPath+"/")
			origin := "Internet"
			if name == "point-two" {
				origin = "VPC"
			}
			fmt.Fprintf(w, `<GetAccessPointResult><Name>%s</Name><AccessPointArn>%s%s</AccessPointArn><Bucket>bucket-blocked</Bucket><BucketAccountId>999999999999</BucketAccountId><NetworkOrigin>%s</NetworkOrigin>%s</GetAccessPointResult>`, name, pointARN, name, origin, block(false, true))
		case pointsPath + "/point-one/policyStatus", pointsPath + "/point-two/policyStatus":
			fmt.Fprintf(w, `<GetAccessPointPolicyStatusResult><PolicyStatus><IsPublic>%t</IsPublic></PolicyStatus></GetAccessPointPolicyStatusResult>`, strings.Contains(r.URL.Path, "point-one"))
		case "/bucket-blocked/prefix/object.txt":
			if !params.Has("acl") {
				fail(http.StatusBadRequest, "InvalidRequest")
				return
			}
			fmt.Fprint(w, `<AccessControlPolicy><Owner><ID>do-not-print</ID></Owner><AccessControlList><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>`)
		case "/bucket-blocked", "/bucket-granted", "/bucket-denied", "/bucket-other-region":
			switch {
			case params.Has("location"):
				if r.URL.Path == "/bucket-other-region" {
					fmt.Fprint(w, `<LocationConstraint>EU</LocationConstraint>`)
				} else {
					fmt.Fprint(w, `<LocationConstraint/>`)
				}
			case params.Has("ownershipControls"):
				fmt.Fprint(w, `<OwnershipControls><Rule><ObjectOwnership>BucketOwnerPreferred</ObjectOwnership></Rule></OwnershipControls>`)
			case params.Has("acl"):
				if r.URL.Path == "/bucket-blocked" {
					fmt.Fprint(w, `<AccessControlPolicy><Owner><ID>do-not-print</ID></Owner><AccessControlList/></AccessControlPolicy>`)
					return
				}
				fmt.Fprint(w, `<AccessControlPolicy><Owner><ID>do-not-print</ID></Owner><AccessControlList><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>http://acs.amazonaws.com/groups/global/AuthenticatedUsers</URI></Grantee><Permission>WRITE</Permission></Grant></AccessControlList></AccessControlPolicy>`)
			case params.Has("publicAccessBlock"):
				if r.URL.Path == "/bucket-blocked" {
					fmt.Fprint(w, block(true, false))
				} else {
					fail(http.StatusNotFound, "NoSuchPublicAccessBlockConfiguration")
				}
			case params.Has("policy"):
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::bucket-blocked/prefix/*","Condition":{"IpAddress":{"aws:SourceIp":["192.0.2.0/24"]}}},{"Effect":"Deny","Principal":"*","Action":"S3:GetObject","Resource":"arn:aws:s3:::bucket-blocked/prefix/object.txt","Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}`)
			case params.Has("policyStatus"):
				switch r.URL.Path {
				case "/bucket-denied":
					fail(http.StatusForbidden, "AccessDenied")
				default:
					fmt.Fprintf(w, `<PolicyStatus><IsPublic>%t</IsPublic></PolicyStatus>`, r.URL.Path == "/bucket-blocked")
				}
			default:
				fail(http.StatusBadRequest, "InvalidRequest")
			}
		default:
			fail(http.StatusBadRequest, "InvalidRequest")
		}
	}))
	defer server.Close()
	path := filepath.Join(dir, "storage-access.yaml")
	const profile = `profiles:
  storage-smoke:
    provider: aws
    credential: {source: env}
    scopes: {accounts: ["123456789012"]}
    regions: [us-east-1]
    services: [storage]
`
	if err := os.WriteFile(path, []byte(profile), 0600); err != nil {
		return err
	}
	type storageOutput struct {
		Status string
		Rows   []struct {
			Kind, Name string
			Attributes map[string]any
		}
		Error  struct{ Code string }
		Errors []struct {
			Code       string
			ResourceID string `json:"resource_id"`
		}
		Stats struct {
			Requests  int32
			Truncated bool
		}
	}
	read := func(wantExit int, command string, args ...string) (storageOutput, error) {
		cmd := run(append([]string{command, "--config", path}, args...)...)
		cmd.Env = append(cmd.Env, "AWS_ACCESS_KEY_ID=test", "AWS_SECRET_ACCESS_KEY=test", "AWS_ENDPOINT_URL="+server.URL, "HTTP_PROXY="+server.URL)
		body, err := cmd.Output()
		var result storageOutput
		if state := cmd.ProcessState; state == nil || state.ExitCode() != wantExit || json.Unmarshal(body, &result) != nil || bytes.Contains(body, []byte("do-not-print")) {
			return result, fmt.Errorf("storage access %s exit or JSON mismatch: %v, stdout %s", command, err, body)
		}
		return result, nil
	}
	const query = `storage_access | scope profile in ("storage-smoke")`
	result, err := read(1, "query", query)
	if err != nil || result.Status != "partial" || !result.Stats.Truncated || result.Stats.Requests != 23 || len(result.Rows) != 5 ||
		len(result.Errors) != 1 || result.Errors[0].Code != "permission_denied" || result.Errors[0].ResourceID != "bucket-denied" {
		return fmt.Errorf("storage scan did not retain all pages and report the denied policy: %+v, %v", result, err)
	}
	byName := map[string]map[string]any{}
	for _, row := range result.Rows {
		byName[row.Name] = row.Attributes
	}
	blocked, granted, point := byName["bucket-blocked"], byName["bucket-granted"], byName["point-two"]
	if blocked["anonymous_read"] != false || blocked["policy_is_public"] != true || blocked["public_access_blocked"] != true ||
		granted["acl_anonymous_list"] != true || granted["acl_authenticated_public_write"] != true || granted["anonymous_read"] != nil ||
		point["anonymous_read"] != false || point["network_origin"] != "VPC" || point["cross_account_bucket"] != true {
		return fmt.Errorf("storage evidence lost ACL, block or access point semantics: %+v", byName)
	}
	result, err = read(1, "query", query+` | where attributes.effective_public_access_block.ignore_public_acls == true`)
	if err != nil || result.Status != "partial" || len(result.Rows) != 1 || result.Rows[0].Name != "bucket-blocked" {
		return fmt.Errorf("effective S3 block flags were not individually queryable: %+v, %v", result, err)
	}
	native := func(wantExit int, operation, params string) (storageOutput, error) {
		return read(wantExit, "native-read", "--profile", "storage-smoke", "--operation", operation, "--params", params)
	}
	result, err = native(0, "aws.s3.get_bucket_access", `{"bucket_name":"bucket-blocked"}`)
	if err != nil || result.Status != "ok" || len(result.Rows) != 1 || result.Rows[0].Attributes["anonymous_read"] != false {
		return fmt.Errorf("native S3 bucket verification failed: %+v, %v", result, err)
	}
	result, err = native(0, "aws.s3control.get_access_point_access", `{"access_point_name":"point-one"}`)
	if err != nil || result.Status != "ok" || len(result.Rows) != 1 || result.Rows[0].Kind != "access_point" || result.Rows[0].Attributes["policy_is_public"] != true {
		return fmt.Errorf("native S3 access point verification failed: %+v, %v", result, err)
	}
	result, err = native(1, "aws.s3.get_bucket_access", `{"bucket_name":"bucket-denied"}`)
	if err != nil || result.Status != "partial" || len(result.Rows) != 1 || result.Rows[0].Attributes["policy_is_public"] != nil {
		return fmt.Errorf("native S3 read lost ACL or reported an unread policy: %+v, %v", result, err)
	}
	result, err = native(0, "aws.s3.get_object_acl_evidence", `{"bucket_name":"bucket-blocked","object_key":"prefix/object.txt"}`)
	if err != nil || result.Status != "ok" || len(result.Rows) != 1 || result.Rows[0].Kind != "object" || result.Rows[0].Attributes["acl_anonymous_read"] != true || result.Rows[0].Attributes["object_ownership"] != "BucketOwnerPreferred" || result.Rows[0].Attributes["anonymous_read"] != nil {
		return fmt.Errorf("explicit object metadata read lost ACL or misrepresented effective access: %+v, %v", result, err)
	}
	for _, test := range []struct {
		ip, transport, decision string
		read                    any
	}{
		{"192.0.2.10", "http", "explicit_deny", false},
		{"192.0.2.10", "https", "allows", nil},
		{"198.51.100.4", "https", "no_match", false},
	} {
		params := fmt.Sprintf(`{"bucket_name":"bucket-blocked","object_key":"prefix/object.txt","client_ip":%q,"transport":%q}`, test.ip, test.transport)
		observed, err := native(0, "aws.s3.get_object_acl_evidence", params)
		if err != nil || len(observed.Rows) != 1 || observed.Rows[0].Attributes["policy_decision"] != test.decision || observed.Rows[0].Attributes["anonymous_read"] != test.read {
			return fmt.Errorf("S3 object eligibility did not combine source, Deny and public ACL blocking: %+v (%v)", observed, err)
		}
	}
	before := productRequests.Load()
	result, err = native(1, "aws.s3.get_bucket_access", `{"bucket_name":"bucket-other-region"}`)
	if err != nil || result.Error.Code != "scope_not_allowed" || productRequests.Load() != before+1 {
		return fmt.Errorf("native S3 read did not stop at a region mismatch: %+v, %v", result, err)
	}
	wrongAccount.Store(true)
	before = productRequests.Load()
	result, err = read(1, "query", query)
	if err != nil || result.Status != "failed" || len(result.Errors) != 1 || result.Errors[0].Code != "scope_not_allowed" || productRequests.Load() != before {
		return fmt.Errorf("storage scan did not stop at a caller account mismatch: %+v, %v", result, err)
	}
	if err := os.WriteFile(path, []byte("limits: {max_provider_requests: 5}\n"+profile), 0600); err != nil {
		return err
	}
	result, err = native(1, "aws.s3.get_bucket_access", `{"bucket_name":"bucket-blocked"}`)
	if err != nil || result.Error.Code != "query_budget_exceeded" || productRequests.Load() != before {
		return fmt.Errorf("native S3 read exceeded its configured request budget: %+v, %v", result, err)
	}
	checks = append(checks, "AWS S3 bucket/access point pages, scoped partial results, block semantics and standalone native verification")
	return nil
}
