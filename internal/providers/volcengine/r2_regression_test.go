package volcengine

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	volctos "github.com/volcengine/ve-tos-golang-sdk/v2/tos"
	"github.com/volcengine/volcengine-go-sdk/service/vpc"
	volc "github.com/volcengine/volcengine-go-sdk/volcengine"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func TestVolcengineNetworkRulesPrefixListAnySourceAndAllNilPorts(t *testing.T) {
	attrs := volcengineRuleAttributes(&volcengineGroupPermission{
		PermissionForDescribeSecurityGroupAttributesOutput: vpc.PermissionForDescribeSecurityGroupAttributesOutput{
			Direction:       volc.String("ingress"),
			Policy:          volc.String("accept"),
			Protocol:        volc.String("all"),
			PrefixListId:    volc.String("pl-internet"),
			PrefixListCidrs: []*string{volc.String("0.0.0.0/0")},
		},
	})
	if attrs == nil {
		t.Fatal("expected valid rule attributes, got nil")
	}
	if attrs["any_source_address"] != true {
		t.Fatalf("any_source_address = %#v, want true for prefix list with 0.0.0.0/0", attrs["any_source_address"])
	}
	if attrs["port_from"] != 0 || attrs["port_to"] != 65535 {
		t.Fatalf("all-protocol nil ports = %v..%v, want 0..65535", attrs["port_from"], attrs["port_to"])
	}
}

type r2TOSStub struct {
	ownerID        string
	versioningRead bool
}

func (s *r2TOSStub) GetBucketInfo(_ context.Context, in *volctos.GetBucketInfoInput) (*volctos.GetBucketInfoOutput, error) {
	return &volctos.GetBucketInfoOutput{Bucket: volctos.BucketInfo{Name: in.Bucket, Location: "cn-beijing"}}, nil
}
func (s *r2TOSStub) GetBucketACL(context.Context, *volctos.GetBucketACLInput) (*volctos.GetBucketACLOutput, error) {
	return &volctos.GetBucketACLOutput{Owner: volctos.Owner{ID: s.ownerID}}, nil
}
func (s *r2TOSStub) GetBucketVersioning(context.Context, *volctos.GetBucketVersioningInput) (*volctos.GetBucketVersioningOutputV2, error) {
	s.versioningRead = true
	return &volctos.GetBucketVersioningOutputV2{}, nil
}
func (s *r2TOSStub) GetBucketLifecycle(context.Context, *volctos.GetBucketLifecycleInput) (*volctos.GetBucketLifecycleOutput, error) {
	return &volctos.GetBucketLifecycleOutput{}, nil
}
func (s *r2TOSStub) GetBucketStat(context.Context, *volctos.GetBucketStatInput) (*volctos.GetBucketStatOutput, error) {
	return &volctos.GetBucketStatOutput{}, nil
}
func (s *r2TOSStub) Close() {}

type r2VolcRT func(*http.Request) (*http.Response, error)

func (f r2VolcRT) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestVolcengineTOSOwnerVerificationEncryption404AndAuditService(t *testing.T) {
	t.Setenv("VOLCENGINE_ACCESS_KEY_ID", "volc-ak")
	t.Setenv("VOLCENGINE_SECRET_ACCESS_KEY", "volc-sk")

	prevDetail := newVolcengineTOSDetailClient
	t.Cleanup(func() { newVolcengineTOSDetailClient = prevDetail })

	stub := &r2TOSStub{ownerID: "9999999999"} // foreign owner
	newVolcengineTOSDetailClient = func(config.Profile, string, string) (volcengineTOSDetailAPI, error) {
		return stub, nil
	}

	a := &volcengineAdapter{
		name: "volc-sec",
		profile: config.Profile{
			Provider:   model.ProviderVolcengine,
			Credential: config.Credential{Source: "env"},
			Scopes:     config.Scopes{Accounts: []string{"2000000001"}},
			Regions:    []string{"cn-beijing"},
			Services:   []string{"tos"},
		},
	}

	if _, err := a.NativeRead(context.Background(), provider.NativeRequest{
		Operation: volcengineTOSConfigurationOperation,
		Region:    "cn-beijing",
		Params:    map[string]any{"bucket_name": "foreign-bucket"},
	}); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("get_bucket_configuration foreign owner err = %v, want scope_not_allowed", err)
	}
	if stub.versioningRead {
		t.Fatal("get_bucket_configuration continued issuing API calls after owner mismatch")
	}

	if _, err := a.NativeRead(context.Background(), provider.NativeRequest{
		Operation: "volcengine.tos.get_bucket_info",
		Region:    "cn-beijing",
		Params:    map[string]any{"bucket_name": "foreign-bucket"},
	}); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("get_bucket_info foreign owner err = %v, want scope_not_allowed", err)
	}

	// Default unencrypted bucket returns 404 from GetBucketEncryption -> evidence=not_configured, no incomplete error.
	origRT := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = origRT })
	http.DefaultTransport = r2VolcRT(func(req *http.Request) (*http.Response, error) {
		jsonResp := func(status int, body string) *http.Response {
			return &http.Response{
				StatusCode: status,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
			}
		}
		q := req.URL.RawQuery
		switch {
		case q == "" && req.URL.Host == "tos-cn-beijing.volces.com":
			return jsonResp(200, `{"Owner":{"ID":"2000000001"},"Buckets":[{"Name":"unencrypted-bucket","Location":"cn-beijing"}]}`), nil
		case strings.Contains(q, "acl"):
			return jsonResp(200, `{"Owner":{"ID":"2000000001"},"Grants":[],"BucketAclDelivered":false}`), nil
		case strings.Contains(q, "policy"):
			return jsonResp(404, `{"Code":"NoSuchBucketPolicy","Message":"no policy"}`), nil
		case strings.Contains(q, "encryption"):
			return jsonResp(404, `{"Code":"NoSuchBucketEncryption","Message":"no encryption"}`), nil
		default:
			return jsonResp(404, `{"Code":"Unknown"}`), nil
		}
	})
	page, err := a.NativeRead(context.Background(), provider.NativeRequest{
		Operation: provider.VolcengineBucketAccessOperation,
		Region:    "cn-beijing",
		Params:    map[string]any{"bucket_name": "unencrypted-bucket"},
	})
	if err != nil || page.Incomplete != nil || len(page.Rows) != 1 {
		t.Fatalf("TOS 404 encryption page err=%v incomplete=%v rows=%d", err, page.Incomplete, len(page.Rows))
	}
	ev := page.Rows[0]["attributes"].(map[string]any)["evidence"].(map[string]any)
	if ev["default_encryption"] != "not_configured" {
		t.Fatalf("default_encryption evidence = %#v, want not_configured", ev)
	}

	// Disallowed audit service rejected before calling upstream.
	if _, err := a.NativeRead(context.Background(), provider.NativeRequest{
		Operation: shared.VolcengineAuditOperation,
		Region:    "cn-beijing",
		Params:    map[string]any{"trail_name": "main"},
	}); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("volcengine audit disallowed service err = %v, want scope_not_allowed", err)
	}
}
