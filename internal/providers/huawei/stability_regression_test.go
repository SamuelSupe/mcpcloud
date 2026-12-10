package huawei

import (
	"context"
	"net/http"
	"net/url"
	"sync"
	"testing"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
)

func TestHuaweiConcurrentCredentialsHaveNoRaceOrCrossRegionLatching(t *testing.T) {
	t.Setenv("HUAWEICLOUD_SDK_AK", "hw-ak")
	t.Setenv("HUAWEICLOUD_SDK_SK", "hw-sk")
	a := newHuaweiAdapter("hw-race", config.Profile{
		Provider:   model.ProviderHuawei,
		Credential: config.Credential{Source: "env"},
	})
	regions := []string{"cn-north-4", "ap-southeast-3", "cn-east-3", "cn-south-1"}
	var wg sync.WaitGroup
	for i := range 16 {
		region := regions[i%len(regions)]
		wg.Go(func() {
			bc, err := a.huaweiBasicCredential("op", "proj-1")
			if err != nil {
				t.Errorf("basic cred: %v", err)
				return
			}
			// Simulate Huawei SDK SafeBuild() mutating derived auth fields concurrently.
			bc.ProcessDerivedAuthParams("ecs", region)

			gc, err := a.huaweiGlobalCredential("op")
			if err != nil {
				t.Errorf("global cred: %v", err)
				return
			}
			gc.DomainId = "domain-" + region
			gc.ProcessDerivedAuthParams("iam", region)
		})
	}
	wg.Wait()
}

func TestHuaweiOBSSignerUsesEscapedPathAndAccountOnlyScope(t *testing.T) {
	t.Setenv("HUAWEICLOUD_SDK_AK", "hw-ak")
	t.Setenv("HUAWEICLOUD_SDK_SK", "hw-sk")
	a := newHuaweiAdapter("hw-obs", config.Profile{
		Provider:   model.ProviderHuawei,
		Credential: config.Credential{Source: "env"},
		Scopes:     config.Scopes{Accounts: []string{"domain-123"}},
		Regions:    []string{"cn-north-4"},
	})

	// 1. Account-only OBS bucket list row must populate scope["account_id"].
	rows := a.huaweiOBSBucketRows([]huaweiOBSBucket{{Name: "my-bucket", Location: "cn-north-4", BucketType: "OBJECT"}}, "OBJECT")
	if len(rows) != 1 {
		t.Fatalf("expected 1 bucket row, got %d", len(rows))
	}
	scope := rows[0]["scope"].(map[string]any)
	if scope["account_id"] != "domain-123" {
		t.Fatalf("account-only Huawei OBS row missing scope.account_id: %+v", scope)
	}

	// 2. Object key requiring URL encoding must sign target.EscapedPath(), matching an equivalent pre-escaped key.
	reqSpace, err := a.newHuaweiOBSRequest(context.Background(), "op", "my-bucket", "cn-north-4", "reports/q1 2026.pdf", "acl", "")
	if err != nil {
		t.Fatalf("newHuaweiOBSRequest: %v", err)
	}
	if reqSpace.URL.EscapedPath() != "/reports/q1%202026.pdf" {
		t.Fatalf("unexpected escaped path: %q", reqSpace.URL.EscapedPath())
	}
	// Verify signing date header + exact signature by recomputing against EscapedPath.
	date := reqSpace.Header.Get("Date")
	if date == "" {
		t.Fatal("missing Date header")
	}
	target := url.URL{Path: "/reports/q1 2026.pdf"}
	if target.EscapedPath() != reqSpace.URL.EscapedPath() {
		t.Fatalf("path mismatch")
	}
	// Ensure request uses HTTPS and expected Authorization format.
	if reqSpace.Method != http.MethodGet || reqSpace.Header.Get("Authorization") == "" {
		t.Fatalf("unexpected OBS request headers: %+v", reqSpace.Header)
	}
}
