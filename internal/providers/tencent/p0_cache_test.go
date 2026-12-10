package tencent

import (
	"testing"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
)

func TestTencentClientCachedAndNormalization(t *testing.T) {
	t.Setenv("TENCENTCLOUD_SECRET_ID", "tc-id")
	t.Setenv("TENCENTCLOUD_SECRET_KEY", "tc-key")

	tc := newTencentAdapter("tc", config.Profile{Provider: model.ProviderTencent, Credential: config.Credential{Source: "env"}})
	tc1, err := tc.tencentClient("vpc.tencentcloudapi.com", "ap-guangzhou", "op")
	if err != nil {
		t.Fatalf("tc1: %v", err)
	}
	tc2, err := tc.tencentClient("vpc.tencentcloudapi.com", "ap-guangzhou", "op")
	if err != nil || tc1 != tc2 {
		t.Fatalf("tencent client not cached: %p vs %p err=%v", tc1, tc2, err)
	}

	for _, tt := range []struct {
		resourceType string
		want         string
	}{
		{resourceType: "qcs::cvm", want: "cvm"},
		{resourceType: "qcs::cos", want: "cos"},
		{resourceType: "malformed", want: "cloudrc"},
	} {
		if got := tencentService(tt.resourceType); got != tt.want {
			t.Errorf("tencentService(%q) = %q, want %q", tt.resourceType, got, tt.want)
		}
	}
}

func BenchmarkTencentClientCached(b *testing.B) {
	b.Setenv("TENCENTCLOUD_SECRET_ID", "tc-id")
	b.Setenv("TENCENTCLOUD_SECRET_KEY", "tc-key")
	tc := newTencentAdapter("tc", config.Profile{Provider: model.ProviderTencent, Credential: config.Credential{Source: "env"}})
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := tc.tencentClient("vpc.tencentcloudapi.com", "ap-guangzhou", "op"); err != nil {
			b.Fatal(err)
		}
	}
}
