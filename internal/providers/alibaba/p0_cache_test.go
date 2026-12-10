package alibaba

import (
	"context"
	"testing"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
)

func TestAlibabaClientsIsolatedAndDefaultChainSafe(t *testing.T) {
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_ID", "ali-ak")
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "ali-sk")

	ctx := context.Background()
	ali := newAlibabaAdapter("ali", config.Profile{Provider: model.ProviderAlibaba, Credential: config.Credential{Source: "env"}})
	cms1, err := ali.cmsClient(ctx, "cn-hangzhou")
	if err != nil {
		t.Fatalf("ali cms1: %v", err)
	}
	cms2, err := ali.cmsClient(ctx, "cn-hangzhou")
	if err != nil || cms1 == cms2 {
		t.Fatalf("ali cms clients must be isolated per call to avoid SDK Timeout race: %p vs %p err=%v", cms1, cms2, err)
	}
	bss1, err := ali.bssClient(ctx)
	if err != nil {
		t.Fatalf("ali bss1: %v", err)
	}
	bss2, err := ali.bssClient(ctx)
	if err != nil || bss1 == bss2 {
		t.Fatalf("ali bss clients must be isolated per call to avoid SDK Timeout race: %p vs %p err=%v", bss1, bss2, err)
	}

	// Non-env (default) credentials must never panic in any Alibaba SDK constructor.
	defaultProfile := config.Profile{Provider: model.ProviderAlibaba, Credential: config.Credential{Source: "default"}}
	defAli := newAlibabaAdapter("ali-default", defaultProfile)
	if _, err := defAli.cmsClient(ctx, "cn-hangzhou"); err != nil {
		t.Fatalf("default cmsClient error: %v", err)
	}
	if _, err := defAli.bssClient(ctx); err != nil {
		t.Fatalf("default bssClient error: %v", err)
	}
	if _, err := newAlibabaRDSDetailClient(defaultProfile, "cn-hangzhou"); err != nil {
		t.Fatalf("default rds client error: %v", err)
	}
	if _, err := newAlibabaCSDetailClient(defaultProfile, "cn-hangzhou"); err != nil {
		t.Fatalf("default cs client error: %v", err)
	}
	if _, err := newAlibabaECSDetailClient(defaultProfile, "cn-hangzhou"); err != nil {
		t.Fatalf("default ecs client error: %v", err)
	}
	if _, err := newAlibabaPolarDBDetailClient(defaultProfile, "cn-hangzhou"); err != nil {
		t.Fatalf("default polardb client error: %v", err)
	}
	if _, err := newAlibabaRedisDetailClient(defaultProfile, "cn-hangzhou"); err != nil {
		t.Fatalf("default redis client error: %v", err)
	}
}

func BenchmarkAlibabaClientCached(b *testing.B) {
	b.Setenv("ALIBABA_CLOUD_ACCESS_KEY_ID", "ali-ak")
	b.Setenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "ali-sk")
	ali := newAlibabaAdapter("ali", config.Profile{Provider: model.ProviderAlibaba, Credential: config.Credential{Source: "env"}})
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := ali.cmsClient(ctx, "cn-hangzhou"); err != nil {
			b.Fatal(err)
		}
	}
}
