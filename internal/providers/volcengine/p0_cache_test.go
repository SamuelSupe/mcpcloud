package volcengine

import (
	"testing"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
)

func TestVolcengineSessionCachedAndRedirectDisabled(t *testing.T) {
	t.Setenv("VOLCENGINE_ACCESS_KEY_ID", "ve-ak")
	t.Setenv("VOLCENGINE_SECRET_ACCESS_KEY", "ve-sk")

	ve := newVolcengineAdapter("ve", config.Profile{Provider: model.ProviderVolcengine, Credential: config.Credential{Source: "env"}})
	s1, err := ve.session("cn-beijing", "op")
	if err != nil {
		t.Fatalf("ve1: %v", err)
	}
	s2, err := ve.session("cn-beijing", "op")
	if err != nil || s1 != s2 {
		t.Fatalf("volcengine session not cached: %p vs %p err=%v", s1, s2, err)
	}
	if s1.Config.HTTPClient == nil || s1.Config.HTTPClient.CheckRedirect == nil {
		t.Fatal("volcengine session must use redirect-disabled SafeHTTPClient")
	}
}

func BenchmarkVolcengineSessionCached(b *testing.B) {
	b.Setenv("VOLCENGINE_ACCESS_KEY_ID", "ve-ak")
	b.Setenv("VOLCENGINE_SECRET_ACCESS_KEY", "ve-sk")
	ve := newVolcengineAdapter("ve", config.Profile{Provider: model.ProviderVolcengine, Credential: config.Credential{Source: "env"}})
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := ve.session("cn-beijing", "op"); err != nil {
			b.Fatal(err)
		}
	}
}
