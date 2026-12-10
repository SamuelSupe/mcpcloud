package gcp

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"os"
	"path/filepath"
	"testing"
)

func BenchmarkGCPHTTPClientRepeated(b *testing.B) {
	dir := b.TempDir()
	credPath := filepath.Join(dir, "adc.json")
	if err := os.WriteFile(credPath, []byte(`{"type":"authorized_user","client_id":"id","client_secret":"secret","refresh_token":"tok"}`), 0600); err != nil {
		b.Fatal(err)
	}
	b.Setenv("BENCH_GCP_ADC", credPath)
	a := newGCPAdapter("gcp-prod", config.Profile{
		Provider: model.ProviderGCP,
		Credential: config.Credential{
			Source: "env",
			Env:    map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": "BENCH_GCP_ADC"},
		},
	})
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := a.httpClient(ctx); err != nil {
			b.Fatal(err)
		}
	}
}
