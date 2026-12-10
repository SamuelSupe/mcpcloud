package providers

import (
	"context"
	"testing"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

// TestRegisteredProvidersContract verifies every compiled cloud adapter passes
// basic Provider/Profile/Operations/Capabilities/Readiness contracts regardless
// of which no_<cloud> build tags are active, and excluded clouds fail closed.
func TestRegisteredProvidersContract(t *testing.T) {
	registered := provider.RegisteredProviders()
	regSet := make(map[model.Provider]bool, len(registered))
	for _, cloud := range registered {
		regSet[cloud] = true
		if !provider.HasFactory(cloud) {
			t.Fatalf("RegisteredProviders included %s but HasFactory is false", cloud)
		}
		profile := config.Profile{Provider: cloud}
		if cloud == model.ProviderGCP {
			profile.Scopes.Organizations = []string{"12345"}
		}
		adapter, err := provider.NewAdapter(string(cloud)+"-contract", profile)
		if err != nil {
			t.Fatalf("NewAdapter(%s) error = %v", cloud, err)
		}
		if adapter.Provider() != cloud || adapter.Profile() != string(cloud)+"-contract" {
			t.Fatalf("adapter identity mismatch: provider=%s profile=%s", adapter.Provider(), adapter.Profile())
		}
		if len(adapter.Operations()) == 0 {
			t.Fatalf("compiled provider %s registered 0 operations", cloud)
		}
		if len(adapter.Capabilities()) == 0 {
			t.Fatalf("compiled provider %s advertised 0 capabilities", cloud)
		}
		_ = adapter.Readiness(context.Background())
	}

	// Any provider excluded via no_<cloud> build tag must fail closed on both
	// NewAdapter and DiscoverSetup.
	for _, cloud := range model.Providers {
		if regSet[cloud] {
			continue
		}
		if _, err := provider.NewAdapter("excluded", config.Profile{Provider: cloud}); err == nil {
			t.Fatalf("excluded provider %s unexpectedly constructed an adapter", cloud)
		}
		if _, err := DiscoverSetup(context.Background(), config.Profile{Provider: cloud}); err == nil {
			t.Fatalf("excluded provider %s unexpectedly succeeded in DiscoverSetup", cloud)
		}
	}
}
