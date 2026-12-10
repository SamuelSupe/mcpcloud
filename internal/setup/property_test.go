package setup

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
)

// Property 16: PlanConfiguration + ApplyConfiguration satisfies CAS revision integrity:
// any external modification between Plan and Apply causes Apply to fail with
// ErrConfigurationChanged without altering the file; an unmodified file applies atomically
// while preserving all prior profiles.
func TestPropertyPlanApplyCASIntegrity(t *testing.T) {
	rng := rand.New(rand.NewPCG(16, 32))
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	for i := range 25 {
		req := ConfigurationRequest{
			Name: fmt.Sprintf("prof-%d", i),
			Profile: config.Profile{
				Provider:   model.ProviderGCP,
				Credential: config.Credential{Source: "default"},
				Scopes:     config.Scopes{Projects: []string{fmt.Sprintf("proj-%d", i)}},
				Regions:    []string{"us-central1"},
				Services:   []string{"compute"},
			},
		}
		plan, _, err := PlanConfiguration(path, req)
		if err != nil {
			t.Fatalf("iter %d PlanConfiguration error: %v", i, err)
		}
		if rng.IntN(2) == 0 && i > 0 {
			// Mutate file with a harmless comment between Plan and Apply; CAS must reject stale plan.
			orig, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			mutated := append(append([]byte(nil), orig...), []byte(fmt.Sprintf("# edit-%d\n", i))...)
			if err := os.WriteFile(path, mutated, 0600); err != nil {
				t.Fatal(err)
			}
			_, applyErr := ApplyConfiguration(path, req, plan.ID)
			if !errors.Is(applyErr, ErrConfigurationChanged) {
				t.Fatalf("iter %d stale Apply error = %v, want ErrConfigurationChanged", i, applyErr)
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(after, mutated) {
				t.Fatalf("iter %d stale Apply modified the file", i)
			}
			// Re-plan against new revision and apply cleanly.
			plan, _, err = PlanConfiguration(path, req)
			if err != nil {
				t.Fatalf("iter %d re-plan error: %v", i, err)
			}
		}
		if _, err := ApplyConfiguration(path, req, plan.ID); err != nil {
			t.Fatalf("iter %d ApplyConfiguration error: %v", i, err)
		}
		cfg, err := config.LoadRequired(path)
		if err != nil {
			t.Fatalf("iter %d LoadRequired error: %v", i, err)
		}
		if len(cfg.Profiles) != i+1 {
			t.Fatalf("iter %d profiles=%d, want %d", i, len(cfg.Profiles), i+1)
		}
	}
}
