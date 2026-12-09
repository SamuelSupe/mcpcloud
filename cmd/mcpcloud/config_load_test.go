package main

import (
	"path/filepath"
	"testing"
)

func TestExplicitMissingConfigPathFailsFast(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.yaml")
	if _, err := load(missing); err == nil {
		t.Fatalf("load(%q) succeeded, expected error for missing explicit config", missing)
	}
	if err := validateConfig([]string{"--config", missing}); err == nil {
		t.Fatalf("validateConfig(--config %q) succeeded, expected error", missing)
	}
}
