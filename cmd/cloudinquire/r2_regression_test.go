package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLIRejectsPositionalArgsAndEmptyConfig(t *testing.T) {
	if err := validateConfig([]string{"/tmp/does-not-exist.yaml"}); err == nil || !strings.Contains(err.Error(), "positional") {
		t.Fatalf("validateConfig positional arg err = %v, want positional rejection", err)
	}
	if err := serve([]string{"/tmp/x.yaml", "--transport", "http"}); err == nil || !strings.Contains(err.Error(), "positional") {
		t.Fatalf("serve positional arg err = %v, want positional rejection", err)
	}
	if err := probeProfile([]string{"extra", "--all"}); err == nil || !strings.Contains(err.Error(), "positional") {
		t.Fatalf("probeProfile positional arg err = %v, want positional rejection", err)
	}

	for name, fn := range map[string]func() error{
		"validate-config": func() error { return validateConfig([]string{"--config", ""}) },
		"serve":           func() error { return serve([]string{"--config", ""}) },
		"probe-profile":   func() error { return probeProfile([]string{"--config", "", "--all"}) },
		"doctor":          func() error { return doctor([]string{"--config", "", "--offline"}, &bytes.Buffer{}) },
		"client-config":   func() error { return clientConfig([]string{"--config", ""}, &bytes.Buffer{}) },
	} {
		if err := fn(); err == nil || !strings.Contains(err.Error(), "--config path is empty") {
			t.Fatalf("%s --config \"\" err = %v, want --config path is empty", name, err)
		}
	}
}
