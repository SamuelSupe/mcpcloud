package config

import (
	"testing"

	"github.com/SamuelSupe/cloudinquire/internal/model"
)

func TestGCPConfigValidateRejectsInjectionAndTraversal(t *testing.T) {
	base := func(enabled bool, opts map[string]string) Config {
		cfg := Default()
		cfg.Profiles["gcp-test"] = Profile{
			Provider:   model.ProviderGCP,
			Enabled:    &enabled,
			Credential: Credential{Source: "default"},
			Scopes:     Scopes{Projects: []string{"demo-proj"}},
			Options:    opts,
		}
		return cfg
	}

	badCases := []struct {
		name    string
		enabled bool
		opts    map[string]string
	}{
		{name: "sqli_billing_table_disabled", enabled: false, opts: map[string]string{"billing_table": "proj.ds.tbl` UNION SELECT 1--"}},
		{name: "two_part_billing_table", enabled: true, opts: map[string]string{"billing_table": "proj.ds"}},
		{name: "dotdot_asset_scope", enabled: false, opts: map[string]string{"asset_scope": "projects/.."}},
		{name: "dot_asset_scope", enabled: true, opts: map[string]string{"asset_scope": "projects/."}},
		{name: "non_numeric_audit_folder", enabled: false, opts: map[string]string{"audit_folder_ids": "123,abc"}},
		{name: "invalid_billing_project", enabled: true, opts: map[string]string{"billing_project": "proj;drop"}},
		{name: "invalid_billing_location", enabled: true, opts: map[string]string{"billing_location": "../us"}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := base(tc.enabled, tc.opts).Validate(); err == nil {
				t.Fatalf("Validate() accepted invalid GCP options %v (enabled=%v)", tc.opts, tc.enabled)
			}
		})
	}

	good := base(true, map[string]string{
		"asset_scope":      "projects/example.com:my-proj-1",
		"audit_folder_ids": "123456, 789012",
		"billing_table":    "my_proj.billing_ds.gcp_billing_export_v1",
		"billing_project":  "my-proj-1",
		"billing_location": "US",
	})
	if err := good.Validate(); err != nil {
		t.Fatalf("Validate() rejected valid GCP config: %v", err)
	}
}
