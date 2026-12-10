package setup

import (
	"context"
	"testing"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/probe"
)

type stubDoctorRunner struct {
	report probe.Report
}

func (s stubDoctorRunner) Run(context.Context, []string) (probe.Report, error) {
	return s.report, nil
}

func TestDoctorMultiRegionProbeFailureIsNotReady(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "ak")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "sk")
	cfg := config.Default()
	enabled := true
	cfg.Profiles["aws-multi"] = config.Profile{
		Provider:   model.ProviderAWS,
		Enabled:    &enabled,
		Credential: config.Credential{Source: "env"},
		Scopes:     config.Scopes{Accounts: []string{"123456789012"}},
		Regions:    []string{"us-east-1", "ap-southeast-1"},
	}
	// Simulate region 1 succeeding (Authenticated=true) and region 2 failing with permission_denied.
	runner := stubDoctorRunner{
		report: probe.Report{
			Status: probe.StatusNotReady,
			Profiles: []probe.ProfileResult{{
				Profile:        "aws-multi",
				Provider:       model.ProviderAWS,
				Status:         probe.StatusNotReady,
				Authenticated:  true,
				ScopeVerified:  false,
				IdentityStatus: "authenticated_probe_failed",
				Operation:      "aws.resourceexplorer.search",
				Error:          &probe.SafeError{Code: "permission_denied", Operation: "aws.resourceexplorer.search"},
			}},
		},
	}

	report, err := Diagnose(context.Background(), cfg, []string{"aws-multi"}, false, runner)
	if err != nil {
		t.Fatalf("Diagnose: %v", err)
	}
	if report.Status != probe.StatusNotReady {
		t.Fatalf("report.Status = %q, want not_ready", report.Status)
	}
	if len(report.Profiles) != 1 || report.Profiles[0].Status != probe.StatusNotReady {
		t.Fatalf("profile status = %+v, want not_ready", report.Profiles)
	}
	foundFail := false
	for _, chk := range report.Profiles[0].Checks {
		if chk.Name == "cloud_access" && chk.Status == "fail" {
			foundFail = true
		}
	}
	if !foundFail {
		t.Fatalf("expected cloud_access check to fail on multi-region probe error, got %+v", report.Profiles[0].Checks)
	}
}
