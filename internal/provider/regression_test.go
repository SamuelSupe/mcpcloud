package provider

import (
	"context"
	"testing"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
)

func TestPlanResourcePostureGCPZonalClusterAndOrgScope(t *testing.T) {
	coverage := ResourcePostureCoverage(model.ProviderGCP)

	// 1. Zonal GKE cluster on project-scoped profile.
	zonalCluster := map[string]any{
		"id":     "//container.googleapis.com/projects/my-proj/zones/us-central1-a/clusters/c1",
		"region": "us-central1",
		"scope":  map[string]any{"project_id": "my-proj"},
		"native": map[string]any{"resource_type": "container.googleapis.com/Cluster"},
	}
	read, err := PlanResourcePosture(coverage, model.ProviderGCP, zonalCluster)
	if err != nil {
		t.Fatalf("zonal GKE cluster failed PlanResourcePosture: %v", err)
	}
	if read.Request.Params["location"] != "us-central1-a" || read.Request.Params["cluster"] != "c1" {
		t.Fatalf("unexpected zonal GKE plan: %+v", read)
	}

	// 2. Org-scoped Compute VM where scope.project_id is numeric project number while id embeds string project ID.
	orgVM := map[string]any{
		"id":     "//compute.googleapis.com/projects/my-string-proj/zones/us-central1-a/instances/vm-1",
		"region": "us-central1",
		"scope":  map[string]any{"project_id": "123456789012", "organization_id": "999999"},
		"native": map[string]any{"resource_type": "compute.googleapis.com/Instance"},
	}
	read, err = PlanResourcePosture(coverage, model.ProviderGCP, orgVM)
	if err != nil {
		t.Fatalf("org-scoped GCP VM failed PlanResourcePosture: %v", err)
	}
	if read.Request.Params["project_id"] != "my-string-proj" || read.Request.Params["instance"] != "vm-1" {
		t.Fatalf("unexpected org-scoped VM plan: %+v", read)
	}

	// 3. Project-scoped profile with mismatched project must still be rejected.
	mismatchedVM := map[string]any{
		"id":     "//compute.googleapis.com/projects/other-proj/zones/us-central1-a/instances/vm-1",
		"region": "us-central1",
		"scope":  map[string]any{"project_id": "123456789012"},
		"native": map[string]any{"resource_type": "compute.googleapis.com/Instance"},
	}
	if _, err := PlanResourcePosture(coverage, model.ProviderGCP, mismatchedVM); err == nil {
		t.Fatal("expected mismatching project without org/folder scope to be rejected")
	}
}

type stubHuaweiAdapter struct{}

func (stubHuaweiAdapter) Provider() model.Provider   { return model.ProviderHuawei }
func (stubHuaweiAdapter) Profile() string            { return "hw-dual" }
func (stubHuaweiAdapter) Capabilities() []Capability { return nil }
func (stubHuaweiAdapter) Operations() []Operation    { return nil }
func (stubHuaweiAdapter) Readiness(context.Context) model.ProfileStatus {
	return model.ProfileStatus{Ready: true}
}
func (stubHuaweiAdapter) Query(context.Context, QueryRequest) (Page, error) { return Page{}, nil }
func (stubHuaweiAdapter) NativeRead(_ context.Context, req NativeRequest) (Page, error) {
	return Page{
		Requests: 1,
		Scanned:  1,
		Rows: []map[string]any{{
			"id":      "pol-1",
			"service": "iam",
			"region":  "global",
			"scope":   map[string]any{"account_id": "domain-123"},
		}},
	}, nil
}

func TestScopedAdapterHuaweiAccountScopedIAMPreservesRows(t *testing.T) {
	p := config.Profile{
		Provider: model.ProviderHuawei,
		Scopes: config.Scopes{
			Accounts: []string{"domain-123"},
			Projects: []string{"project-abc"},
		},
		Regions: []string{"cn-north-4"},
	}
	scoped := newScopedAdapter(stubHuaweiAdapter{}, p)
	for _, op := range []string{HuaweiIAMPolicyVersionOperation, HuaweiIAMAuthorizationSchemaOperation} {
		page, err := scoped.NativeRead(context.Background(), NativeRequest{Operation: op})
		if err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		if len(page.Rows) != 1 {
			t.Fatalf("%s on dual-scoped Huawei profile dropped rows: %+v", op, page)
		}
	}
}
