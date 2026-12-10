package provider

import (
	"reflect"
	"testing"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
)

func TestAzureIAMTargetsSubscriptionOnce(t *testing.T) {
	a := newScopedAdapter(registryAdapter{provider: model.ProviderAzure}, config.Profile{Regions: []string{"eastus2", "westus2"}}).(*scopedAdapter)
	for _, requested := range [][]string{nil, {"eastus2", "westus2"}} {
		got, err := a.TargetRegions(model.SourceIAM, requested)
		if err != nil || !reflect.DeepEqual(got, []string{""}) {
			t.Fatalf("IAM targets = %v, %v; want one global target", got, err)
		}
	}
	got, err := a.TargetRegions(model.SourceResources, nil)
	if err != nil || !reflect.DeepEqual(got, []string{"eastus2", "westus2", "global"}) {
		t.Fatalf("resource targets = %v, %v; want configured regions and global resources", got, err)
	}
	if _, err := a.TargetRegions(model.SourceIAM, []string{"unconfigured"}); err == nil {
		t.Fatal("IAM accepted a region outside the profile")
	}
}

func TestGCPSelectedScopeWithSameNumericID(t *testing.T) {
	a := newScopedAdapter(rowsAdapter{registryAdapter: registryAdapter{provider: model.ProviderGCP}, page: Page{Rows: []map[string]any{
		{"id": "in-project", "scope": map[string]any{"project_id": "42"}},
		{"id": "in-org", "scope": map[string]any{"organization_id": "42"}},
		{"id": "in-folder", "scope": map[string]any{"folder_ids": []string{"folders/42"}}},
		{"id": "wrong-kind", "scope": map[string]any{"folder_ids": []any{"organizations/42"}, "project_id": "folders/42"}},
	}}}, config.Profile{Scopes: config.Scopes{Projects: []string{"42"}, Organizations: []string{"42"}}, Options: map[string]string{"asset_scope": "folders/42"}})
	for scope, want := range map[string]string{"projects/42": "in-project", "organizations/42": "in-org", "folders/42": "in-folder"} {
		page, err := a.Query(t.Context(), QueryRequest{Source: model.SourceResources, Accounts: []string{scope}})
		if err != nil || page.Scanned != 4 || len(page.Rows) != 1 || page.Rows[0]["id"] != want {
			t.Errorf("%s: %+v, %v", scope, page, err)
		}
	}
}
