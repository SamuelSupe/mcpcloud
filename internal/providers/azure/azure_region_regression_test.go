package azure

import (
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"testing"
	"time"
)

func TestAzureDisplayRegionNormalized(t *testing.T) {
	for input, want := range map[string]string{"Southeast Asia": "southeastasia", "West US 2": "westus2", "eastus2": "eastus2"} {
		row := shared.BaseRow(model.ProviderAzure, "test", "id", "name", "db", "db", input, "sub", time.Now())
		if row["region"] != want {
			t.Fatalf("region %q: got %v want %s", input, row["region"], want)
		}
	}
	row := shared.BaseRow(model.ProviderGCP, "test", "id", "name", "db", "db", "asia-southeast1", "project", time.Now())
	if row["region"] != "asia-southeast1" {
		t.Fatal("GCP region changed")
	}
}
