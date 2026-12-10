package azure

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func TestAzureNormalizationAndInstanceDetailRows(t *testing.T) {
	item := map[string]any{
		"id":             "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-1",
		"type":           "Microsoft.Compute/virtualMachines",
		"name":           "vm-1",
		"location":       "eastasia",
		"subscriptionId": "sub-1",
		"resourceGroup":  "rg",
		"tags":           map[string]any{"env": "test"},
		"properties":     map[string]any{"provisioningState": "Succeeded"},
	}
	row := (&azureAdapter{name: "azure-prod"}).azureRow(item, shared.StableObservedTime)
	if row["provider"] != string(model.ProviderAzure) || row["service"] != "Microsoft.Compute" || row["kind"] != "instance" || row["state"] != "Succeeded" {
		t.Fatalf("azureRow() = %#v, want canonical Azure compute fields", row)
	}
	scope := row["scope"].(map[string]any)
	if scope["subscription_id"] != "sub-1" || scope["resource_group_id"] != "rg" {
		t.Fatalf("azureRow() scope = %#v, want subscription and resource group", scope)
	}
	if row["tags"].(map[string]any)["env"] != "test" || row["native"].(map[string]any)["type"] != "Microsoft.Compute/virtualMachines" {
		t.Fatalf("azureRow() lost tags/native type: %#v", row)
	}
	if got := azureCostDate("20240102"); got != "2024-01-02" {
		t.Fatalf("azureCostDate() = %q, want 2024-01-02", got)
	}
	if got := azureDuration(90 * time.Second); got != "PT90S" {
		t.Fatalf("azureDuration() = %q, want PT90S", got)
	}
	metricValue := 2.5
	if got, name, ok := azureMetricValue(nil, &metricValue); !ok || got != metricValue || name != "Total" {
		t.Fatalf("azureMetricValue() = (%v, %q, %t), want (2.5, Total, true)", got, name, ok)
	}

	var azureDetail azureVMDetailResponse
	if err := json.Unmarshal([]byte(`{"id":"/subscriptions/sub-a/vm/web-1","name":"web-1","location":"eastasia","zones":["1"],"properties":{"provisioningState":"Succeeded","hardwareProfile":{"vmSize":"Standard_D2"},"storageProfile":{"osDisk":{"osType":"Linux"}},"customData":"console-password"},"customData":"should-not-appear"}`), &azureDetail); err != nil {
		t.Fatal(err)
	}
	azureRow := (&azureAdapter{name: "azure-prod"}).azureVMDetailRow(azureDetail, "sub-a", "rg-a")
	shared.AssertDetailRowSafe(t, azureRow, "azure", "subscription_id", "sub-a")
	if azureRow["id"] == "" || azureRow["kind"] != "instance" || azureRow["state"] != "succeeded" || azureRow["native"].(map[string]any)["instance_type"] != "Standard_D2" {
		t.Fatalf("Azure detail row = %#v, want stable instance fields", azureRow)
	}
}
