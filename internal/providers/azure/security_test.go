package azure

import (
	"testing"
)

func TestAzureCostNextLinkIsPinnedToTheExpectedReadEndpoint(t *testing.T) {
	const subscription = "sub-123"
	valid := "https://management.azure.com/subscriptions/" + subscription + "/providers/Microsoft.CostManagement/query?$skiptoken=opaque-token"
	if token, err := azureCostSkipToken(valid, subscription); err != nil || token != "opaque-token" {
		t.Fatalf("azureCostSkipToken(valid) = %q, %v", token, err)
	}

	unsafe := []string{
		"http://management.azure.com/subscriptions/" + subscription + "/providers/Microsoft.CostManagement/query?$skiptoken=opaque-token",
		"https://evil.example/subscriptions/" + subscription + "/providers/Microsoft.CostManagement/query?$skiptoken=opaque-token",
		"https://management.azure.com/subscriptions/other/providers/Microsoft.CostManagement/query?$skiptoken=opaque-token",
		"https://user:pass@management.azure.com/subscriptions/" + subscription + "/providers/Microsoft.CostManagement/query?$skiptoken=opaque-token",
		"https://management.azure.com/subscriptions/" + subscription + "/providers/Microsoft.CostManagement/query",
	}
	for _, nextLink := range unsafe {
		if _, err := azureCostSkipToken(nextLink, subscription); err == nil {
			t.Errorf("azureCostSkipToken() accepted unsafe next link %q", nextLink)
		}
	}
}
