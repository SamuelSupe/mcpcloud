package azure

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func init() {
	shared.RegisterSetupDiscoverer(model.ProviderAzure, discoverAzureSetup)
}

func discoverAzureSetup(ctx context.Context, p config.Profile) (shared.SetupDiscovery, error) {
	const operation = "setup.discover_scopes"
	token, err := (&azureAdapter{profile: p}).accessToken(ctx, operation)
	if err != nil {
		return shared.SetupDiscovery{}, err
	}
	var response struct {
		Value []struct {
			ID    string `json:"subscriptionId"`
			State string `json:"state"`
		} `json:"value"`
		NextLink string `json:"nextLink"`
	}
	if err := shared.SetupGet(ctx, providerkit.SafeHTTPClient(), "https://management.azure.com/subscriptions?api-version=2022-12-01", token, &response); err != nil {
		return shared.SetupDiscovery{}, err
	}
	result := shared.SetupDiscovery{Incomplete: response.NextLink != ""}
	for _, subscription := range response.Value {
		if subscription.State == "Enabled" {
			result.Scopes = append(result.Scopes, subscription.ID)
		}
	}
	return result, nil
}
