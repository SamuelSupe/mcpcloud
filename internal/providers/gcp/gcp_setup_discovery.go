package gcp

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func init() {
	shared.RegisterSetupDiscoverer(model.ProviderGCP, discoverGCPSetup)
}

func discoverGCPSetup(ctx context.Context, p config.Profile) (shared.SetupDiscovery, error) {
	client, err := (&gcpAdapter{profile: p}).httpClient(ctx)
	if err != nil {
		return shared.SetupDiscovery{}, err
	}
	var response struct {
		Projects []struct {
			ProjectID string `json:"projectId"`
			State     string `json:"state"`
		} `json:"projects"`
		NextPageToken string `json:"nextPageToken"`
	}
	if err := shared.SetupGet(ctx, client, "https://cloudresourcemanager.googleapis.com/v3/projects:search?pageSize=100", "", &response); err != nil {
		return shared.SetupDiscovery{}, err
	}
	result := shared.SetupDiscovery{Incomplete: response.NextPageToken != ""}
	for _, project := range response.Projects {
		if project.State == "ACTIVE" {
			result.Scopes = append(result.Scopes, project.ProjectID)
		}
	}
	return result, nil
}
