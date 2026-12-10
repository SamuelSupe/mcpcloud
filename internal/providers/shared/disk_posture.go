package shared

import (
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

func DiskPostureOperations(cloud model.Provider) []provider.Operation {
	if cloud == model.ProviderAzure {
		params := DetailParameters("subscription_id", "resource_group", "name")
		return []provider.Operation{
			Operation(provider.AzureDiskPostureOperation, cloud, "compute", "Read one Azure managed disk's encryption and relationships", params),
			Operation(provider.AzureSnapshotPostureOperation, cloud, "compute", "Read one Azure managed snapshot's encryption and source resource", params),
		}
	}
	params := DetailParameters("project_id", "location", "name")
	return []provider.Operation{
		Operation(provider.GCPDiskPostureOperation, cloud, "compute", "Read one zonal or regional Compute Engine disk's encryption and relationships", params),
		Operation(provider.GCPSnapshotPostureOperation, cloud, "compute", "Read one global or regional Compute Engine snapshot's encryption and source disk", params),
	}
}
