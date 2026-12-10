package shared

import (
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"strings"
	"time"
)

func init() {
	blobParams := PublicIPv4DetailParameters("subscription_id", "resource_group", "account", "container")
	DeepDetailCatalog[model.ProviderAzure] = append(DeepDetailCatalog[model.ProviderAzure], DeepDetailSpec{Operation: "azure.storage.blob_containers.get", Service: "storage", Domain: "storage", Kind: "container", Description: "Read Blob container access settings and optionally evaluate anonymous access from an external IPv4 address", Parameters: blobParams, Required: []string{"subscription_id", "resource_group", "account", "container"}})
	DeepDetailCatalog[model.ProviderGCP] = append(DeepDetailCatalog[model.ProviderGCP], DeepDetailSpec{Operation: "gcp.storage.buckets.get", Service: "storage", Domain: "storage", Kind: "bucket", Description: "Read bucket metadata after verifying project ownership", Parameters: DetailParameters("project_id", "bucket"), Required: []string{"project_id", "bucket"}})
	DeepDetailCatalog[model.ProviderGCP] = append(DeepDetailCatalog[model.ProviderGCP], DeepDetailSpec{Operation: provider.GCPBucketAccessOperation, Service: "storage", Domain: "storage", Kind: "bucket", Description: "Read direct bucket access grants and settings after verifying explicit project ownership", Parameters: DetailParameters("project_id", "bucket"), Required: []string{"project_id", "bucket"}})
}

func StorageMetadata(detail map[string]any) map[string]any {
	out := map[string]any{}
	for _, key := range strings.Fields("id name location projectNumber storageClass timeCreated updated publicAccess leaseStatus leaseState hasImmutabilityPolicy hasLegalHold iamConfiguration uniformBucketLevelAccess enabled publicAccessPrevention versioning retentionPolicy retentionPeriod effectiveTime isLocked properties") {
		if v, ok := detail[key]; ok {
			switch x := v.(type) {
			case map[string]any:
				out[key] = StorageMetadata(x)
			case string, bool, float64:
				out[key] = x
			}
		}
	}
	return out
}

func StorageRow(cloud model.Provider, profile, scope, region, id, name, kind string, detail map[string]any) provider.Page {
	row := BaseRow(cloud, profile, id, name, "storage", kind, region, scope, time.Now())
	row["domain"] = "storage"
	row["kind"] = kind
	row["attributes"].(map[string]any)["storage_metadata"] = StorageMetadata(detail)
	return OneDeepDetailPage(row)
}
