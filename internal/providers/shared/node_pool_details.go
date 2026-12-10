package shared

import (
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"time"
)

func init() {
	DeepDetailCatalog[model.ProviderAzure] = append(DeepDetailCatalog[model.ProviderAzure], DeepDetailSpec{Operation: "azure.containerservice.agent_pools.list", Service: "containerservice", Domain: "node_pool", Kind: "node_pool", Description: "Read AKS node pool configuration, not live Kubernetes nodes", Parameters: DetailParameters("subscription_id", "resource_group", "cluster"), Required: []string{"subscription_id", "resource_group", "cluster"}})
	DeepDetailCatalog[model.ProviderGCP] = append(DeepDetailCatalog[model.ProviderGCP], DeepDetailSpec{Operation: "gcp.container.node_pools.list", Service: "container", Domain: "node_pool", Kind: "node_pool", Description: "Read GKE node pool configuration, not live Kubernetes nodes", Parameters: DetailParameters("project_id", "location", "cluster"), Required: []string{"project_id", "location", "cluster"}})
}

type PoolListResponse struct {
	Value     []map[string]any `json:"value"`
	NodePools []map[string]any `json:"nodePools"`
	NextLink  string           `json:"nextLink"`
}

func PoolRows(cloud model.Provider, profile, scope, region, cluster string, pools []map[string]any) provider.Page {
	page := provider.Page{Requests: 1}
	for _, p := range pools {
		props := p
		if nested, ok := p["properties"].(map[string]any); ok {
			props = nested
		}
		id := StringValue(p["id"])
		if id == "" {
			id = StringValue(p["selfLink"])
		}
		row := BaseRow(cloud, profile, id, StringValue(p["name"]), "kubernetes", "node_pool", region, scope, time.Now())
		row["domain"] = "kubernetes"
		row["kind"] = "node_pool"
		attrs := row["attributes"].(map[string]any)
		attrs["cluster"] = cluster
		attrs["data_source"] = "cloud_control_plane_configuration"
		for _, key := range []string{"count", "initialNodeCount", "currentNodeCount", "vmSize", "orchestratorVersion", "version", "provisioningState", "status", "mode", "osType", "enableAutoScaling", "minCount", "maxCount", "instanceGroupUrls"} {
			if value, ok := props[key]; ok {
				attrs[key] = value
			}
		}
		if cfg, ok := props["config"].(map[string]any); ok {
			attrs["machine_type"] = cfg["machineType"]
			attrs["disk_size_gb"] = cfg["diskSizeGb"]
		}
		page.Rows = append(page.Rows, row)
	}
	return page
}
