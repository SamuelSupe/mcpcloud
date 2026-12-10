package huawei

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	ccemodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/cce/v3/model"
	"strings"
)

// listCCENodePools deliberately exposes only pool identity, state and capacity
// counters. It never returns bootstrap scripts, labels, annotations or job IDs.
func (a *huaweiAdapter) listCCENodePools(ctx context.Context, request provider.NativeRequest) (provider.Page, error) {
	client, project, clusterID, regionID, err := a.huaweiCCEClient(ctx, request, huaweiCCENodePoolsOperation, "CCE node pool API does not provide a page cursor")
	if err != nil {
		return provider.Page{}, err
	}
	response, err := client.ListNodePools(&ccemodel.ListNodePoolsRequest{ClusterId: clusterID})
	if err != nil {
		return provider.Page{}, huaweiDeepError(huaweiCCENodePoolsOperation, err)
	}
	rows := []map[string]any{}
	if response != nil && response.Items != nil {
		for _, pool := range *response.Items {
			if pool.Metadata == nil || pool.Metadata.Uid == nil || *pool.Metadata.Uid == "" {
				continue
			}
			row := shared.NewDeepDetailRow(a.Provider(), a.name, *pool.Metadata.Uid, pool.Metadata.Name, "cce", "CCE::NodePool", "kubernetes", "node_pool", regionID, project)
			attrs := row["attributes"].(map[string]any)
			attrs["cluster_id"] = clusterID
			if pool.Status != nil {
				if pool.Status.Phase != nil {
					row["state"] = strings.ToLower(pool.Status.Phase.Value())
				}
				if pool.Status.CurrentNode != nil {
					attrs["node_count"] = *pool.Status.CurrentNode
				}
				if pool.Status.ActiveNode != nil {
					attrs["active_node_count"] = *pool.Status.ActiveNode
				}
				if pool.Status.CreatingNode != nil {
					attrs["creating_node_count"] = *pool.Status.CreatingNode
				}
				if pool.Status.DeletingNode != nil {
					attrs["deleting_node_count"] = *pool.Status.DeletingNode
				}
			}
			rows = append(rows, row)
		}
	}
	return provider.Page{Rows: rows, Scanned: len(rows), Requests: 1}, nil
}
