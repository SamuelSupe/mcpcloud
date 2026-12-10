package volcengine

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"github.com/volcengine/volcengine-go-sdk/service/vke"
	volc "github.com/volcengine/volcengine-go-sdk/volcengine"
	"strings"
	"time"
)

const (
	volcengineVKEListNodePoolsOperation = "volcengine.vke.list_node_pools"
	volcengineVKEListNodesOperation     = "volcengine.vke.list_nodes"
)

func volcengineVKEInventoryOperations() []provider.Operation {
	parameters := shared.DetailParameters("cluster_id")
	return []provider.Operation{
		shared.Operation(volcengineVKEListNodePoolsOperation, model.ProviderVolcengine, "vke", "List VKE node pools for one cluster using a fixed cluster ID filter", shared.CloneNativeSchema(parameters)),
		shared.Operation(volcengineVKEListNodesOperation, model.ProviderVolcengine, "vke", "List VKE nodes for one cluster using a fixed cluster ID filter", shared.CloneNativeSchema(parameters)),
	}
}

func volcengineVKEInventoryOperationNames() []string {
	return []string{volcengineVKEListNodePoolsOperation, volcengineVKEListNodesOperation}
}

func validateVolcengineVKEInventoryRequest(request provider.NativeRequest) (string, int32, int32, int, int32, error) {
	var operation provider.Operation
	for _, candidate := range volcengineVKEInventoryOperations() {
		if candidate.Name == request.Operation {
			operation = candidate
			break
		}
	}
	if operation.Name == "" {
		return "", 0, 0, 0, 0, &provider.Error{Code: "operation_not_allowed", Operation: request.Operation, Message: "operation is not registered"}
	}
	if err := operation.ValidateParams(request.Params); err != nil {
		return "", 0, 0, 0, 0, &provider.Error{Code: "invalid_parameter", Operation: request.Operation, Message: err.Error()}
	}
	clusterID, err := shared.NativeIdentifier(request.Params, "cluster_id")
	if err != nil {
		return "", 0, 0, 0, 0, shared.DeepParameterError(request.Operation, err)
	}
	page, offset, err := decodeVolcenginePageCursor(request.PageToken, request.Operation, clusterID, request.Region)
	if err != nil {
		return "", 0, 0, 0, 0, err
	}
	limit := request.Limit
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	return clusterID, int32(page), 100, offset, int32(limit), nil
}

func (a *volcengineAdapter) readVKEInventory(ctx context.Context, request provider.NativeRequest) (provider.Page, error) {
	clusterID, pageNumber, pageSize, offset, outputLimit, err := validateVolcengineVKEInventoryRequest(request)
	if err != nil {
		return provider.Page{}, err
	}
	account, err := shared.SingleDetailAccount(a.profile, request.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := shared.ExactDetailRegion(request.Region, a.profile.Regions, request.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	sess, err := a.session(region, request.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	client := newVolcengineVKEDetailClient(sess)
	if request.Operation == volcengineVKEListNodePoolsOperation {
		output, err := client.ListNodePoolsWithContext(ctx, &vke.ListNodePoolsInput{
			Filter: &vke.FilterForListNodePoolsInput{ClusterIds: []*string{volc.String(clusterID)}}, PageNumber: &pageNumber, PageSize: &pageSize,
		})
		if err != nil {
			return provider.Page{}, volcengineDeepError(request.Operation, err)
		}
		if output == nil {
			return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: request.Operation, Message: "VKE ListNodePools returned no response"}
		}
		rows := make([]map[string]any, 0, len(output.Items))
		for _, item := range output.Items {
			if item != nil && volc.StringValue(item.ClusterId) == clusterID {
				rows = append(rows, a.volcengineVKENodePoolRow(item, region, account))
			}
		}
		return volcengineVKEListPage(rows, pageNumber, pageSize, offset, outputLimit, volc.Int32Value(output.TotalCount), request)
	}
	output, err := client.ListNodesWithContext(ctx, &vke.ListNodesInput{
		Filter: &vke.FilterForListNodesInput{ClusterIds: []*string{volc.String(clusterID)}}, PageNumber: &pageNumber, PageSize: &pageSize,
	})
	if err != nil {
		return provider.Page{}, volcengineDeepError(request.Operation, err)
	}
	if output == nil {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: request.Operation, Message: "VKE ListNodes returned no response"}
	}
	rows := make([]map[string]any, 0, len(output.Items))
	for _, item := range output.Items {
		if item != nil && volc.StringValue(item.ClusterId) == clusterID {
			rows = append(rows, a.volcengineVKENodeRow(item, region, account))
		}
	}
	return volcengineVKEListPage(rows, pageNumber, pageSize, offset, outputLimit, volc.Int32Value(output.TotalCount), request)
}

func volcengineVKEListPage(rows []map[string]any, pageNumber, pageSize int32, offset int, outputLimit, total int32, request provider.NativeRequest) (provider.Page, error) {
	if offset >= len(rows) && offset != 0 {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: request.Operation, Message: "VKE cursor offset is outside the provider page"}
	}
	providerCount := len(rows)
	end := min(offset+int(outputLimit), len(rows))
	rows = rows[offset:end]
	next := ""
	if end < providerCount {
		next = encodeVolcenginePageCursor(volcenginePageCursor{Operation: request.Operation, ID: shared.StringValue(request.Params["cluster_id"]), Region: request.Region, Page: int64(pageNumber), Offset: end})
	} else if int64(pageNumber)*int64(pageSize) < int64(total) {
		next = encodeVolcenginePageCursor(volcenginePageCursor{Operation: request.Operation, ID: shared.StringValue(request.Params["cluster_id"]), Region: request.Region, Page: int64(pageNumber + 1)})
	}
	return provider.Page{Rows: rows, NextToken: next, Scanned: len(rows), Requests: 1}, nil
}

func (a *volcengineAdapter) volcengineVKENodePoolRow(detail *vke.ItemForListNodePoolsOutput, region, account string) map[string]any {
	row := shared.NewDeepDetailRow(a.Provider(), a.name, volc.StringValue(detail.Id), volc.StringValue(detail.Name), "vke", "VKE::NodePool", "kubernetes", "node_pool", region, account)
	if detail.Status != nil {
		row["state"] = strings.ToLower(volc.StringValue(detail.Status.Phase))
	}
	shared.SetDetailTime(row, "created_at", volc.StringValue(detail.CreateTime), time.RFC3339, time.RFC3339Nano)
	shared.SetDetailTime(row, "updated_at", volc.StringValue(detail.UpdateTime), time.RFC3339, time.RFC3339Nano)
	attributes := row["attributes"].(map[string]any)
	attributes["cluster_id"] = volc.StringValue(detail.ClusterId)
	if detail.NodeStatistics != nil {
		attributes["node_count"] = int(volc.Int32Value(detail.NodeStatistics.TotalCount))
		attributes["running_node_count"] = int(volc.Int32Value(detail.NodeStatistics.RunningCount))
		attributes["creating_node_count"] = int(volc.Int32Value(detail.NodeStatistics.CreatingCount))
		attributes["updating_node_count"] = int(volc.Int32Value(detail.NodeStatistics.UpdatingCount))
		attributes["deleting_node_count"] = int(volc.Int32Value(detail.NodeStatistics.DeletingCount))
		attributes["failed_node_count"] = int(volc.Int32Value(detail.NodeStatistics.FailedCount))
	}
	if detail.AutoScaling != nil {
		attributes["desired_nodes"] = int(volc.Int32Value(detail.AutoScaling.DesiredReplicas))
		attributes["minimum_nodes"] = int(volc.Int32Value(detail.AutoScaling.MinReplicas))
		attributes["maximum_nodes"] = int(volc.Int32Value(detail.AutoScaling.MaxReplicas))
		shared.SetPosture(row, "auto_scaling_enabled", volc.BoolValue(detail.AutoScaling.Enabled))
	}
	if detail.NodeConfig != nil {
		attributes["billing_mode"] = volc.StringValue(detail.NodeConfig.InstanceChargeType)
		attributes["image_id"] = volc.StringValue(detail.NodeConfig.ImageId)
		shared.SetRelated(row, "instance_type_ids", volcStringValues(detail.NodeConfig.InstanceTypeIds))
		shared.SetRelated(row, "subnet_ids", volcStringValues(detail.NodeConfig.SubnetIds))
		shared.SetPosture(row, "public_access_enabled", volc.BoolValue(detail.NodeConfig.PublicAccessEnabled))
	}
	return row
}

func (a *volcengineAdapter) volcengineVKENodeRow(detail *vke.ItemForListNodesOutput, region, account string) map[string]any {
	name := volc.StringValue(detail.MetadataName)
	if name == "" {
		name = volc.StringValue(detail.Name)
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, volc.StringValue(detail.Id), name, "vke", "VKE::Node", "kubernetes", "node", region, account)
	if detail.Status != nil {
		row["state"] = strings.ToLower(volc.StringValue(detail.Status.Phase))
	}
	row["zone"] = volc.StringValue(detail.ZoneId)
	shared.SetDetailTime(row, "created_at", volc.StringValue(detail.CreateTime), time.RFC3339, time.RFC3339Nano)
	shared.SetDetailTime(row, "updated_at", volc.StringValue(detail.UpdateTime), time.RFC3339, time.RFC3339Nano)
	attributes := row["attributes"].(map[string]any)
	attributes["cluster_id"] = volc.StringValue(detail.ClusterId)
	attributes["node_pool_id"] = volc.StringValue(detail.NodePoolId)
	attributes["instance_id"] = volc.StringValue(detail.InstanceId)
	attributes["image_id"] = volc.StringValue(detail.ImageId)
	attributes["virtual_node"] = volc.BoolValue(detail.IsVirtual)
	shared.SetRelated(row, "roles", volcStringValues(detail.Roles))
	shared.SetPosture(row, "additional_container_storage_enabled", volc.BoolValue(detail.AdditionalContainerStorageEnabled))
	if detail.KubernetesConfig != nil {
		shared.SetPosture(row, "cordoned", volc.BoolValue(detail.KubernetesConfig.Cordon))
	}
	return row
}
