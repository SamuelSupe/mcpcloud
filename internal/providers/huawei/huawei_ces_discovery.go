package huawei

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	ces "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/ces/v1"
	cesmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/ces/v1/model"
	cesregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/ces/v1/region"
	"strings"
)

var queryHuaweiCESMetrics = func(client *ces.CesClient, request *cesmodel.ListMetricsRequest) (*cesmodel.ListMetricsResponse, error) {
	return client.ListMetrics(request)
}

func huaweiCESOperations() []provider.Operation {
	return []provider.Operation{shared.Operation(huaweiCESListMetricsOperation, model.ProviderHuawei, "monitoring", "Discover monitored CES metric definitions and exact dimensions", map[string]any{
		"namespace":   map[string]any{"type": "string", "required": true},
		"metric_name": map[string]any{"type": "string"},
	})}
}

func (a *huaweiAdapter) listHuaweiCESMetrics(ctx context.Context, r provider.NativeRequest) (provider.Page, error) {
	namespace, err := shared.NativeString(r.Params, "namespace")
	if err != nil || namespace == "" {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: r.Operation, Message: "CES metric discovery requires namespace"}
	}
	metricName, err := shared.NativeString(r.Params, "metric_name")
	if err != nil || len(r.Params) > 2 {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: r.Operation, Message: "CES metric discovery accepts only namespace and optional metric_name"}
	}
	if len(a.profile.Scopes.Projects) != 1 {
		return provider.Page{}, &provider.Error{Code: "capability_unavailable", Operation: r.Operation, Message: "CES metric discovery requires exactly one configured project"}
	}
	regionID, err := shared.ExactDetailRegion(r.Region, a.profile.Regions, r.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := cesregion.SafeValueOf(regionID)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_region", Operation: r.Operation, Message: "CES region is invalid"}
	}
	project := shared.ScopeTail(a.profile.Scopes.Projects[0])
	credential, err := a.huaweiBasicCredential(r.Operation, project)
	if err != nil {
		return provider.Page{}, err
	}
	hc, err := ces.CesClientBuilder().WithRegion(region).WithCredential(credential).WithHttpConfig(huaweiHTTPConfig(ctx)).SafeBuild()
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "authentication_error", Operation: r.Operation, Message: "CES client could not be built"}
	}
	limit := nativeHuaweiListLimit(int(r.Limit), 1000)
	request := &cesmodel.ListMetricsRequest{Namespace: &namespace, MetricName: optionalString(metricName), Start: optionalString(r.PageToken), Limit: &limit}
	response, err := queryHuaweiCESMetrics(ces.NewCesClient(hc), request)
	if err != nil {
		return provider.Page{}, huaweiSourceError(r.Operation, err)
	}
	metricCount := 0
	if response.Metrics != nil {
		metricCount = len(*response.Metrics)
	}
	if response.MetaData == nil || response.MetaData.Count < 0 || response.MetaData.Count != int32(metricCount) || response.MetaData.Count > limit || response.MetaData.Total < response.MetaData.Count || (response.MetaData.Marker != "" && response.MetaData.Count == 0) || (response.MetaData.Marker != "" && response.MetaData.Marker == r.PageToken) {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: r.Operation, Message: "CES returned invalid metric pagination metadata"}
	}
	rows := []map[string]any{}
	if response.Metrics != nil {
		for _, metric := range *response.Metrics {
			dimensions := map[string]string{}
			for _, dimension := range metric.Dimensions {
				dimensions[shared.Deref(dimension.Name)] = shared.Deref(dimension.Value)
			}
			id := metric.MetricName + ":" + shared.FirstDimension(dimensions)
			row := shared.NewDeepDetailRow(a.Provider(), a.name, id, metric.MetricName, "monitoring", "CES::Metric", "monitoring", "metric_definition", regionID, project)
			attrs := row["attributes"].(map[string]any)
			attrs["namespace"] = metric.Namespace
			attrs["metric_name"] = metric.MetricName
			attrs["unit"] = metric.Unit
			attrs["dimensions"] = dimensions
			rows = append(rows, row)
		}
	}
	// Total covers all pages; only Marker says whether another page exists.
	next := response.MetaData.Marker
	return provider.Page{Rows: rows, NextToken: next, Scanned: len(rows), Requests: 1}, nil
}

func optionalString(value string) *string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return &value
}
