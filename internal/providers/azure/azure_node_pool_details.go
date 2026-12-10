package azure

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/url"
)

func (a *azureAdapter) readNodePools(ctx context.Context, req provider.NativeRequest, spec shared.DeepDetailSpec) (provider.Page, error) {
	if err := shared.ValidateDeepDetailRequest(spec, req); err != nil {
		return provider.Page{}, err
	}
	sub, err := shared.NativeIdentifier(req.Params, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	sub, err = shared.ExactDetailScope(a.profile.Scopes.Subscriptions, sub, spec.Operation, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	rg, err := shared.NativeIdentifier(req.Params, "resource_group")
	if err != nil || !validAzureStorageSegment(rg) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: spec.Operation, Message: "resource_group must be a single path-safe ARM segment"}
	}
	cluster, err := shared.NativeIdentifier(req.Params, "cluster")
	if err != nil || !validAzureStorageSegment(cluster) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: spec.Operation, Message: "cluster must be a single path-safe ARM segment"}
	}
	if req.RequestBudget == 1 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: spec.Operation, Message: "listing AKS agent pools requires at least two requests"}
	}
	token, err := a.accessToken(ctx, spec.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := a.managedClusterRegion(ctx, token, sub, rg, cluster, req.Region, spec.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	const apiVersion = "2025-10-01"
	endpoint := "https://management.azure.com/subscriptions/" + url.PathEscape(sub) + "/resourceGroups/" + url.PathEscape(rg) + "/providers/Microsoft.ContainerService/managedClusters/" + url.PathEscape(cluster) + "/agentPools?api-version=" + apiVersion
	var detail shared.PoolListResponse
	if err = azureDetailGET(ctx, endpoint, token, spec.Operation, &detail); err != nil {
		return provider.Page{Requests: 2}, err
	}
	pools := detail.Value
	requests := 1
	first, _ := url.Parse(endpoint)
	seen := map[string]bool{}
	for detail.NextLink != "" {
		if err := ctx.Err(); err != nil {
			return provider.Page{Requests: requests + 1}, err
		}
		if req.RequestBudget > 0 && requests+1 >= req.RequestBudget {
			return provider.Page{Requests: requests + 1}, &provider.Error{Code: "query_budget_exceeded", Operation: spec.Operation, Message: "request budget prevented reading all AKS agent pool pages"}
		}
		if !validAzureARMContinuation(detail.NextLink, first.EscapedPath(), apiVersion) || requests >= 20 || seen[detail.NextLink] {
			return provider.Page{Requests: requests + 1}, fmt.Errorf("invalid or excessive node pool continuation")
		}
		seen[detail.NextLink] = true
		var more shared.PoolListResponse
		if err = azureDetailGET(ctx, detail.NextLink, token, spec.Operation, &more); err != nil {
			return provider.Page{Requests: requests + 2}, err
		}
		requests++
		pools = append(pools, more.Value...)
		detail = more
	}
	page := shared.PoolRows(a.Provider(), a.name, sub, region, cluster, pools)
	page.Requests = requests + 1
	return page, nil
}
