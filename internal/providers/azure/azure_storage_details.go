package azure

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/url"
	"strings"
)

func (a *azureAdapter) readStorageDetail(ctx context.Context, req provider.NativeRequest, spec shared.DeepDetailSpec) (provider.Page, error) {
	if err := shared.ValidateDeepDetailRequest(spec, req); err != nil {
		return provider.Page{}, err
	}
	if !shared.StorageAccessAllowed(a.profile, "microsoft.storage") {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: spec.Operation, Message: "profile services must allow storage"}
	}
	sourceIP, err := shared.PublicIPv4DetailSource(req.Params, spec.Operation)
	if err != nil {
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
	values := map[string]string{}
	for _, k := range []string{"resource_group", "account", "container"} {
		v, e := shared.NativeLiteral(req.Params, k)
		if e != nil {
			return provider.Page{}, e
		}
		if !validAzureStorageSegment(v) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: spec.Operation, Message: k + " must be a single ARM path segment"}
		}
		values[k] = url.PathEscape(v)
	}
	token, err := a.accessToken(ctx, spec.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	accountPath := "/subscriptions/" + url.PathEscape(sub) + "/resourceGroups/" + values["resource_group"] + "/providers/Microsoft.Storage/storageAccounts/" + values["account"]
	accountID, _ := url.PathUnescape(accountPath)
	var accountDetail azureStorageAccessResource
	if err = azureDetailGET(ctx, azureStorageURL(accountPath), token, spec.Operation, &accountDetail); err != nil {
		return provider.Page{Requests: 1}, err
	}
	if !strings.EqualFold(accountDetail.ID, accountID) {
		return provider.Page{Requests: 1}, &provider.Error{Code: "invalid_provider_response", Operation: spec.Operation, Message: "ARM returned a different storage account"}
	}
	region, err := verifyAzureResourceRegion(shared.StorageRegion(accountDetail.Location), req.Region, a.profile.Regions, spec.Operation)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	if req.RequestBudget == 1 {
		return provider.Page{Requests: 1}, &provider.Error{Code: "query_budget_exceeded", Operation: spec.Operation, Message: "reading account and container settings requires two provider requests"}
	}
	endpoint := azureStorageURL(accountPath + azureContainersPath + "/" + values["container"])
	detail := map[string]any{}
	if err = azureDetailGET(ctx, endpoint, token, spec.Operation, &detail); err != nil {
		return provider.Page{Requests: 2}, err
	}
	if shared.StringValue(detail["id"]) == "" {
		return provider.Page{Requests: 2}, shared.DeepNotFound(spec.Operation, spec.Kind)
	}
	id, name := shared.StringValue(detail["id"]), shared.StringValue(detail["name"])
	requestedContainer, _ := url.PathUnescape(values["container"])
	if !strings.EqualFold(name, requestedContainer) || !azureStorageContainerID(accountID, id, name) {
		return provider.Page{Requests: 2}, &provider.Error{Code: "invalid_provider_response", Operation: spec.Operation, Message: "ARM returned a different Blob container"}
	}
	page := shared.StorageRow(a.Provider(), a.name, sub, region, id, name, "container", detail)
	props, _ := detail["properties"].(map[string]any)
	attrs := page.Rows[0]["attributes"].(map[string]any)
	if !azureStorageAccessAttributes(attrs, accountDetail, props) {
		page.Incomplete = shared.StorageAccessIssue(spec.Operation, id, "ARM did not report sufficient Blob access settings", nil)
	}
	if sourceIP.IsValid() {
		evaluateAzurePublicBlobSource(attrs, accountDetail.Properties, sourceIP)
	}
	page.Requests = 2
	return page, nil
}
