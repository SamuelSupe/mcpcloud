package providers

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

func init() {
	blobParams := publicIPv4DetailParameters("subscription_id", "resource_group", "account", "container")
	deepDetailCatalog[model.ProviderAzure] = append(deepDetailCatalog[model.ProviderAzure], deepDetailSpec{operation: "azure.storage.blob_containers.get", service: "storage", domain: "storage", kind: "container", description: "Read Blob container access settings and optionally evaluate anonymous access from an external IPv4 address", parameters: blobParams, required: []string{"subscription_id", "resource_group", "account", "container"}})
	deepDetailCatalog[model.ProviderGCP] = append(deepDetailCatalog[model.ProviderGCP], deepDetailSpec{operation: "gcp.storage.buckets.get", service: "storage", domain: "storage", kind: "bucket", description: "Read bucket metadata after verifying project ownership", parameters: detailParameters("project_id", "bucket"), required: []string{"project_id", "bucket"}})
	deepDetailCatalog[model.ProviderGCP] = append(deepDetailCatalog[model.ProviderGCP], deepDetailSpec{operation: provider.GCPBucketAccessOperation, service: "storage", domain: "storage", kind: "bucket", description: "Read direct bucket access grants and settings after verifying explicit project ownership", parameters: detailParameters("project_id", "bucket"), required: []string{"project_id", "bucket"}})
}

func storageMetadata(detail map[string]any) map[string]any {
	out := map[string]any{}
	for _, key := range strings.Fields("id name location projectNumber storageClass timeCreated updated publicAccess leaseStatus leaseState hasImmutabilityPolicy hasLegalHold iamConfiguration uniformBucketLevelAccess enabled publicAccessPrevention versioning retentionPolicy retentionPeriod effectiveTime isLocked properties") {
		if v, ok := detail[key]; ok {
			switch x := v.(type) {
			case map[string]any:
				out[key] = storageMetadata(x)
			case string, bool, float64:
				out[key] = x
			}
		}
	}
	return out
}

func storageRow(cloud model.Provider, profile, scope, region, id, name, kind string, detail map[string]any) provider.Page {
	row := baseRow(cloud, profile, id, name, "storage", kind, region, scope, time.Now())
	row["domain"] = "storage"
	row["kind"] = kind
	row["attributes"].(map[string]any)["storage_metadata"] = storageMetadata(detail)
	return oneDeepDetailPage(row)
}

func (a *azureAdapter) readStorageDetail(ctx context.Context, req provider.NativeRequest, spec deepDetailSpec) (provider.Page, error) {
	if err := validateDeepDetailRequest(spec, req); err != nil {
		return provider.Page{}, err
	}
	if !storageAccessAllowed(a.profile, "microsoft.storage") {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: spec.operation, Message: "profile services must allow storage"}
	}
	sourceIP, err := publicIPv4DetailSource(req.Params, spec.operation)
	if err != nil {
		return provider.Page{}, err
	}
	sub, err := nativeIdentifier(req.Params, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	sub, err = exactDetailScope(a.profile.Scopes.Subscriptions, sub, spec.operation, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	values := map[string]string{}
	for _, k := range []string{"resource_group", "account", "container"} {
		v, e := nativeLiteral(req.Params, k)
		if e != nil {
			return provider.Page{}, e
		}
		if !validAzureStorageSegment(v) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: spec.operation, Message: k + " must be a single ARM path segment"}
		}
		values[k] = url.PathEscape(v)
	}
	token, err := a.accessToken(ctx, spec.operation)
	if err != nil {
		return provider.Page{}, err
	}
	accountPath := "/subscriptions/" + url.PathEscape(sub) + "/resourceGroups/" + values["resource_group"] + "/providers/Microsoft.Storage/storageAccounts/" + values["account"]
	accountID, _ := url.PathUnescape(accountPath)
	var accountDetail azureStorageAccessResource
	if err = azureDetailGET(ctx, azureStorageURL(accountPath), token, spec.operation, &accountDetail); err != nil {
		return provider.Page{Requests: 1}, err
	}
	if !strings.EqualFold(accountDetail.ID, accountID) {
		return provider.Page{Requests: 1}, &provider.Error{Code: "invalid_provider_response", Operation: spec.operation, Message: "ARM returned a different storage account"}
	}
	region, err := verifyAzureResourceRegion(storageRegion(accountDetail.Location), req.Region, a.profile.Regions, spec.operation)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	if req.RequestBudget == 1 {
		return provider.Page{Requests: 1}, &provider.Error{Code: "query_budget_exceeded", Operation: spec.operation, Message: "reading account and container settings requires two provider requests"}
	}
	endpoint := azureStorageURL(accountPath + azureContainersPath + "/" + values["container"])
	detail := map[string]any{}
	if err = azureDetailGET(ctx, endpoint, token, spec.operation, &detail); err != nil {
		return provider.Page{Requests: 2}, err
	}
	if stringValue(detail["id"]) == "" {
		return provider.Page{Requests: 2}, deepNotFound(spec.operation, spec.kind)
	}
	id, name := stringValue(detail["id"]), stringValue(detail["name"])
	requestedContainer, _ := url.PathUnescape(values["container"])
	if !strings.EqualFold(name, requestedContainer) || !azureStorageContainerID(accountID, id, name) {
		return provider.Page{Requests: 2}, &provider.Error{Code: "invalid_provider_response", Operation: spec.operation, Message: "ARM returned a different Blob container"}
	}
	page := storageRow(a.Provider(), a.name, sub, region, id, name, "container", detail)
	props, _ := detail["properties"].(map[string]any)
	attrs := page.Rows[0]["attributes"].(map[string]any)
	if !azureStorageAccessAttributes(attrs, accountDetail, props) {
		page.Incomplete = storageAccessIssue(spec.operation, id, "ARM did not report sufficient Blob access settings", nil)
	}
	if sourceIP.IsValid() {
		evaluateAzurePublicBlobSource(attrs, accountDetail.Properties, sourceIP)
	}
	page.Requests = 2
	return page, nil
}

func (a *gcpAdapter) readStorageDetail(ctx context.Context, req provider.NativeRequest, spec deepDetailSpec) (provider.Page, error) {
	if err := validateDeepDetailRequest(spec, req); err != nil {
		return provider.Page{}, err
	}
	project, err := nativeIdentifier(req.Params, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	project, err = exactDetailScope(a.profile.Scopes.Projects, project, spec.operation, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	bucket, err := nativeIdentifier(req.Params, "bucket")
	if err != nil {
		return provider.Page{}, err
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, err
	}
	projectDetail := map[string]any{}
	if err = gcpJSONRequest(ctx, client, http.MethodGet, "https://cloudresourcemanager.googleapis.com/v1/projects/"+url.PathEscape(project), nil, spec.operation, &projectDetail); err != nil {
		return provider.Page{}, err
	}
	detail := map[string]any{}
	if err = gcpJSONRequest(ctx, client, http.MethodGet, "https://storage.googleapis.com/storage/v1/b/"+url.PathEscape(bucket), nil, spec.operation, &detail); err != nil {
		return provider.Page{}, err
	}
	if fmt.Sprint(detail["projectNumber"]) != fmt.Sprint(projectDetail["projectNumber"]) || projectDetail["projectNumber"] == nil {
		return provider.Page{}, &provider.Error{Code: "invalid_scope", Operation: spec.operation, Message: "bucket does not belong to configured project"}
	}
	page := storageRow(a.Provider(), a.name, project, strings.ToLower(stringValue(detail["location"])), "//storage.googleapis.com/"+bucket, bucket, "bucket", detail)
	page.Requests = 2
	return page, nil
}
