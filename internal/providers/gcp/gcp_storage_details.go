package gcp

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/url"
)

func (a *gcpAdapter) readStorageDetail(ctx context.Context, req provider.NativeRequest, spec shared.DeepDetailSpec) (provider.Page, error) {
	if err := shared.ValidateDeepDetailRequest(spec, req); err != nil {
		return provider.Page{}, err
	}
	project, err := shared.NativeIdentifier(req.Params, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	project, err = shared.ExactDetailScope(a.configuredProjects(), project, spec.Operation, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	bucket, err := shared.NativeIdentifier(req.Params, "bucket")
	if err != nil {
		return provider.Page{}, err
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, err
	}
	projectDetail := map[string]any{}
	if err = gcpJSONRequest(ctx, client, http.MethodGet, "https://cloudresourcemanager.googleapis.com/v1/projects/"+url.PathEscape(project), nil, spec.Operation, &projectDetail); err != nil {
		return provider.Page{}, err
	}
	detail := map[string]any{}
	if err = gcpJSONRequest(ctx, client, http.MethodGet, "https://storage.googleapis.com/storage/v1/b/"+url.PathEscape(bucket), nil, spec.Operation, &detail); err != nil {
		return provider.Page{}, err
	}
	if fmt.Sprint(detail["projectNumber"]) != fmt.Sprint(projectDetail["projectNumber"]) || projectDetail["projectNumber"] == nil {
		return provider.Page{}, &provider.Error{Code: "invalid_scope", Operation: spec.Operation, Message: "bucket does not belong to configured project"}
	}
	region, err := shared.VerifyDetailRegion(shared.StorageRegion(shared.StringValue(detail["location"])), req.Region, a.profile.Regions, spec.Operation)
	if err != nil {
		return provider.Page{Requests: 2}, err
	}
	page := shared.StorageRow(a.Provider(), a.name, project, region, "//storage.googleapis.com/"+bucket, bucket, "bucket", detail)
	page.Requests = 2
	return page, nil
}
