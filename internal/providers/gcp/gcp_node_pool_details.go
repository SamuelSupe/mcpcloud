package gcp

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/url"
)

func (a *gcpAdapter) readNodePools(ctx context.Context, req provider.NativeRequest, spec shared.DeepDetailSpec) (provider.Page, error) {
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
	location, err := shared.NativeIdentifier(req.Params, "location")
	if err != nil {
		return provider.Page{}, err
	}
	if _, err := shared.VerifyDetailRegion(gcpRegionForLocation(location), req.Region, a.profile.Regions, spec.Operation); err != nil {
		return provider.Page{}, err
	}
	cluster, err := shared.NativeIdentifier(req.Params, "cluster")
	if err != nil {
		return provider.Page{}, err
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, err
	}
	endpoint := "https://container.googleapis.com/v1/projects/" + url.PathEscape(project) + "/locations/" + url.PathEscape(location) + "/clusters/" + url.PathEscape(cluster) + "/nodePools"
	var detail shared.PoolListResponse
	if err = gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, spec.Operation, &detail); err != nil {
		return provider.Page{}, err
	}
	return shared.PoolRows(a.Provider(), a.name, project, gcpRegionForLocation(location), cluster, detail.NodePools), nil
}
