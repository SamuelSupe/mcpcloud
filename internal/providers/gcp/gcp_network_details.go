package gcp

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/url"
	"strings"
)

func (a *gcpAdapter) readNetworkDetail(ctx context.Context, req provider.NativeRequest, spec shared.DeepDetailSpec) (provider.Page, error) {
	if err := shared.ValidateDeepDetailRequest(spec, req); err != nil {
		return provider.Page{}, err
	}
	projectRaw, err := shared.NativeIdentifier(req.Params, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	configured := append([]string(nil), a.profile.Scopes.Projects...)
	if scope := a.profile.Options["asset_scope"]; strings.HasPrefix(scope, "projects/") {
		configured = append(configured, shared.ScopeTail(scope))
	}
	project, err := shared.ExactDetailScope(configured, projectRaw, spec.Operation, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	name, err := shared.NativeIdentifier(req.Params, "name")
	if err != nil {
		return provider.Page{}, err
	}
	typ, ok := shared.GcpNetworkTypes[spec.Operation]
	if !ok {
		return provider.Page{}, fmt.Errorf("unregistered network operation")
	}
	region := "global"
	path := typ
	if !strings.HasPrefix(typ, "global/") {
		region, err = shared.NativeIdentifier(req.Params, "location")
		if err != nil {
			return provider.Page{}, err
		}
		if !shared.CloudRegionPattern.MatchString(region) {
			return provider.Page{}, shared.DeepParameterError(spec.Operation, fmt.Errorf("invalid location"))
		}
		if _, err := shared.VerifyDetailRegion(region, req.Region, a.profile.Regions, spec.Operation); err != nil {
			return provider.Page{}, err
		}
		path = "regions/" + url.PathEscape(region) + "/" + typ
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, err
	}
	detail := map[string]any{}
	endpoint := "https://compute.googleapis.com/compute/v1/projects/" + url.PathEscape(project) + "/" + path + "/" + url.PathEscape(name)
	if spec.Operation == shared.GcpEffectiveFirewallsOperation || spec.Operation == shared.GcpRegionalFirewallsOperation {
		base := "https://compute.googleapis.com/compute/v1/projects/" + url.PathEscape(project)
		network := base + "/global/networks/" + url.PathEscape(name)
		api := network + "/getEffectiveFirewalls"
		if spec.Operation == shared.GcpRegionalFirewallsOperation {
			api = base + "/regions/" + url.PathEscape(region) + "/firewallPolicies/getEffectiveFirewalls?" + url.Values{"network": {network}}.Encode()
		}
		if err := gcpJSONRequest(ctx, client, http.MethodGet, api, nil, spec.Operation, &detail); err != nil {
			return provider.Page{Requests: 1}, err
		}
		row := shared.NewDeepDetailRow(a.Provider(), a.name, network, name, "compute", "compute.googleapis.com/Network", "network", "network", region, project)
		row["attributes"].(map[string]any)["effective_firewall"] = shared.SelectNetworkFields(detail, shared.GcpEffectiveFirewallFields)
		return shared.OneDeepDetailPage(row), nil
	}
	if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, spec.Operation, &detail); err != nil {
		return provider.Page{}, err
	}
	if shared.StringValue(detail["name"]) == "" {
		return provider.Page{}, shared.DeepNotFound(spec.Operation, spec.Kind)
	}
	return shared.OneDeepDetailPage(shared.NetworkDetailRow(a.Provider(), a.name, project, region, "compute.googleapis.com/"+shared.LastName(typ), detail)), nil
}
