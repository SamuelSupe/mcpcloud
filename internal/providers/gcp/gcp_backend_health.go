package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func init() {
	for _, global := range []bool{false, true} {
		op := "gcp.compute.backend_services.get_health"
		keys := []string{"project_id", "name", "location"}
		if global {
			op = "gcp.compute.global_backend_services.get_health"
			keys = []string{"project_id", "name"}
		}
		shared.DeepDetailCatalog[model.ProviderGCP] = append(shared.DeepDetailCatalog[model.ProviderGCP], shared.DeepDetailSpec{Operation: op, Service: "compute", Domain: "backend_health", Kind: "backend_health", Description: "Read latest backend health for configured groups via fixed getHealth API; no mutations or annotations", Parameters: shared.DetailParameters(keys...), Required: keys})
	}
}

// References originate from the selected backend service, never caller URLs.
// Validate all references before making any health requests.
func gcpBackendGroupValid(raw, project string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || (u.Host != "www.googleapis.com" && u.Host != "compute.googleapis.com") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) != 8 || parts[0] != "compute" || parts[1] != "v1" || parts[2] != "projects" || parts[3] != project || (parts[4] != "zones" && parts[4] != "regions") || !shared.CloudRegionPattern.MatchString(parts[5]) || (parts[6] != "instanceGroups" && parts[6] != "networkEndpointGroups") {
		return false
	}
	return validGCPIdentifier(parts[7]) && parts[7] != "." && parts[7] != ".."
}

func (a *gcpAdapter) readBackendHealth(ctx context.Context, req provider.NativeRequest, spec shared.DeepDetailSpec) (provider.Page, error) {
	if err := shared.ValidateDeepDetailRequest(spec, req); err != nil {
		return provider.Page{}, err
	}
	raw, err := shared.NativeIdentifier(req.Params, "project_id")
	if err != nil {
		return provider.Page{}, shared.DeepParameterError(spec.Operation, err)
	}
	project, err := shared.ExactDetailScope(a.configuredProjects(), raw, spec.Operation, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	name, err := shared.NativeIdentifier(req.Params, "name")
	if err != nil || !validGCPIdentifier(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: spec.Operation, Message: "name must be a valid backend service identifier"}
	}
	region, path := "global", "global/backendServices"
	if spec.Operation == "gcp.compute.backend_services.get_health" {
		region, err = shared.NativeIdentifier(req.Params, "location")
		if err != nil || !shared.CloudRegionPattern.MatchString(region) {
			return provider.Page{}, shared.DeepParameterError(spec.Operation, fmt.Errorf("invalid location"))
		}
		if _, err := shared.VerifyDetailRegion(region, req.Region, a.profile.Regions, spec.Operation); err != nil {
			return provider.Page{}, err
		}
		path = "regions/" + url.PathEscape(region) + "/backendServices"
	}
	endpoint := "https://compute.googleapis.com/compute/v1/projects/" + url.PathEscape(project) + "/" + path + "/" + url.PathEscape(name)
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, err
	}
	closedClient := *client
	closedClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var backend struct {
		Name     string `json:"name"`
		Backends []struct {
			Group string `json:"group"`
		} `json:"backends"`
	}
	if err := gcpJSONRequest(ctx, &closedClient, http.MethodGet, endpoint, nil, spec.Operation, &backend); err != nil {
		return provider.Page{}, err
	}
	if backend.Name != name {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: spec.Operation, Message: "backend service identity mismatch"}
	}
	if len(backend.Backends) > 100 {
		return provider.Page{}, &provider.Error{Code: "capability_unavailable", Operation: spec.Operation, Message: "backend health supports at most 100 configured groups per request"}
	}
	for _, group := range backend.Backends {
		if !gcpBackendGroupValid(group.Group, project) {
			return provider.Page{}, &provider.Error{Code: "invalid_scope", Operation: spec.Operation, Message: "backend group is outside configured project or unsupported group type"}
		}
	}
	page := provider.Page{Requests: 1}
	seen := map[string]bool{}
	for _, group := range backend.Backends {
		if seen[group.Group] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return page, err
		}
		if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
			return page, &provider.Error{Code: "query_budget_exceeded", Operation: spec.Operation, Message: "request budget prevented reading health for all backend groups"}
		}
		seen[group.Group] = true
		body, _ := json.Marshal(map[string]string{"group": group.Group})
		var health struct {
			Status []struct {
				Instance    string `json:"instance"`
				IPAddress   string `json:"ipAddress"`
				Port        int    `json:"port"`
				HealthState string `json:"healthState"`
			} `json:"healthStatus"`
		}
		if err := gcpJSONRequest(ctx, &closedClient, http.MethodPost, endpoint+"/getHealth", body, spec.Operation, &health); err != nil {
			return page, err
		}
		page.Requests++
		for i, status := range health.Status {
			id := fmt.Sprintf("%s/groups/%s/endpoints/%d", endpoint, url.PathEscape(group.Group), i)
			row := shared.BaseRow(a.Provider(), a.name, id, shared.LastName(status.Instance), "compute", "compute#backendServiceGroupHealth", region, project, time.Now().UTC())
			row["domain"], row["kind"] = "network", "backend_health"
			row["attributes"] = map[string]any{"backend_service": name, "group": group.Group, "instance": status.Instance, "ip_address": status.IPAddress, "port": status.Port, "health_state": status.HealthState, "data_source": "compute_getHealth"}
			page.Rows = append(page.Rows, row)
		}
	}
	page.Scanned = len(page.Rows)
	return page, nil
}
