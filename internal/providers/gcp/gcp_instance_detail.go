package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type gcpInstanceDetailResponse struct {
	ID                 string            `json:"id"`
	Name               string            `json:"name"`
	Status             string            `json:"status"`
	Zone               string            `json:"zone"`
	MachineType        string            `json:"machineType"`
	CreationTimestamp  string            `json:"creationTimestamp"`
	Labels             map[string]string `json:"labels"`
	CPUPlatform        string            `json:"cpuPlatform"`
	DeletionProtection bool              `json:"deletionProtection"`
	CanIPForward       bool              `json:"canIpForward"`
	NetworkInterfaces  []struct {
		Network       string `json:"network"`
		Subnetwork    string `json:"subnetwork"`
		NetworkIP     string `json:"networkIP"`
		IPv6Address   string `json:"ipv6Address"`
		AccessConfigs []struct {
			NatIP string `json:"natIP"`
		} `json:"accessConfigs"`
	} `json:"networkInterfaces"`
}

func (a *gcpAdapter) getInstanceDetail(ctx context.Context, request provider.NativeRequest, spec shared.InstanceDetailSpec) (provider.Page, error) {
	projectRaw, err := shared.NativeIdentifier(request.Params, "project_id")
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: spec.Operation, Message: err.Error()}
	}
	configuredProjects := append([]string(nil), a.profile.Scopes.Projects...)
	if scope := a.profile.Options["asset_scope"]; strings.HasPrefix(scope, "projects/") {
		configuredProjects = append(configuredProjects, shared.ScopeTail(scope))
	}
	project, err := shared.ExactDetailScope(configuredProjects, projectRaw, spec.Operation, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	zone, err := shared.NativeIdentifier(request.Params, "zone")
	if err != nil || !shared.CloudRegionPattern.MatchString(zone) {
		if err == nil {
			err = fmt.Errorf("parameter zone contains an invalid identifier")
		}
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: spec.Operation, Message: err.Error()}
	}
	instanceName, err := shared.NativeIdentifier(request.Params, "instance")
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: spec.Operation, Message: err.Error()}
	}
	if _, err := shared.VerifyDetailRegion(gcpRegionForLocation(zone), request.Region, a.profile.Regions, spec.Operation); err != nil {
		return provider.Page{}, err
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, spec.Operation)
	}
	endpoint := "https://compute.googleapis.com/compute/v1/projects/" + url.PathEscape(project) + "/zones/" + url.PathEscape(zone) + "/instances/" + url.PathEscape(instanceName)
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_request", Operation: spec.Operation, Message: err.Error()}
	}
	response, err := client.Do(httpRequest)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "gcp_api_error", Operation: spec.Operation, Message: err.Error(), Retryable: true}
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return provider.Page{Requests: 1}, &provider.Error{Code: "not_found", Operation: spec.Operation, Message: "Compute Engine instance was not found"}
	}
	if err := shared.ProviderHTTPStatus(response, spec.Operation, "gcp_api_error"); err != nil {
		return provider.Page{Requests: 1}, err
	}
	var detail gcpInstanceDetailResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&detail); err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: spec.Operation, Message: err.Error()}
	}
	if detail.Name == "" || (detail.Name != instanceName && detail.ID != instanceName) || (detail.Zone != "" && shared.LastName(detail.Zone) != zone) {
		return provider.Page{Requests: 1}, &provider.Error{Code: "invalid_provider_response", Operation: spec.Operation, Message: "Compute Engine returned an unexpected instance identity or zone"}
	}
	return provider.Page{Rows: []map[string]any{a.gcpInstanceDetailRow(detail, project, zone)}, Scanned: 1, Requests: 1}, nil
}

func (a *gcpAdapter) gcpInstanceDetailRow(detail gcpInstanceDetailResponse, project, zone string) map[string]any {
	id := detail.ID
	if id == "" {
		id = detail.Name
	}
	region := gcpRegionForLocation(zone)
	row := shared.NewInstanceDetailRow(a.Provider(), a.name, id, detail.Name, "compute", "compute.googleapis.com/Instance", region, project)
	row["zone"] = zone
	row["state"] = strings.ToLower(detail.Status)
	shared.SetDetailTime(row, "created_at", detail.CreationTimestamp, time.RFC3339, time.RFC3339Nano)
	tags := map[string]any{}
	for key, value := range detail.Labels {
		tags[key] = value
	}
	row["tags"] = tags
	privateIPs, publicIPs := []string{}, []string{}
	vpcID, subnetID := "", ""
	for _, networkInterface := range detail.NetworkInterfaces {
		if vpcID == "" {
			vpcID = shared.LastName(networkInterface.Network)
		}
		if subnetID == "" {
			subnetID = shared.LastName(networkInterface.Subnetwork)
		}
		privateIPs = shared.AppendUniqueText(privateIPs, networkInterface.NetworkIP)
		privateIPs = shared.AppendUniqueText(privateIPs, networkInterface.IPv6Address)
		for _, access := range networkInterface.AccessConfigs {
			publicIPs = shared.AppendUniqueText(publicIPs, access.NatIP)
		}
	}
	instanceType := shared.LastName(detail.MachineType)
	attributes := row["attributes"].(map[string]any)
	attributes["instance_type"] = instanceType
	attributes["vpc_id"] = vpcID
	attributes["subnet_id"] = subnetID
	attributes["private_ip_addresses"] = privateIPs
	attributes["public_ip_addresses"] = publicIPs
	attributes["cpu_platform"] = detail.CPUPlatform
	attributes["deletion_protection"] = detail.DeletionProtection
	attributes["can_ip_forward"] = detail.CanIPForward
	shared.SetRelated(row, "network_ids", []string{vpcID})
	shared.SetRelated(row, "subnet_ids", []string{subnetID})
	row["native"].(map[string]any)["instance_type"] = instanceType
	return row
}
