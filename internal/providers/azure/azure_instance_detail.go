package azure

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/url"
	"strings"
	"time"
)

type azureVMDetailResponse struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Type       string            `json:"type"`
	Location   string            `json:"location"`
	Zones      []string          `json:"zones"`
	Tags       map[string]string `json:"tags"`
	Properties struct {
		ProvisioningState string `json:"provisioningState"`
		TimeCreated       string `json:"timeCreated"`
		LicenseType       string `json:"licenseType"`
		Priority          string `json:"priority"`
		EvictionPolicy    string `json:"evictionPolicy"`
		HardwareProfile   struct {
			VMSize string `json:"vmSize"`
		} `json:"hardwareProfile"`
		StorageProfile struct {
			ImageReference struct {
				ID        string `json:"id"`
				Publisher string `json:"publisher"`
				Offer     string `json:"offer"`
				SKU       string `json:"sku"`
				Version   string `json:"version"`
			} `json:"imageReference"`
			OSDisk struct {
				OSType      string              `json:"osType"`
				ManagedDisk struct{ ID string } `json:"managedDisk"`
			} `json:"osDisk"`
			DataDisks []struct{ ManagedDisk struct{ ID string } } `json:"dataDisks"`
		} `json:"storageProfile"`
		NetworkProfile struct {
			NetworkInterfaces []struct {
				ID string `json:"id"`
			} `json:"networkInterfaces"`
		} `json:"networkProfile"`
	} `json:"properties"`
	SystemData struct {
		CreatedAt      string `json:"createdAt"`
		LastModifiedAt string `json:"lastModifiedAt"`
	} `json:"systemData"`
}

func (a *azureAdapter) getVirtualMachineDetail(ctx context.Context, request provider.NativeRequest, spec shared.InstanceDetailSpec) (provider.Page, error) {
	if err := shared.ValidateInstanceDetailRequest(spec, request); err != nil {
		return provider.Page{}, err
	}
	subscriptionRaw, err := shared.NativeIdentifier(request.Params, "subscription_id")
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: spec.Operation, Message: err.Error()}
	}
	subscription, err := shared.ExactDetailScope(a.profile.Scopes.Subscriptions, subscriptionRaw, spec.Operation, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	resourceGroup, err := shared.NativeLiteral(request.Params, "resource_group")
	if err != nil || !validAzureStorageSegment(resourceGroup) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: spec.Operation, Message: "resource_group must be a single path-safe ARM segment"}
	}
	name, err := shared.NativeLiteral(request.Params, "name")
	if err != nil || !validAzureStorageSegment(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: spec.Operation, Message: "name must be a single path-safe ARM segment"}
	}
	token, err := a.accessToken(ctx, spec.Operation)
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, spec.Operation)
	}
	endpoint := "https://management.azure.com/subscriptions/" + url.PathEscape(subscription) + "/resourceGroups/" + url.PathEscape(resourceGroup) + "/providers/Microsoft.Compute/virtualMachines/" + url.PathEscape(name) + "?api-version=2024-03-01"
	var detail azureVMDetailResponse
	if err := azureDetailGET(ctx, endpoint, token, spec.Operation, &detail); err != nil {
		return provider.Page{Requests: 1}, err
	}
	id := "/subscriptions/" + subscription + "/resourceGroups/" + resourceGroup + "/providers/Microsoft.Compute/virtualMachines/" + name
	if !strings.EqualFold(detail.ID, id) || !strings.EqualFold(detail.Name, name) {
		return provider.Page{Requests: 1}, &provider.Error{Code: "invalid_provider_response", Operation: spec.Operation, Message: "Azure returned an unexpected virtual machine identity"}
	}
	if _, err := verifyAzureResourceRegion(detail.Location, request.Region, a.profile.Regions, spec.Operation); err != nil {
		return provider.Page{Requests: 1}, err
	}
	return provider.Page{Rows: []map[string]any{a.azureVMDetailRow(detail, subscription, resourceGroup)}, Scanned: 1, Requests: 1}, nil
}

func (a *azureAdapter) azureVMDetailRow(detail azureVMDetailResponse, subscription, resourceGroup string) map[string]any {
	row := shared.NewInstanceDetailRow(a.Provider(), a.name, detail.ID, detail.Name, "compute", "Microsoft.Compute/virtualMachines", detail.Location, subscription)
	if len(detail.Zones) > 0 {
		row["zone"] = detail.Zones[0]
	}
	row["state"] = strings.ToLower(detail.Properties.ProvisioningState)
	tags := map[string]any{}
	for key, value := range detail.Tags {
		tags[key] = value
	}
	row["tags"] = tags
	scope := row["scope"].(map[string]any)
	scope["resource_group_id"] = resourceGroup
	created := detail.SystemData.CreatedAt
	if created == "" {
		created = detail.Properties.TimeCreated
	}
	shared.SetDetailTime(row, "created_at", created, time.RFC3339, time.RFC3339Nano)
	shared.SetDetailTime(row, "updated_at", detail.SystemData.LastModifiedAt, time.RFC3339, time.RFC3339Nano)
	image := detail.Properties.StorageProfile.ImageReference.ID
	if image == "" {
		parts := []string{detail.Properties.StorageProfile.ImageReference.Publisher, detail.Properties.StorageProfile.ImageReference.Offer, detail.Properties.StorageProfile.ImageReference.SKU, detail.Properties.StorageProfile.ImageReference.Version}
		image = strings.Trim(strings.Join(parts, "/"), "/")
	}
	networkInterfaces := make([]string, 0, len(detail.Properties.NetworkProfile.NetworkInterfaces))
	for _, item := range detail.Properties.NetworkProfile.NetworkInterfaces {
		networkInterfaces = shared.AppendUniqueText(networkInterfaces, item.ID)
	}
	attributes := row["attributes"].(map[string]any)
	attributes["instance_type"] = detail.Properties.HardwareProfile.VMSize
	attributes["image_id"] = image
	attributes["os_type"] = detail.Properties.StorageProfile.OSDisk.OSType
	attributes["network_interface_ids"] = networkInterfaces
	attributes["license_type"] = detail.Properties.LicenseType
	attributes["billing_mode"] = detail.Properties.Priority
	attributes["eviction_policy"] = detail.Properties.EvictionPolicy
	shared.SetRelated(row, "network_interface_ids", networkInterfaces)
	volumes := []string{detail.Properties.StorageProfile.OSDisk.ManagedDisk.ID}
	for _, disk := range detail.Properties.StorageProfile.DataDisks {
		volumes = append(volumes, disk.ManagedDisk.ID)
	}
	shared.SetRelated(row, "volume_ids", volumes)
	row["native"].(map[string]any)["instance_type"] = detail.Properties.HardwareProfile.VMSize
	return row
}
