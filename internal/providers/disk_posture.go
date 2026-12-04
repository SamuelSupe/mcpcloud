package providers

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

func diskPostureOperations(cloud model.Provider) []provider.Operation {
	if cloud == model.ProviderAzure {
		params := detailParameters("subscription_id", "resource_group", "name")
		return []provider.Operation{
			operation(provider.AzureDiskPostureOperation, cloud, "compute", "Read one Azure managed disk's encryption and relationships", params),
			operation(provider.AzureSnapshotPostureOperation, cloud, "compute", "Read one Azure managed snapshot's encryption and source resource", params),
		}
	}
	params := detailParameters("project_id", "location", "name")
	return []provider.Operation{
		operation(provider.GCPDiskPostureOperation, cloud, "compute", "Read one zonal or regional Compute Engine disk's encryption and relationships", params),
		operation(provider.GCPSnapshotPostureOperation, cloud, "compute", "Read one global or regional Compute Engine snapshot's encryption and source disk", params),
	}
}

func (a *azureAdapter) readDiskPosture(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, deepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "the resource returns one detail row"}
	}
	sub, _ := nativeLiteral(req.Params, "subscription_id")
	group, _ := nativeLiteral(req.Params, "resource_group")
	name, _ := nativeLiteral(req.Params, "name")
	for _, value := range []string{sub, group, name} {
		if !validAzureStorageSegment(value) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "subscription, resource group and name must identify an exact managed resource"}
		}
	}
	if _, err := exactDetailScope(a.profile.Scopes.Subscriptions, sub, op.Name, "subscription_id"); err != nil {
		return provider.Page{}, err
	}
	kind, collection := "disk", "disks"
	if op.Name == provider.AzureSnapshotPostureOperation {
		kind, collection = "snapshot", "snapshots"
	}
	id := "/subscriptions/" + sub + "/resourceGroups/" + group + "/providers/Microsoft.Compute/" + collection + "/" + name
	path := "/subscriptions/" + url.PathEscape(sub) + "/resourceGroups/" + url.PathEscape(group) + "/providers/Microsoft.Compute/" + collection + "/" + url.PathEscape(name)
	token, err := a.accessToken(ctx, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	var detail struct {
		ID, Location, ManagedBy string
		ManagedByExtended       []string
		Properties              struct {
			Encryption   struct{ Type string }
			CreationData struct{ SourceResourceID string }
		}
	}
	if err := azureDetailGET(ctx, "https://management.azure.com"+path+"?api-version=2026-03-02", token, op.Name, &detail); err != nil {
		return provider.Page{Requests: 1}, err
	}
	if !strings.EqualFold(id, detail.ID) {
		return provider.Page{Requests: 1}, invalidDatabaseResponse(op.Name, "ARM returned a different managed resource")
	}
	region, err := verifyDetailRegion(detail.Location, req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	row := newDeepDetailRow(a.Provider(), a.name, detail.ID, name, "compute", "Microsoft.Compute/"+collection, "compute", kind, region, sub)
	attrs := row["attributes"].(map[string]any)
	attrs["encrypted"] = true
	switch detail.Properties.Encryption.Type {
	case "", "EncryptionAtRestWithPlatformKey":
		attrs["encryption_key_manager"] = "platform"
	case "EncryptionAtRestWithCustomerKey":
		attrs["encryption_key_manager"] = "customer"
	case "EncryptionAtRestWithPlatformAndCustomerKeys":
		attrs["encryption_key_manager"] = "platform_and_customer"
	}
	setRelated(row, "instance_ids", append(detail.ManagedByExtended, detail.ManagedBy))
	setRelated(row, "source_resource_ids", []string{detail.Properties.CreationData.SourceResourceID})
	return oneDeepDetailPage(row), nil
}

func (a *gcpAdapter) readDiskPosture(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, deepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "the resource returns one detail row"}
	}
	project, _ := nativeLiteral(req.Params, "project_id")
	location, _ := nativeLiteral(req.Params, "location")
	name, _ := nativeLiteral(req.Params, "name")
	if !validGCPIdentifier(project) || !validGCPIdentifier(location) || !validGCPIdentifier(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "project, location and name must identify an exact Compute Engine resource"}
	}
	if _, err := a.scope("projects/" + project); err != nil {
		return provider.Page{}, attributeInstanceDetailError(err, op.Name)
	}
	kind, collection, assetType, keyField := "disk", "disks", "Disk", "diskEncryptionKey"
	snapshot := op.Name == provider.GCPSnapshotPostureOperation
	if snapshot {
		kind, collection, assetType, keyField = "snapshot", "snapshots", "Snapshot", "snapshotEncryptionKey"
	}
	region := gcpRegionForLocation(location)
	loc := "regions/" + location
	if location == "global" && snapshot {
		loc = "global"
		if req.Region != "" && req.Region != "*" && req.Region != "global" {
			return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "a global snapshot cannot be read in a restricted region"}
		}
	} else {
		if location == "global" || (snapshot && region != location) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "the selected resource type does not support this location"}
		}
		if region != location {
			loc = "zones/" + location
		}
		if _, err := verifyDetailRegion(region, req.Region, a.profile.Regions, op.Name); err != nil {
			return provider.Page{}, err
		}
	}
	path := "/projects/" + project + "/" + loc + "/" + collection + "/" + name
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, err
	}
	type encryptionKey struct{ KMSKeyName, SHA256 string }
	var detail struct {
		Name, SelfLink, SourceDisk, SourceSnapshot string
		DiskEncryptionKey, SnapshotEncryptionKey   *encryptionKey
		Users                                      []string
	}
	fields := "name,selfLink,sourceSnapshot,users," + keyField + "(kmsKeyName,sha256)"
	if snapshot {
		fields = "name,selfLink,sourceDisk," + keyField + "(kmsKeyName,sha256)"
	}
	endpoint := "https://compute.googleapis.com/compute/v1" + path + "?" + url.Values{"fields": {fields}}.Encode()
	if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, op.Name, &detail); err != nil {
		return provider.Page{Requests: 1}, err
	}
	if detail.Name != name || (detail.SelfLink != "https://www.googleapis.com/compute/v1"+path && detail.SelfLink != "https://compute.googleapis.com/compute/v1"+path) {
		return provider.Page{Requests: 1}, invalidDatabaseResponse(op.Name, "Compute Engine returned a different resource")
	}
	row := newDeepDetailRow(a.Provider(), a.name, "//compute.googleapis.com"+path, name, "compute", "compute.googleapis.com/"+assetType, "compute", kind, region, project)
	attrs := row["attributes"].(map[string]any)
	attrs["encrypted"] = true
	key := detail.DiskEncryptionKey
	if snapshot {
		key = detail.SnapshotEncryptionKey
	}
	switch {
	case key == nil:
		attrs["encryption_key_manager"] = "platform"
	case key.KMSKeyName != "":
		attrs["encryption_key_manager"] = "customer"
	case key.SHA256 != "":
		attrs["encryption_key_manager"] = "customer_supplied"
	}
	setRelated(row, "instance_ids", detail.Users)
	setRelated(row, "volume_ids", []string{detail.SourceDisk})
	setRelated(row, "snapshot_ids", []string{detail.SourceSnapshot})
	return oneDeepDetailPage(row), nil
}
