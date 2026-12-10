package gcp

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/url"
)

func (a *gcpAdapter) readDiskPosture(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "the resource returns one detail row"}
	}
	project, _ := shared.NativeLiteral(req.Params, "project_id")
	location, _ := shared.NativeLiteral(req.Params, "location")
	name, _ := shared.NativeLiteral(req.Params, "name")
	if !validGCPIdentifier(project) || !validGCPIdentifier(location) || !validGCPIdentifier(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "project, location and name must identify an exact Compute Engine resource"}
	}
	if _, err := a.scope("projects/" + project); err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, op.Name)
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
		if _, err := shared.VerifyDetailRegion(region, req.Region, a.profile.Regions, op.Name); err != nil {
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
		return provider.Page{Requests: 1}, shared.InvalidDatabaseResponse(op.Name, "Compute Engine returned a different resource")
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, "//compute.googleapis.com"+path, name, "compute", "compute.googleapis.com/"+assetType, "compute", kind, region, project)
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
	shared.SetRelated(row, "instance_ids", detail.Users)
	shared.SetRelated(row, "volume_ids", []string{detail.SourceDisk})
	shared.SetRelated(row, "snapshot_ids", []string{detail.SourceSnapshot})
	return shared.OneDeepDetailPage(row), nil
}
