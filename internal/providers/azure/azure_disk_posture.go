package azure

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/url"
	"strings"
)

func (a *azureAdapter) readDiskPosture(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "the resource returns one detail row"}
	}
	sub, _ := shared.NativeLiteral(req.Params, "subscription_id")
	group, _ := shared.NativeLiteral(req.Params, "resource_group")
	name, _ := shared.NativeLiteral(req.Params, "name")
	for _, value := range []string{sub, group, name} {
		if !validAzureStorageSegment(value) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "subscription, resource group and name must identify an exact managed resource"}
		}
	}
	if _, err := shared.ExactDetailScope(a.profile.Scopes.Subscriptions, sub, op.Name, "subscription_id"); err != nil {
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
		return provider.Page{Requests: 1}, shared.InvalidDatabaseResponse(op.Name, "ARM returned a different managed resource")
	}
	region, err := verifyAzureResourceRegion(detail.Location, req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, detail.ID, name, "compute", "Microsoft.Compute/"+collection, "compute", kind, region, sub)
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
	shared.SetRelated(row, "instance_ids", append(detail.ManagedByExtended, detail.ManagedBy))
	shared.SetRelated(row, "source_resource_ids", []string{detail.Properties.CreationData.SourceResourceID})
	return shared.OneDeepDetailPage(row), nil
}
