package azure

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/url"
	"strings"
)

func (a *azureAdapter) readNetworkDetail(ctx context.Context, req provider.NativeRequest, spec shared.DeepDetailSpec) (provider.Page, error) {
	if err := shared.ValidateDeepDetailRequest(spec, req); err != nil {
		return provider.Page{}, err
	}
	subRaw, err := shared.NativeIdentifier(req.Params, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	sub, err := shared.ExactDetailScope(a.profile.Scopes.Subscriptions, subRaw, spec.Operation, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	rg, err := shared.NativeIdentifier(req.Params, "resource_group")
	if err != nil {
		return provider.Page{}, err
	}
	name, err := shared.NativeIdentifier(req.Params, "name")
	if err != nil {
		return provider.Page{}, err
	}
	typ, ok := shared.AzureNetworkTypes[spec.Operation]
	if !ok {
		return provider.Page{}, fmt.Errorf("unregistered network operation")
	}
	token, err := a.accessToken(ctx, spec.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	resourceID := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.Network/" + typ + "/" + name
	endpoint := "https://management.azure.com/subscriptions/" + url.PathEscape(sub) + "/resourceGroups/" + url.PathEscape(rg) + "/providers/Microsoft.Network/" + typ + "/" + url.PathEscape(name) + "?api-version=2024-05-01"
	detail := map[string]any{}
	if err := azureDetailGET(ctx, endpoint, token, spec.Operation, &detail); err != nil {
		return provider.Page{}, err
	}
	if shared.StringValue(detail["id"]) == "" {
		return provider.Page{}, shared.DeepNotFound(spec.Operation, spec.Kind)
	}
	if !strings.EqualFold(shared.StringValue(detail["id"]), resourceID) {
		return provider.Page{Requests: 1}, shared.InvalidDatabaseResponse(spec.Operation, "ARM returned network evidence outside the selected resource")
	}
	region, err := verifyAzureResourceRegion(shared.StringValue(detail["location"]), req.Region, a.profile.Regions, spec.Operation)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	return shared.OneDeepDetailPage(shared.NetworkDetailRow(a.Provider(), a.name, sub, region, "Microsoft.Network/"+typ, detail)), nil
}
