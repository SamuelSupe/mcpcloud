package azure

import (
	"context"
	"encoding/xml"
	"fmt"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func (a *azureAdapter) readObjects(ctx context.Context, req provider.NativeRequest, spec shared.DeepDetailSpec) (provider.Page, error) {
	if err := shared.ValidateObjectList(req, spec); err != nil {
		return provider.Page{}, err
	}
	if !shared.StorageAccessAllowed(a.profile, "storage") {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: spec.Operation, Message: "profile services must allow storage"}
	}
	sub, err := shared.NativeIdentifier(req.Params, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	sub, err = shared.ExactDetailScope(a.profile.Scopes.Subscriptions, sub, spec.Operation, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	rg, err := shared.NativeIdentifier(req.Params, "resource_group")
	if err != nil {
		return provider.Page{}, err
	}
	account, err := shared.NativeIdentifier(req.Params, "account")
	if err != nil {
		return provider.Page{}, err
	}
	container, err := shared.NativeIdentifier(req.Params, "container")
	if err != nil {
		return provider.Page{}, err
	}
	if !shared.StorageAccountPattern.MatchString(account) || !shared.StorageContainerPattern.MatchString(container) || strings.Contains(container, "--") {
		return provider.Page{}, fmt.Errorf("invalid storage account or container")
	}
	armToken, err := a.accessToken(ctx, spec.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	accountID := "/subscriptions/" + url.PathEscape(sub) + "/resourceGroups/" + url.PathEscape(rg) + "/providers/Microsoft.Storage/storageAccounts/" + account
	detail := map[string]any{}
	if err = azureDetailGET(ctx, "https://management.azure.com"+accountID+"?api-version=2023-05-01", armToken, spec.Operation, &detail); err != nil {
		return provider.Page{}, err
	}
	if !strings.EqualFold(shared.StringValue(detail["id"]), accountID) {
		return provider.Page{}, fmt.Errorf("storage account scope mismatch")
	}
	region, err := verifyAzureResourceRegion(shared.StringValue(detail["location"]), req.Region, a.profile.Regions, spec.Operation)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	cred, err := a.tokenCredential()
	if err != nil {
		return provider.Page{}, fmt.Errorf("storage credential unavailable")
	}
	access, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{"https://storage.azure.com/.default"}})
	if err != nil {
		return provider.Page{}, fmt.Errorf("storage token request failed")
	}
	token := access.Token
	query := url.Values{"restype": {"container"}, "comp": {"list"}, "maxresults": {strconv.Itoa(shared.ObjectPageSize(req.Limit))}}
	if req.PageToken != "" {
		query.Set("marker", req.PageToken)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+account+".blob.core.windows.net/"+container+"?"+query.Encode(), nil)
	if err != nil {
		return provider.Page{}, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("x-ms-version", "2023-11-03")
	client := providerkit.NewSafeHTTPClient(30*time.Second, nil)
	response, err := client.Do(request)
	if err != nil {
		return provider.Page{}, fmt.Errorf("Blob metadata request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return provider.Page{}, &provider.Error{Code: "storage_api_error", Operation: spec.Operation, Message: fmt.Sprintf("Blob list HTTP %d", response.StatusCode)}
	}
	var data shared.BlobList
	if err = xml.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&data); err != nil {
		return provider.Page{}, fmt.Errorf("invalid Blob list response")
	}
	if len(data.Blobs) > shared.ObjectPageSize(req.Limit) || (data.Next != "" && data.Next == req.PageToken) {
		return provider.Page{}, fmt.Errorf("invalid Blob list pagination")
	}
	page := provider.Page{Requests: 2, Scanned: len(data.Blobs), NextToken: data.Next}
	for _, b := range data.Blobs {
		page.Rows = append(page.Rows, shared.ObjectRow(a.Provider(), a.name, sub, region, accountID+"/blobServices/default/containers/"+container, b.Name, map[string]any{"size_bytes": b.Properties.Size, "blob_type": b.Properties.Type, "last_modified": b.Properties.Modified, "etag": b.Properties.ETag, "access_tier": b.Properties.Tier}))
	}
	return page, nil
}
