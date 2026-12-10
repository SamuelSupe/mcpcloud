package azure

import (
	"context"
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/netip"
	"net/url"
	"strings"
)

const azureStorageAPIVersion = "2023-05-01"

const azureContainersPath = "/blobServices/default/containers"

type azureStorageAccessResource struct {
	ID, Name, Kind, Location string
	Properties               map[string]any
}

type azureStorageWalk struct {
	Accounts                   []azureStorageAccessResource
	AccountNext, ContainerNext string
}

func (a *azureAdapter) listStorageAccess(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AzureStorageAccessOperation
	if !shared.StorageAccessAllowed(a.profile, "microsoft.storage") {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "profile services must allow storage"}
	}
	if len(req.Accounts) != 1 {
		return provider.Page{}, &provider.Error{Code: "invalid_scope", Operation: op, Message: "storage access requires one configured subscription per target"}
	}
	sub, err := shared.ExactDetailScope(a.profile.Scopes.Subscriptions, req.Accounts[0], op, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	var walk azureStorageWalk
	if req.PageToken != "" && json.Unmarshal([]byte(req.PageToken), &walk) != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "invalid Azure storage scan cursor"}
	}
	accountListPath := "/subscriptions/" + url.PathEscape(sub) + "/providers/Microsoft.Storage/storageAccounts"
	if walk.AccountNext != "" && !validAzureARMContinuation(walk.AccountNext, accountListPath, azureStorageAPIVersion) {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "invalid Azure storage account continuation"}
	}
	token, err := a.accessToken(ctx, op)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	if len(walk.Accounts) == 0 {
		resources, next, err := azureStorageAccessList(ctx, token, op, accountListPath, walk.AccountNext)
		if err := ctx.Err(); err != nil {
			return page, err
		}
		if err != nil {
			if len(resources) == 0 {
				return page, err
			}
			page.Incomplete = shared.StorageAccessIssue(op, "/subscriptions/"+sub, "could not continue listing Azure storage accounts", err)
		}
		page.Scanned = len(resources)
		seen := map[string]bool{}
		for _, account := range resources {
			path, _, ok := azureStorageAccountPath(account.ID, sub)
			if !ok || account.Location == "" || seen[strings.ToLower(path)] {
				return page, &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "ARM returned an invalid, duplicate or out-of-scope storage account"}
			}
			seen[strings.ToLower(path)] = true
			if !strings.EqualFold(account.Kind, "FileStorage") && shared.StorageRegionAllowed(account.Location, a.profile.Regions) {
				account.Properties = azureStorageAccountProperties(account.Properties)
				walk.Accounts = append(walk.Accounts, account)
			}
		}
		walk.AccountNext = next
	} else {
		account := walk.Accounts[0]
		id := account.ID
		accountPath, group, ok := azureStorageAccountPath(id, sub)
		if !ok {
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "invalid account in Azure storage scan cursor"}
		}
		containerPath := accountPath + azureContainersPath
		if walk.ContainerNext != "" && !validAzureARMContinuation(walk.ContainerNext, containerPath, azureStorageAPIVersion) {
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "invalid Azure container continuation"}
		}
		if shared.StorageRegionAllowed(account.Location, a.profile.Regions) {
			containers, next, err := azureStorageAccessList(ctx, token, op, containerPath, walk.ContainerNext)
			if ctx.Err() != nil {
				return page, ctx.Err()
			}
			if err != nil {
				page.Incomplete = shared.StorageAccessIssue(op, id, "could not list Azure Blob containers", err)
			}
			page.Scanned = len(containers)
			for _, container := range containers {
				if !azureStorageContainerID(id, container.ID, container.Name) {
					page.Incomplete = shared.StorageAccessIssue(op, id, "ARM returned a container outside the requested storage account", &provider.Error{Code: "invalid_provider_response"})
					continue
				}
				row := shared.NewDeepDetailRow(a.Provider(), a.name, container.ID, container.Name, "microsoft.storage", "Microsoft.Storage/storageAccounts/blobServices/containers", "storage", "container", shared.StorageRegion(account.Location), sub)
				row["scope"].(map[string]any)["resource_group_id"] = group
				attrs := row["attributes"].(map[string]any)
				if !azureStorageAccessAttributes(attrs, account, container.Properties) && page.Incomplete == nil {
					page.Incomplete = shared.StorageAccessIssue(op, container.ID, "ARM did not report sufficient Blob access settings", nil)
				}
				page.Rows = append(page.Rows, row)
			}
			if next != "" {
				walk.ContainerNext = next
				return withAzureStorageCursor(page, walk), nil
			}
		}
		walk.Accounts, walk.ContainerNext = walk.Accounts[1:], ""
	}
	return withAzureStorageCursor(page, walk), nil
}

func withAzureStorageCursor(page provider.Page, walk azureStorageWalk) provider.Page {
	if len(walk.Accounts) != 0 || walk.AccountNext != "" {
		raw, _ := json.Marshal(walk)
		page.NextToken = string(raw)
	}
	return page
}

func azureStorageURL(path string) string {
	return "https://management.azure.com" + path + "?api-version=" + azureStorageAPIVersion
}

func azureStorageAccessList(ctx context.Context, token, op, path, cursor string) ([]azureStorageAccessResource, string, error) {
	endpoint := azureStorageURL(path)
	if cursor != "" {
		endpoint = cursor
	}
	var response struct {
		Value    *[]azureStorageAccessResource
		NextLink string
	}
	if err := azureDetailGET(ctx, endpoint, token, op, &response); err != nil {
		return nil, "", err
	}
	if response.Value == nil {
		return nil, "", &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "ARM storage list was missing its value array"}
	}
	if response.NextLink != "" && (!validAzureARMContinuation(response.NextLink, path, azureStorageAPIVersion) || response.NextLink == cursor) {
		return *response.Value, "", &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "invalid ARM storage list continuation"}
	}
	return *response.Value, response.NextLink, nil
}

func azureStorageAccountPath(id, subscription string) (path, resourceGroup string, valid bool) {
	parts := strings.Split(strings.TrimPrefix(id, "/"), "/")
	if len(parts) != 8 || !strings.HasPrefix(id, "/") || !strings.EqualFold(parts[0], "subscriptions") || !strings.EqualFold(parts[1], subscription) ||
		!strings.EqualFold(parts[2], "resourceGroups") || !strings.EqualFold(parts[4], "providers") || !strings.EqualFold(parts[5], "Microsoft.Storage") || !strings.EqualFold(parts[6], "storageAccounts") {
		return "", "", false
	}
	resourceGroup = parts[3]
	for i, part := range parts {
		if !validAzureStorageSegment(part) {
			return "", "", false
		}
		parts[i] = url.PathEscape(part)
	}
	return "/" + strings.Join(parts, "/"), resourceGroup, true
}

func azureStorageContainerID(account, id, name string) bool {
	return validAzureStorageSegment(name) && strings.EqualFold(id, account+azureContainersPath+"/"+name)
}

func validAzureStorageSegment(value string) bool {
	return value != "" && value != "." && value != ".." && !strings.ContainsAny(value, "/\\%?#\r\n\x00")
}

func azureStorageAccessAttributes(attrs map[string]any, account azureStorageAccessResource, container map[string]any) bool {
	attrs["access_surface"], attrs["account_id"] = "blob_service", account.ID
	evidence := map[string]any{"acl": "unavailable", "public_access_block": "unavailable", "policy": "not_applicable", "object_acl": "not_applicable", "network": "unavailable"}
	attrs["evidence"] = evidence
	allowed, hasAllowed := account.Properties["allowBlobPublicAccess"].(bool)
	if hasAllowed {
		attrs["account_allows_public_access"], attrs["public_access_blocked"] = allowed, !allowed
		evidence["public_access_block"] = "collected"
	}
	if access := shared.StringValue(account.Properties["publicNetworkAccess"]); access != "" {
		attrs["public_network_access"] = access
	}
	if tls := shared.StringValue(account.Properties["minimumTlsVersion"]); tls != "" {
		attrs["minimum_tls_version"] = tls
	}
	if rules, ok := account.Properties["networkAcls"].(map[string]any); ok {
		attrs["network_acls"] = shared.SelectNetworkFields(rules, azureStorageNetworkFields)
		evidence["network"] = "collected"
	}
	access := strings.ToLower(shared.StringValue(container["publicAccess"]))
	hasACL := access == "none" || access == "blob" || access == "container"
	if hasACL {
		attrs["container_public_access"], attrs["acl_anonymous_read"] = access, access != "none"
		evidence["acl"] = "collected"
	}
	attrs["anonymous_write"] = false
	if hasAllowed && !allowed || hasACL && access == "none" {
		attrs["anonymous_read"] = false
	} else if hasAllowed && hasACL {
		attrs["anonymous_read"] = true
	}
	networkAccess := shared.StringValue(account.Properties["publicNetworkAccess"])
	networkACL, _ := account.Properties["networkAcls"].(map[string]any)
	if attrs["anonymous_read"] == false || strings.EqualFold(networkAccess, "Disabled") {
		attrs["unrestricted_public_endpoint_anonymous_read"] = false
	} else if strings.EqualFold(networkAccess, "Enabled") {
		switch strings.ToLower(shared.StringValue(networkACL["defaultAction"])) {
		case "deny":
			attrs["unrestricted_public_endpoint_anonymous_read"] = false
		case "allow":
			if attrs["anonymous_read"] == true {
				attrs["unrestricted_public_endpoint_anonymous_read"] = true
			}
		}
	}
	return hasAllowed && hasACL
}

var azureStorageNetworkFields = map[string]bool{
	"defaultAction": true, "bypass": true, "ipRules": true, "value": true, "action": true,
	"virtualNetworkRules": true, "id": true, "resourceAccessRules": true, "resourceId": true, "tenantId": true,
}

func azureStorageAccountProperties(properties map[string]any) map[string]any {
	out := shared.SelectNetworkFields(properties, map[string]bool{
		"allowBlobPublicAccess": true, "publicNetworkAccess": true, "minimumTlsVersion": true,
	}).(map[string]any)
	if acl, ok := properties["networkAcls"].(map[string]any); ok {
		out["networkAcls"] = shared.SelectNetworkFields(acl, azureStorageNetworkFields)
	}
	return out
}

func evaluateAzurePublicBlobSource(attrs, properties map[string]any, source netip.Addr) {
	evidence := attrs["evidence"].(map[string]any)
	decision := azurePublicBlobFirewall(properties, source)
	attrs["source_ipv4_firewall_decision"] = decision
	evidence["source_ipv4_anonymous_blob_read"] = "unavailable"
	switch {
	case decision == "denied" || attrs["anonymous_read"] == false:
		attrs["source_ipv4_anonymous_blob_read"] = false
	case decision == "allowed" && attrs["anonymous_read"] == true:
		attrs["source_ipv4_anonymous_blob_read"] = true
	default:
		return
	}
	evidence["source_ipv4_anonymous_blob_read"] = "collected"
}

func azurePublicBlobFirewall(properties map[string]any, source netip.Addr) string {
	switch strings.ToLower(shared.StringValue(properties["publicNetworkAccess"])) {
	case "disabled":
		return "denied"
	case "enabled":
	default:
		return "unknown"
	}
	acl, _ := properties["networkAcls"].(map[string]any)
	switch strings.ToLower(shared.StringValue(acl["defaultAction"])) {
	case "allow":
		return "allowed"
	case "deny":
	default:
		return "unknown"
	}
	rules, ok := acl["ipRules"].([]any)
	if !ok {
		return "unknown"
	}
	matched, incomplete := false, false
	for _, rule := range rules {
		ipRule, _ := rule.(map[string]any)
		value := shared.StringValue(ipRule["value"])
		if !strings.EqualFold(shared.StringValue(ipRule["action"]), "Allow") {
			incomplete = true
			continue
		}
		if addr, err := netip.ParseAddr(value); err == nil && addr.Is4() {
			matched = matched || addr == source
			continue
		}
		if prefix, err := netip.ParsePrefix(value); err == nil && prefix.Addr().Is4() {
			matched = matched || prefix.Contains(source)
		} else {
			incomplete = true
		}
	}
	if incomplete {
		return "unknown"
	}
	if matched {
		return "allowed"
	}
	return "denied"
}
