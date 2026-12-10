package azure

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var azureStorageAccountName = regexp.MustCompile(`^[a-z0-9]{3,24}$`)

var azureStorageFileSystem = regexp.MustCompile(`^[$a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)

var azureACLPrincipalID = regexp.MustCompile(`^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$`)

var azureACLMode = regexp.MustCompile(`^[r-][w-][x-]$`)

func (a *azureAdapter) readAzurePathACL(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := shared.ObjectACLOperation(a.Provider())
	path, err := shared.ObjectACLKey(req, op)
	if err != nil {
		return provider.Page{}, err
	}
	if !shared.StorageAccessAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow storage"}
	}
	sub, _ := shared.NativeLiteral(req.Params, "subscription_id")
	group, _ := shared.NativeLiteral(req.Params, "resource_group")
	name, _ := shared.NativeLiteral(req.Params, "account")
	filesystem, _ := shared.NativeLiteral(req.Params, "filesystem")
	if !validAzureStorageSegment(sub) || !validAzureStorageSegment(group) || !azureStorageAccountName.MatchString(name) ||
		!azureStorageFileSystem.MatchString(filesystem) || strings.Contains(filesystem, "--") || strings.Contains(path, "//") || strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected exact Azure account, filesystem and path identifiers"}
	}
	sub, err = shared.ExactDetailScope(a.profile.Scopes.Subscriptions, sub, op.Name, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	armPath := "/subscriptions/" + sub + "/resourceGroups/" + group + "/providers/Microsoft.Storage/storageAccounts/" + name
	escapedPath, _, _ := azureStorageAccountPath(armPath, sub)
	token, err := a.accessToken(ctx, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	var account azureStorageAccessResource
	if err := azureDetailGET(ctx, azureStorageURL(escapedPath), token, op.Name, &account); err != nil {
		return page, err
	}
	if !strings.EqualFold(account.ID, armPath) {
		return page, shared.InvalidDatabaseResponse(op.Name, "ARM returned a different storage account")
	}
	region, err := shared.VerifyDetailRegion(shared.StorageRegion(account.Location), req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return page, err
	}
	id := account.ID + "/filesystems/" + filesystem + "/" + path
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, path, op.Service, "Microsoft.Storage/DataLakePath", "storage", "object", region, sub)
	row["scope"].(map[string]any)["resource_group_id"] = group
	attrs := row["attributes"].(map[string]any)
	state := map[string]any{"path_acl": "unavailable", "effective_access": "not_collected"}
	attrs["evidence"] = state
	page.Rows, page.Scanned = []map[string]any{row}, 1
	enabled, known := account.Properties["isHnsEnabled"].(bool)
	if !known {
		page.Incomplete = shared.StorageAccessIssue(op.Name, id, "ARM did not establish whether the account uses hierarchical namespace", nil)
		return page, nil
	}
	attrs["hierarchical_namespace_enabled"] = enabled
	if !enabled {
		state["path_acl"] = "not_applicable"
		return page, nil
	}
	partial := func(cause error) (provider.Page, error) {
		page.Incomplete = shared.StorageAccessIssue(op.Name, id, "could not collect the Data Lake path ACL", cause)
		state["path_acl"] = shared.StorageEvidenceState(page.Incomplete)
		return page, nil
	}
	dataToken, err := a.tokenForScope(ctx, op.Name, "https://storage.azure.com/.default")
	if err != nil {
		return partial(err)
	}
	endpoint := url.URL{Scheme: "https", Host: name + ".dfs.core.windows.net", Path: "/" + filesystem + "/" + path, RawQuery: "action=getAccessControl&upn=false"}
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, endpoint.String(), nil)
	if err != nil {
		return partial(err)
	}
	request.Header.Set("Authorization", "Bearer "+dataToken)
	request.Header.Set("x-ms-version", "2023-08-03")
	client := providerkit.SafeHTTPClient()
	page.Requests++
	response, err := client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return page, ctx.Err()
		}
		return partial(&provider.Error{Code: "azure_api_error", Operation: op.Name, Retryable: true, Message: "Data Lake ACL endpoint could not be reached"})
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return partial(shared.StorageHTTPError(op.Name, "Data Lake ACL request failed", response.StatusCode))
	}
	access, defaults, ok := azurePathACL(response.Header.Get("x-ms-acl"))
	if !ok {
		return partial(shared.InvalidDatabaseResponse(op.Name, "Data Lake did not return a supported POSIX ACL"))
	}
	switch typ := response.Header.Get("x-ms-resource-type"); typ {
	case "file":
		if len(defaults) != 0 {
			return partial(shared.InvalidDatabaseResponse(op.Name, "Data Lake returned a default ACL for a file"))
		}
	case "directory":
		row["kind"] = "directory"
	default:
		return partial(shared.InvalidDatabaseResponse(op.Name, "Data Lake did not confirm the path resource type"))
	}
	attrs["access_acl"], attrs["default_acl"] = access, defaults
	state["path_acl"] = "collected"
	return page, nil
}

func azurePathACL(header string) (access, defaults []map[string]any, valid bool) {
	if header == "" || len(header) > 64<<10 {
		return nil, nil, false
	}
	access, defaults = []map[string]any{}, []map[string]any{}
	seen := map[string]bool{}
	for _, raw := range strings.Split(header, ",") {
		isDefault := strings.HasPrefix(raw, "default:")
		parts := strings.Split(strings.TrimPrefix(raw, "default:"), ":")
		if len(parts) != 3 || !azureACLMode.MatchString(parts[2]) {
			return nil, nil, false
		}
		tag, principal := parts[0], parts[1]
		switch tag {
		case "user", "group":
			if principal != "" && !azureACLPrincipalID.MatchString(principal) {
				return nil, nil, false
			}
		case "mask", "other":
			if principal != "" {
				return nil, nil, false
			}
		default:
			return nil, nil, false
		}
		key := strings.TrimSuffix(raw, parts[2])
		if seen[key] {
			return nil, nil, false
		}
		seen[key] = true
		entry := map[string]any{"tag": tag, "permissions": parts[2]}
		if principal != "" {
			entry["principal_id"] = principal
		}
		if isDefault {
			defaults = append(defaults, entry)
		} else {
			access = append(access, entry)
		}
	}
	if len(access) == 0 || !seen["user::"] || !seen["group::"] || !seen["other::"] {
		return nil, nil, false
	}
	return access, defaults, true
}
