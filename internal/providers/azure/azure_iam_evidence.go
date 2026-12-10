package azure

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/url"
	"regexp"
	"strings"
)

const azureRoleDefinitionEvidence = provider.AzureRoleDefinitionEvidenceOperation

const azureRoleAssignmentEvidence = provider.AzureRoleAssignmentEvidenceOperation

const azureCallerPermissionsOperation = "azure.authorization.list_caller_permissions"

const azureRoleAssignmentsAtScope = "azure.authorization.list_role_assignments_at_scope"

const azureDenyAssignmentsAtScope = "azure.authorization.list_deny_assignments_at_scope"

func azureIAMEvidenceOperations() []provider.Operation {
	return []provider.Operation{
		shared.OperationEvidence(shared.Operation(azureRoleDefinitionEvidence, model.ProviderAzure, "authorization", "Read permission statements and assignable scopes for one role definition", shared.DetailParameters("resource_id")), "Microsoft.Authorization/roleDefinitions/read", "attributes.permissions attributes.assignable_scopes"),
		shared.OperationEvidence(shared.Operation(azureRoleAssignmentEvidence, model.ProviderAzure, "authorization", "Read an exact role assignment and its conditions", shared.DetailParameters("resource_id")), "Microsoft.Authorization/roleAssignments/read", "principal principal_type resource_id roles condition attributes.posture.assignment_scope attributes.posture.assignment_condition attributes.posture.role_definition_id"),
		shared.OperationEvidence(shared.Operation(provider.AzureProviderOperationsCatalog, model.ProviderAzure, "authorization", "Get the RBAC operation catalog for one resource provider namespace", shared.DetailParameters("namespace")), "Microsoft.Authorization/providerOperations/read", "attributes.operations"),
		shared.OperationEvidence(shared.Operation(azureRoleAssignmentsAtScope, model.ProviderAzure, "authorization", "Read role assignments at or above a resource in a configured subscription", shared.DetailParameters("resource_id")), "Microsoft.Authorization/roleAssignments/read", "resource_id attributes.assignments attributes.evidence"),
		shared.OperationEvidence(shared.Operation(azureDenyAssignmentsAtScope, model.ProviderAzure, "authorization", "Read deny assignments at or above a resource in a configured subscription", shared.DetailParameters("resource_id")), "Microsoft.Authorization/denyAssignments/read", "resource_id attributes.assignments attributes.evidence"),
		shared.OperationEvidence(shared.Operation(azureCallerPermissionsOperation, model.ProviderAzure, "authorization", "List reported permissions for the authenticated caller on one ARM resource in a configured subscription", shared.DetailParameters("resource_id")), "Microsoft.Authorization/permissions/read", "resource_id attributes.permissions attributes.evidence"),
	}
}

func (a *azureAdapter) readAuthorizationEvidence(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if op.Name == provider.AzureProviderOperationsCatalog {
		return a.readProviderOperations(ctx, req, op)
	}
	if op.Name == azureCallerPermissionsOperation || op.Name == azureRoleAssignmentsAtScope || op.Name == azureDenyAssignmentsAtScope {
		return a.listResourceAuthorization(ctx, req, op)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "role evidence returns an exact resource"}
	}
	if len(a.profile.Services) != 0 && !shared.StringIn(a.profile.Services, "*") && !shared.StringIn(a.profile.Services, "iam") && !shared.StringIn(a.profile.Services, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow iam or authorization"}
	}
	id, err := shared.NativeLiteral(req.Params, "resource_id")
	parts := strings.Split(strings.TrimPrefix(id, "/"), "/")
	kind, resourceType := "role", "roleDefinitions"
	if op.Name == azureRoleAssignmentEvidence {
		kind, resourceType = "binding", "roleAssignments"
	}
	if err != nil || len(parts) < 6 || !strings.HasPrefix(id, "/") || !strings.EqualFold(parts[0], "subscriptions") ||
		!strings.EqualFold(strings.Join(parts[len(parts)-4:len(parts)-1], "/"), "providers/Microsoft.Authorization/"+resourceType) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected an authorization resource ID in one configured subscription"}
	}
	sub, err := shared.ExactDetailScope(a.profile.Scopes.Subscriptions, parts[1], op.Name, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	for i, part := range parts {
		if !validAzureStorageSegment(part) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "authorization resource ID is invalid"}
		}
		parts[i] = url.PathEscape(part)
	}
	response := struct {
		ID, Name   string
		Properties struct {
			RoleName, PrincipalId, PrincipalType, Scope, RoleDefinitionId, Condition, ConditionVersion string
			AssignableScopes                                                                           []string
			Permissions                                                                                []struct{ Actions, NotActions, DataActions, NotDataActions []string }
		}
	}{}
	token, err := a.accessToken(ctx, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	if err := azureDetailGET(ctx, "https://management.azure.com/"+strings.Join(parts, "/")+"?api-version=2022-04-01", token, op.Name, &response); err != nil {
		return provider.Page{Requests: 1}, err
	}
	if !strings.EqualFold(response.ID, id) {
		return provider.Page{Requests: 1}, shared.InvalidDatabaseResponse(op.Name, "ARM authorization response was outside the selected resource")
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, response.Name, "authorization", "Microsoft.Authorization/"+resourceType, "iam", kind, "global", sub)
	attrs := row["attributes"].(map[string]any)
	p := response.Properties
	if kind == "binding" {
		prefix, _, _ := strings.Cut(strings.ToLower(id), "/providers/microsoft.authorization/roleassignments/")
		if p.Scope == "" || !strings.EqualFold(prefix, p.Scope) {
			return provider.Page{Requests: 1}, shared.InvalidDatabaseResponse(op.Name, "ARM role assignment scope did not match the selected resource")
		}
		row["principal"], row["principal_type"], row["resource_id"] = p.PrincipalId, p.PrincipalType, p.Scope
		row["roles"] = []string{p.RoleDefinitionId}
		shared.SetPosture(row, "assignment_scope", p.Scope)
		shared.SetPosture(row, "role_definition_id", p.RoleDefinitionId)
		if p.Condition != "" {
			expression := map[string]string{"expression": p.Condition, "version": p.ConditionVersion}
			row["condition"] = expression
			shared.SetPosture(row, "assignment_condition", expression)
		} else {
			attrs["evidence"] = map[string]any{"assignment_condition": "not_configured"}
		}
	} else {
		row["name"] = p.RoleName
		attrs["assignable_scopes"] = p.AssignableScopes
		permissions := make([]map[string][]string, 0, len(p.Permissions))
		for _, permission := range p.Permissions {
			permissions = append(permissions, map[string][]string{"actions": permission.Actions, "not_actions": permission.NotActions, "data_actions": permission.DataActions, "not_data_actions": permission.NotDataActions})
		}
		attrs["permissions"] = permissions
	}
	return shared.OneDeepDetailPage(row), nil
}

func (a *azureAdapter) listResourceAuthorization(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
	if len(a.profile.Services) != 0 && !shared.StringIn(a.profile.Services, "*") && !shared.StringIn(a.profile.Services, "iam") && !shared.StringIn(a.profile.Services, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow iam or authorization"}
	}
	id, err := shared.NativeLiteral(req.Params, "resource_id")
	parts := strings.Split(strings.TrimPrefix(id, "/"), "/")
	if err != nil || !strings.HasPrefix(id, "/") || len(parts) < 8 || len(parts)%2 != 0 ||
		!strings.EqualFold(parts[0], "subscriptions") || !strings.EqualFold(parts[2], "resourceGroups") || !strings.EqualFold(parts[4], "providers") ||
		!strings.Contains(parts[5], ".") {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one resource group-scoped Azure resource ID"}
	}
	subscription, err := shared.ExactDetailScope(a.profile.Scopes.Subscriptions, parts[1], op.Name, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	for i, part := range parts {
		if !validAzureStorageSegment(part) || (i >= 6 && strings.EqualFold(part, "providers")) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "invalid Azure resource path"}
		}
		parts[i] = url.PathEscape(part)
	}
	const version = "2022-04-01"
	base := "/" + strings.Join(parts, "/") + "/providers/Microsoft.Authorization/"
	if op.Name != azureCallerPermissionsOperation {
		return a.readAssignmentsAtScope(ctx, req, op.Name, id, subscription, base)
	}
	path := base + "permissions"
	endpoint := "https://management.azure.com" + path + "?api-version=" + version
	if req.PageToken != "" {
		if !validAzureARMContinuation(req.PageToken, path, version) {
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "permissions continuation does not match the selected resource"}
		}
		endpoint = req.PageToken
	}
	token, err := a.accessToken(ctx, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	var response struct {
		Value *[]struct {
			Actions        []string `json:"actions"`
			NotActions     []string `json:"notActions"`
			DataActions    []string `json:"dataActions"`
			NotDataActions []string `json:"notDataActions"`
		}
		NextLink string
	}
	page := provider.Page{Requests: 1}
	if err := azureDetailGET(ctx, endpoint, token, op.Name, &response); err != nil {
		return page, err
	}
	if response.Value == nil {
		return page, shared.InvalidDatabaseResponse(op.Name, "Azure omitted the caller permission list")
	}
	permissions := make([]map[string][]string, 0, len(*response.Value))
	for _, entry := range *response.Value {
		permissions = append(permissions, map[string][]string{"actions": entry.Actions, "not_actions": entry.NotActions, "data_actions": entry.DataActions, "not_data_actions": entry.NotDataActions})
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, parts[len(parts)-1], "authorization", "Microsoft.Authorization/permissions", "iam", "permission_evaluation", "global", subscription)
	row["resource_id"] = id
	attrs := row["attributes"].(map[string]any)
	attrs["permissions"] = permissions
	state := map[string]any{"caller_permissions_page": "collected", "effective_access": "not_collected"}
	attrs["evidence"] = state
	page.Rows, page.Scanned = []map[string]any{row}, len(permissions)
	if response.NextLink != "" {
		if !validAzureARMContinuation(response.NextLink, path, version) || response.NextLink == req.PageToken {
			page.Incomplete = &provider.Error{Code: "invalid_provider_response", ResourceID: id, Operation: op.Name, Message: "Azure returned an invalid permission continuation"}
			state["caller_permissions_page"] = "incomplete"
		} else {
			page.NextToken = response.NextLink
		}
	}
	return page, nil
}

var azureProviderNamespace = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*(\.[A-Za-z0-9]+)+$`)

func (a *azureAdapter) readProviderOperations(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "one namespace returns one catalog"}
	}
	if len(a.profile.Services) > 0 && !shared.StringIn(a.profile.Services, "*") && !shared.StringIn(a.profile.Services, "iam") && !shared.StringIn(a.profile.Services, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile must allow iam or authorization"}
	}
	namespace, _ := shared.NativeLiteral(req.Params, "namespace")
	if len(namespace) > 128 || !azureProviderNamespace.MatchString(namespace) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one resource provider namespace such as Microsoft.Compute"}
	}
	type action struct {
		Name         string
		IsDataAction *bool
	}
	var result struct {
		Name          string
		Operations    []action
		ResourceTypes []struct {
			Name       string
			Operations []action
		}
	}
	token, err := a.accessToken(ctx, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	id := "/providers/Microsoft.Authorization/providerOperations/" + namespace
	page := provider.Page{Requests: 1}
	if err := azureDetailGET(ctx, "https://management.azure.com"+id+"?api-version=2022-04-01&$expand=resourceTypes", token, op.Name, &result); err != nil {
		return page, err
	}
	if !strings.EqualFold(result.Name, namespace) || result.Operations == nil && result.ResourceTypes == nil {
		return page, shared.InvalidDatabaseResponse(op.Name, "ARM did not return the requested provider catalog")
	}
	actions := []map[string]any{}
	add := func(entries []action, resourceType string) error {
		for _, entry := range entries {
			ns, suffix, ok := strings.Cut(entry.Name, "/")
			if !ok || suffix == "" || !strings.EqualFold(ns, namespace) {
				return shared.InvalidDatabaseResponse(op.Name, "ARM returned an operation outside the requested namespace")
			}
			item := map[string]any{"name": entry.Name}
			if resourceType != "" {
				item["resource_type"] = resourceType
			}
			if entry.IsDataAction != nil {
				item["is_data_action"] = *entry.IsDataAction
			}
			actions = append(actions, item)
		}
		return nil
	}
	if err := add(result.Operations, ""); err != nil {
		return page, err
	}
	for _, rt := range result.ResourceTypes {
		if rt.Name == "" || rt.Operations == nil {
			return page, shared.InvalidDatabaseResponse(op.Name, "ARM omitted resource type operation metadata")
		}
		if err := add(rt.Operations, rt.Name); err != nil {
			return page, err
		}
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, namespace, op.Service, "Microsoft.Authorization/providerOperations", "iam", "permission_catalog", "global", "")
	row["attributes"].(map[string]any)["operations"] = actions
	return shared.OneDeepDetailPage(row), nil
}
