package azure

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/url"
	"strings"
)

type azurePrincipalRef struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

type azureDenyPermissions struct {
	Actions        []string `json:"actions"`
	NotActions     []string `json:"not_actions"`
	DataActions    []string `json:"data_actions"`
	NotDataActions []string `json:"not_data_actions"`
}

func (a *azureAdapter) readAssignmentsAtScope(ctx context.Context, req provider.NativeRequest, op, resource, sub, base string) (provider.Page, error) {
	kind := "roleAssignments"
	if op == azureDenyAssignmentsAtScope {
		kind = "denyAssignments"
	}
	path := base + kind
	const version = "2022-04-01"
	params := url.Values{"api-version": {version}, "$filter": {"atScope()"}}
	endpoint := "https://management.azure.com" + path + "?" + params.Encode()
	continuation := func(link string) (string, bool) {
		if !validAzureARMContinuation(link, path, version) {
			return "", false
		}
		u, _ := url.Parse(link)
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return "", false
		}
		tokenKey := ""
		for key, values := range q {
			if len(values) != 1 {
				return "", false
			}
			switch {
			case key == "api-version":
			case key == "$filter" && values[0] == "atScope()":
			case strings.EqualFold(key, "$skipToken") && tokenKey == "" && values[0] != "":
				tokenKey = key
			default:
				return "", false
			}
		}
		if tokenKey == "" {
			return "", false
		}
		q.Set("$filter", "atScope()")
		u.RawQuery = q.Encode()
		return u.String(), true
	}
	if req.PageToken != "" {
		var valid bool
		endpoint, valid = continuation(req.PageToken)
		if !valid {
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "assignment cursor must retain the resource and atScope filter"}
		}
	}
	token, err := a.accessToken(ctx, op)
	if err != nil {
		return provider.Page{}, err
	}
	var result struct {
		Value *[]struct {
			ID         string
			Properties struct {
				Scope, PrincipalId, PrincipalType, RoleDefinitionId, Condition string
				DoNotApplyToChildScopes                                        *bool
				Principals, ExcludePrincipals                                  []azurePrincipalRef
				Permissions                                                    []struct{ Actions, NotActions, DataActions, NotDataActions []string }
			}
		}
		NextLink string
	}
	page := provider.Page{Requests: 1}
	if err := azureDetailGET(ctx, endpoint, token, op, &result); err != nil {
		return page, err
	}
	if result.Value == nil {
		return page, shared.InvalidDatabaseResponse(op, "ARM omitted the assignment list")
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, resource, kind, "authorization", "Microsoft.Authorization/"+kind, "iam", "binding", "global", sub)
	row["resource_id"] = resource
	attrs := row["attributes"].(map[string]any)
	page.Rows = []map[string]any{row}
	entries := make([]map[string]any, 0, len(*result.Value))
	evidence := map[string]any{"assignment_page": "collected", "effective_access": "not_collected"}
	attrs["evidence"] = evidence
	failed := func(message string) {
		page.Incomplete = shared.AuditReadIssue(op, resource, message, shared.InvalidDatabaseResponse(op, message))
		evidence["assignment_page"] = "incomplete"
	}
	for _, item := range *result.Value {
		p := item.Properties
		prefix := strings.TrimRight(p.Scope, "/") + "/providers/Microsoft.Authorization/" + kind + "/"
		id := item.ID[strings.LastIndexByte(item.ID, '/')+1:]
		if !azureACLPrincipalID.MatchString(id) || !strings.EqualFold(item.ID, prefix+id) || !azureRBACAncestor(resource, p.Scope) {
			failed("ARM returned an assignment outside the requested ancestry")
			break
		}
		inherited := !strings.EqualFold(p.Scope, resource)
		entry := map[string]any{"id": item.ID, "scope": p.Scope, "inherited": inherited}
		if kind == "roleAssignments" {
			if !azureACLPrincipalID.MatchString(p.PrincipalId) || p.RoleDefinitionId == "" {
				failed("ARM omitted the role assignment principal or role")
				break
			}
			entry["principal_id"], entry["principal_type"], entry["role_definition_id"], entry["conditional"] = p.PrincipalId, p.PrincipalType, p.RoleDefinitionId, p.Condition != ""
		} else {
			if p.Principals == nil || p.Permissions == nil || p.DoNotApplyToChildScopes == nil {
				failed("ARM omitted deny assignment applicability")
				break
			}
			entry["applies_to_resource_scope"] = !inherited || !*p.DoNotApplyToChildScopes
			entry["principals"], entry["exclude_principals"] = p.Principals, p.ExcludePrincipals
			permissions := make([]azureDenyPermissions, 0, len(p.Permissions))
			for _, rule := range p.Permissions {
				permissions = append(permissions, azureDenyPermissions{rule.Actions, rule.NotActions, rule.DataActions, rule.NotDataActions})
			}
			entry["permissions"] = permissions
		}
		entries = append(entries, entry)
	}
	attrs["assignments"], page.Scanned = entries, len(*result.Value)
	if result.NextLink != "" && page.Incomplete == nil {
		next, valid := continuation(result.NextLink)
		if !valid || next == req.PageToken {
			failed("ARM returned a continuation outside the filtered assignment list")
		} else {
			page.NextToken = next
		}
	}
	return page, nil
}

func azureRBACAncestor(resource, scope string) bool {
	if scope == "/" || strings.EqualFold(resource, scope) {
		return true
	}
	if scope == "" || !strings.HasPrefix(scope, "/") || strings.HasSuffix(scope, "/") {
		return false
	}
	if strings.HasPrefix(strings.ToLower(resource)+"/", strings.ToLower(scope)+"/") {
		parts := strings.Split(strings.TrimPrefix(scope, "/"), "/")
		return len(parts) == 2 || len(parts) == 4 || len(parts) >= 8 && len(parts)%2 == 0
	}
	// ARM resolves the management group ancestry at the subscription resource endpoint.
	parts := strings.Split(scope, "/")
	return len(parts) == 5 && strings.EqualFold(strings.Join(parts[:4], "/"), "/providers/Microsoft.Management/managementGroups") && validAzureStorageSegment(parts[4])
}
