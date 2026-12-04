package providers

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

const gcpPermissionCatalogOperation = "gcp.iam.query_testable_permissions"

func gcpPermissionCatalogSpec() provider.Operation {
	op := operation(gcpPermissionCatalogOperation, model.ProviderGCP, "iam", "List testable permission definitions for an exact project or supported resource", detailParameters("full_resource_name"))
	return operationEvidence(op, "", "resource_id attributes.permission attributes.launch_stage attributes.custom_roles_support_level attributes.api_disabled attributes.primary_permission")
}

func (a *gcpAdapter) queryTestablePermissions(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := gcpPermissionCatalogSpec()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, deepParameterError(op.Name, err)
	}
	if services := a.profile.Services; len(services) > 0 && !stringIn(services, "*") && !stringIn(services, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow iam"}
	}
	resource, _ := nativeLiteral(req.Params, "full_resource_name")
	project, projectTarget := strings.CutPrefix(resource, "//cloudresourcemanager.googleapis.com/projects/")
	region := "global"
	if !projectTarget {
		var valid bool
		project, _, _, region, valid = gcpIAMResourceTarget(resource)
		if !valid {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one supported full resource name"}
		}
	} else if !validGCPIdentifier(project) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact project"}
	}
	if _, err := a.scope("projects/" + project); err != nil {
		return provider.Page{}, attributeInstanceDetailError(err, op.Name)
	}
	if region != "global" {
		if _, err := verifyDetailRegion(region, req.Region, a.profile.Regions, op.Name); err != nil {
			return provider.Page{}, err
		}
	}
	size := min(req.Limit, 1000)
	if size <= 0 {
		size = 100
	}
	cursor := networkRuleCursor{Profile: a.name, Scope: resource + "/" + strconv.Itoa(size), Region: req.Region, Operation: op.Name}
	token, err := cursor.decode(req.PageToken)
	if err != nil {
		return provider.Page{}, err
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, attributeInstanceDetailError(err, op.Name)
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	body, _ := json.Marshal(map[string]any{"fullResourceName": resource, "pageSize": size, "pageToken": token})
	var data *struct {
		Permissions []struct {
			Name, Stage, CustomRolesSupportLevel, PrimaryPermission string
			APIDisabled                                             *bool
		}
		NextPageToken string
	}
	page := provider.Page{Requests: 1}
	if err := gcpJSONRequest(ctx, client, http.MethodPost, "https://iam.googleapis.com/v1/permissions:queryTestablePermissions", body, op.Name, &data); err != nil {
		return page, err
	}
	if data == nil || len(data.Permissions) > size || len(data.NextPageToken) > 4096 || token != "" && token == data.NextPageToken {
		return page, invalidDatabaseResponse(op.Name, "invalid permission catalog page or continuation")
	}
	for _, p := range data.Permissions {
		if p.Name == "" || strings.ContainsAny(p.Name, " /\t\r\n") {
			return provider.Page{Requests: 1}, invalidDatabaseResponse(op.Name, "invalid permission name in catalog")
		}
		row := newDeepDetailRow(a.Provider(), a.name, resource+"#"+p.Name, p.Name, op.Service, "iam.googleapis.com/Permission", "iam", "permission", region, project)
		row["resource_id"] = resource
		attrs := row["attributes"].(map[string]any)
		attrs["permission"] = p.Name
		if p.Stage != "" {
			attrs["launch_stage"] = p.Stage
		}
		if p.CustomRolesSupportLevel != "" {
			attrs["custom_roles_support_level"] = p.CustomRolesSupportLevel
		}
		if p.APIDisabled != nil {
			attrs["api_disabled"] = *p.APIDisabled
		}
		if p.PrimaryPermission != "" {
			attrs["primary_permission"] = p.PrimaryPermission
		}
		page.Rows = append(page.Rows, row)
	}
	page.Scanned, page.NextToken = len(page.Rows), cursor.encode(data.NextPageToken)
	return page, nil
}
