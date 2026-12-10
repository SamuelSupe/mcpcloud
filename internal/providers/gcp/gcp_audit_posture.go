package gcp

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/url"
	"strings"
)

func (a *gcpAdapter) readProjectAuditConfig(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := shared.GcpProjectAuditOperation()
	if req.Operation == shared.GcpAuditParentOperation {
		op = shared.GcpParentAuditOperation()
	}
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "IAM policy returns one response"}
	}
	var scope, segment, id string
	if req.Operation == shared.GcpAuditParentOperation {
		scope, _ = shared.NativeLiteral(req.Params, "scope")
		segment, id, _ = strings.Cut(scope, "/")
		if (segment != "folders" && segment != "organizations") || !validGCPIdentifier(id) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected an exact GCP folder or organization scope"}
		}
	} else {
		segment = "projects"
		id, _ = shared.NativeLiteral(req.Params, "project_id")
		if !validGCPIdentifier(id) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "one explicit GCP project identifier is required"}
		}
		scope = segment + "/" + id
	}
	if !shared.AuditServiceAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow logging or cloudresourcemanager"}
	}
	if _, err := a.scope(scope); err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, op.Name)
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, op.Name)
	}
	var response *struct {
		AuditConfigs []struct {
			Service         string
			AuditLogConfigs []struct {
				LogType         string
				ExemptedMembers []string
			}
		}
	}
	page := provider.Page{}
	resourceID := id
	if segment == "projects" && !gcpAuditNumericID(id) {
		if req.RequestBudget == 1 {
			return page, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "audit policy requires resolving the project ID and then reading its policy"}
		}
		var project gcpAuditProjectIdentity
		page.Requests++
		endpoint := "https://cloudresourcemanager.googleapis.com/v1/projects/" + url.PathEscape(id)
		if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, op.Name, &project); err != nil {
			return page, err
		}
		if project.ProjectId != id || !gcpAuditNumericID(project.ProjectNumber) {
			return page, shared.InvalidDatabaseResponse(op.Name, "Google Cloud did not confirm the project ID")
		}
		resourceID = project.ProjectNumber
	}
	endpoint := "https://cloudresourcemanager.googleapis.com/v3/" + segment + "/" + url.PathEscape(resourceID) + ":getIamPolicy"
	page.Requests++
	if err := gcpJSONRequest(ctx, client, http.MethodPost, endpoint, []byte(`{"options":{"requestedPolicyVersion":3}}`), op.Name, &response); err != nil {
		return page, err
	}
	if response == nil {
		return page, shared.InvalidDatabaseResponse(op.Name, "Google Cloud omitted the audit policy response")
	}
	configs := []map[string]any{}
	for _, service := range response.AuditConfigs {
		for _, log := range service.AuditLogConfigs {
			configs = append(configs, map[string]any{"service": service.Service, "log_type": log.LogType, "exempted_principal_count": len(log.ExemptedMembers)})
		}
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, scope, id, "cloudresourcemanager", "cloudresourcemanager.googleapis.com/"+strings.TrimSuffix(segment, "s"), "logging", "log_group", "global", id)
	if segment == "projects" {
		shared.SetPosture(row, "project_audit_configs", configs)
	} else {
		if segment == "folders" {
			row["scope"] = map[string]any{"folder_ids": []string{id}}
		} else {
			row["scope"] = map[string]any{"organization_id": id}
		}
		shared.SetPosture(row, "audit_configs", configs)
	}
	state := shared.AuditBatchEvidence(row)
	state["inherited_audit_config"] = "not_collected"
	page.Rows, page.Scanned = []map[string]any{row}, 1
	return page, nil
}
