package providers

import (
	"context"
	"slices"
	"strings"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

const azureAKSAuditOperation = "azure.containerservice.list_control_plane_audit"

func azureAKSAuditSpec() provider.Operation {
	return operationEvidence(operation(azureAKSAuditOperation, model.ProviderAzure, "containerservice", "Read Azure Monitor destinations and Kubernetes API audit categories for one AKS cluster", detailParameters("resource_id")),
		"Microsoft.Insights/diagnosticSettings/read", "attributes.posture.audit_enabled attributes.posture.audit_categories attributes.posture.audit_category_groups attributes.posture.delivery_targets attributes.evidence")
}

func (a *azureAdapter) readAKSAudit(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := azureAKSAuditSpec()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, deepParameterError(op.Name, err)
	}
	if services := a.profile.Services; len(services) > 0 && !stringIn(services, "*") && !stringIn(services, "kubernetes") && !stringIn(services, op.Service) && !stringIn(services, "logging") {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow kubernetes, containerservice or logging"}
	}
	id, _ := nativeLiteral(req.Params, "resource_id")
	parts := strings.Split(id, "/")
	if len(parts) != 9 || parts[0] != "" || !strings.EqualFold(parts[3], "resourceGroups") ||
		!strings.EqualFold(parts[5], "providers") || !strings.EqualFold(parts[6], "Microsoft.ContainerService") || !strings.EqualFold(parts[7], "managedClusters") {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "resource_id must identify one managed AKS cluster"}
	}
	diagnosticReq := req
	diagnosticReq.Operation = azureAuditOperation
	page, err := a.readDiagnosticSettings(ctx, diagnosticReq)
	if err != nil {
		return page, attributeInstanceDetailError(err, op.Name)
	}
	for _, row := range page.Rows {
		row["service"], row["domain"], row["kind"] = op.Service, "kubernetes", "cluster_audit_setting"
		attrs := row["attributes"].(map[string]any)
		posture := attrs["posture"].(map[string]any)
		logs, listed := posture["configured_log_categories"].([]map[string]any)
		categories, groups := []string{}, []string{}
		state := attrs["evidence"].(map[string]any)
		unknown := !listed || state["configured_log_categories"] == "unavailable"
		for _, entry := range logs {
			category, group := stringValue(entry["category"]), stringValue(entry["category_group"])
			on, known := entry["enabled"].(bool)
			unknown = unknown || category == "" && group == ""
			if category == "kube-audit" || category == "kube-audit-admin" {
				unknown = unknown || !known
				if on {
					categories = append(categories, category)
				}
			}
			if group != "" {
				unknown = unknown || !known || on && group != "allLogs"
				if on {
					groups = append(groups, group)
				}
			}
		}
		slices.Sort(categories)
		slices.Sort(groups)
		posture["audit_categories"], posture["audit_category_groups"] = slices.Compact(categories), slices.Compact(groups)
		switch {
		case len(categories) > 0 || slices.Contains(groups, "allLogs"):
			posture["audit_enabled"], state["audit_enabled"] = true, "collected"
		case !unknown:
			posture["audit_enabled"], state["audit_enabled"] = false, "collected"
		default:
			state["audit_enabled"] = "unavailable"
		}
		if len(a.profile.Services) > 0 && stringIn(a.profile.Services, "logging") {
			row["domain"] = "logging"
		}
	}
	return page, nil
}

func (a *azureAdapter) collectAKSAudit(e controlPlaneEvidence) error {
	const field = "audit_enabled"
	e.state[field] = "unavailable"
	req := provider.NativeRequest{Operation: azureAKSAuditOperation, Params: map[string]any{"resource_id": e.id}}
	unknown := false
	seen := map[string]bool{}
	for {
		if err := e.available(1); err != nil {
			return err
		}
		page, err := a.readAKSAudit(e.ctx, req)
		e.page.Requests += page.Requests
		if err != nil {
			return err
		}
		if page.Incomplete != nil {
			return page.Incomplete
		}
		for _, row := range page.Rows {
			p := row["attributes"].(map[string]any)["posture"].(map[string]any)
			on, ok := p[field].(bool)
			if on {
				setPosture(e.row, field, true)
				e.state[field] = "collected"
				return nil
			}
			unknown = unknown || !ok
		}
		if page.NextToken == "" {
			break
		}
		if seen[page.NextToken] {
			return invalidDatabaseResponse(e.request.Operation, "repeated AKS diagnostic settings continuation")
		}
		req.PageToken, seen[page.NextToken] = page.NextToken, true
	}
	if !unknown {
		setPosture(e.row, field, false)
		e.state[field] = "collected"
	}
	return nil
}
