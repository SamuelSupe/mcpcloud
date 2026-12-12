package azure

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
)

func azureAncestorActivitySpec() provider.Operation {
	op := shared.Operation(provider.AzureAncestorActivitySettings, model.ProviderAzure, "monitor", "Read Activity Log settings for a configured management group in a verified subscription ancestry", shared.DetailParameters("subscription_id", "management_group_id"))
	op.RequestsPerRead = 2
	return shared.OperationEvidence(op, "Microsoft.Resources/subscriptions/read Microsoft.ResourceGraph/resources/read Microsoft.Insights/diagnosticSettings/read", "attributes.posture.management_group_id attributes.posture.settings attributes.posture.subscription_event_propagation attributes.evidence")
}

func (a *azureAdapter) readAncestorActivitySettings(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := azureAncestorActivitySpec()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if !shared.AuditServiceAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow logging or monitor"}
	}
	sub, _ := shared.NativeLiteral(req.Params, "subscription_id")
	group, _ := shared.NativeLiteral(req.Params, "management_group_id")
	if !validAzureStorageSegment(sub) || !validAzureStorageSegment(group) || strings.TrimSpace(group) != group || group == "*" {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected an exact subscription ID and management group ID"}
	}
	if _, err := shared.ExactDetailScope(a.profile.Scopes.Subscriptions, sub, op.Name, "subscription_id"); err != nil {
		return provider.Page{}, err
	}
	allowed := false
	for _, configured := range strings.Split(a.profile.Options["audit_management_group_ids"], ",") {
		if strings.EqualFold(strings.TrimSpace(configured), group) {
			allowed = true
			break
		}
	}
	if !allowed {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "management group is outside the profile audit allowlist"}
	}
	if req.RequestBudget > 0 && req.RequestBudget < 2 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name}
	}
	// Project only the requested ancestor from the one allowed subscription.
	query := "ResourceContainers | where type =~ 'microsoft.resources/subscriptions' | mv-expand ancestor=properties.managementGroupAncestorsChain | where tostring(ancestor.name) =~ '" + escapeKQL(group) + "' | project id, subscriptionId, type, name=tostring(ancestor.name), location='global'"
	source, err := a.graph(ctx, query, []string{sub}, "", 2)
	if err != nil {
		if ctx.Err() != nil {
			return provider.Page{Requests: 1}, ctx.Err()
		}
		// Resource Graph errors can contain raw provider text.
		return provider.Page{Requests: 1}, shared.AuditReadIssue(op.Name, sub, "could not read the subscription ancestry", err)
	}
	subID := "/subscriptions/" + sub
	if source.Incomplete != nil {
		return provider.Page{Requests: source.Requests}, source.Incomplete
	}
	if len(source.Rows) != 1 || source.NextToken != "" || !strings.EqualFold(shared.StringValue(source.Rows[0]["id"]), subID) || !strings.EqualFold(shared.StringValue(source.Rows[0]["name"]), group) {
		return provider.Page{Requests: 1}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "Resource Graph did not confirm the group as an ancestor of this subscription"}
	}
	target := "/providers/Microsoft.Management/managementGroups/" + group
	settings, err := a.readScopedDiagnosticSettings(ctx, req, op.Name, target, sub, "2020-01-01-preview")
	row := shared.NewDeepDetailRow(a.Provider(), a.name, target, group, "monitor", "Microsoft.Management/managementGroups", "logging", "log_group", "global", sub)
	page := provider.Page{Rows: []map[string]any{row}, Requests: 1 + settings.Requests, Scanned: settings.Scanned, NextToken: settings.NextToken}
	shared.SetPosture(row, "management_group_id", group)
	shared.SetPosture(row, "subscription_event_propagation", "requires_event_hierarchy")
	state := shared.AuditBatchEvidence(row)
	state["ancestor_membership"] = "collected"
	if err != nil {
		page.Incomplete = shared.AuditReadIssue(op.Name, target, "could not read ancestor diagnostic settings", err)
		state["management_group_settings"] = shared.StorageEvidenceState(page.Incomplete)
		return page, nil
	}
	configs := make([]map[string]any, 0, len(settings.Rows))
	for _, setting := range settings.Rows {
		attrs := setting["attributes"].(map[string]any)
		entry := attrs["posture"].(map[string]any)
		entry["name"] = setting["name"]
		entry["category_evidence"] = attrs["evidence"].(map[string]any)["configured_log_categories"]
		configs = append(configs, entry)
	}
	shared.SetPosture(row, "settings", configs)
	state["management_group_settings"] = "collected"
	return page, nil
}
