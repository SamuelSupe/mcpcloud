package azure

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/url"
	"strings"
)

func (a *azureAdapter) readDiagnosticSettings(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := shared.AzureDiagnosticSettingsOperation()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if !shared.AuditServiceAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow logging or monitor"}
	}
	return a.readDiagnosticSettingsUnchecked(ctx, req)
}

func (a *azureAdapter) readDiagnosticSettingsUnchecked(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := shared.AzureDiagnosticSettingsOperation()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	id, err := shared.NativeLiteral(req.Params, "resource_id")
	parts := strings.Split(strings.TrimPrefix(id, "/"), "/")
	if err != nil || !strings.HasPrefix(id, "/") || len(parts) < 2 || !strings.EqualFold(parts[0], "subscriptions") {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "resource_id must identify one Azure subscription or resource"}
	}
	sub, err := shared.ExactDetailScope(a.profile.Scopes.Subscriptions, parts[1], op.Name, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	return a.readScopedDiagnosticSettings(ctx, req, op.Name, id, sub, "2021-05-01-preview")
}

// Callers establish the exact subscription or management group before reading the settings.
func (a *azureAdapter) readScopedDiagnosticSettings(ctx context.Context, req provider.NativeRequest, operation, id, sub, version string) (provider.Page, error) {
	parts := strings.Split(strings.TrimPrefix(id, "/"), "/")
	for i, part := range parts {
		if !validAzureStorageSegment(part) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: operation, Message: "resource_id is not a valid ARM path"}
		}
		parts[i] = url.PathEscape(part)
	}
	const suffix = "/providers/Microsoft.Insights/diagnosticSettings"
	path := "/" + strings.Join(parts, "/") + suffix
	endpoint := "https://management.azure.com" + path + "?api-version=" + version
	if req.PageToken != "" {
		if !validAzureARMContinuation(req.PageToken, path, version) {
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: operation, Message: "continuation does not belong to this diagnostic scope"}
		}
		endpoint = req.PageToken
	}
	token, err := a.accessToken(ctx, operation)
	if err != nil {
		return provider.Page{}, err
	}
	var response struct {
		Value *[]struct {
			ID, Name   string
			Properties struct {
				Logs []struct {
					Category, CategoryGroup string
					Enabled                 *bool
				}
				StorageAccountId, WorkspaceId, EventHubAuthorizationRuleId, EventHubName, MarketplacePartnerId string
			}
		}
		NextLink string
	}
	page := provider.Page{Requests: 1}
	if err := azureDetailGET(ctx, endpoint, token, operation, &response); err != nil {
		return page, err
	}
	if response.Value == nil || (response.NextLink != "" && !validAzureARMContinuation(response.NextLink, path, version)) {
		return page, shared.InvalidDatabaseResponse(operation, "Azure returned an invalid diagnostic settings list or continuation")
	}
	page.NextToken = response.NextLink
	for _, item := range *response.Value {
		if !validAzureStorageSegment(item.Name) || !strings.EqualFold(item.ID, id+suffix+"/"+item.Name) {
			return provider.Page{Requests: 1}, shared.InvalidDatabaseResponse(operation, "Azure diagnostic setting was outside the selected resource")
		}
		row := shared.NewDeepDetailRow(a.Provider(), a.name, item.ID, item.Name, "monitor", "Microsoft.Insights/diagnosticSettings", "logging", "log_group", "global", sub)
		attributes := row["attributes"].(map[string]any)
		attributes["target_resource_id"] = id
		categories := []map[string]any{}
		for _, log := range item.Properties.Logs {
			categories = append(categories, map[string]any{"category": log.Category, "category_group": log.CategoryGroup, "enabled": shared.DatabaseField(log.Enabled)})
		}
		shared.SetPosture(row, "configured_log_categories", categories)
		properties := item.Properties
		targets := map[string]string{}
		for name, value := range map[string]string{"storage_account": properties.StorageAccountId, "workspace": properties.WorkspaceId, "event_hub_rule": properties.EventHubAuthorizationRuleId, "event_hub": properties.EventHubName, "marketplace_partner": properties.MarketplacePartnerId} {
			if value != "" {
				targets[name] = value
			}
		}
		shared.SetPosture(row, "delivery_targets", targets)
		state := shared.AuditBatchEvidence(row)
		if item.Properties.Logs == nil {
			state["configured_log_categories"] = "unavailable"
		} else {
			state["configured_log_categories"] = "collected"
		}
		page.Rows = append(page.Rows, row)
	}
	page.Scanned = len(page.Rows)
	return page, nil
}
