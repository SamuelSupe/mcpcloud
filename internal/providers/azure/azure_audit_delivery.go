package azure

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const azureActivityDeliveryOperation = "azure.monitor.get_activity_log_delivery_evidence"

func azureActivityDeliverySpec() provider.Operation {
	params := shared.DetailParameters("subscription_id", "workspace_resource_id")
	params["event_data_id"] = map[string]any{"type": "string", "description": "Optional Activity Log event UUID to find in the destination workspace"}
	op := shared.Operation(azureActivityDeliveryOperation, model.ProviderAzure, "monitor", "Read aggregate Azure Activity evidence from a configured Log Analytics workspace", params)
	op.CollectsProviderPages = true
	return shared.OperationEvidence(op, "Microsoft.Insights/diagnosticSettings/read Microsoft.OperationalInsights/workspaces/read Microsoft.OperationalInsights/workspaces/query/AzureActivity/read",
		"attributes.posture.activity_export_observation attributes.posture.activity_events_observed attributes.posture.activity_event_data_id attributes.posture.latest_activity_ingested_at attributes.posture.latest_activity_event_at attributes.posture.workspace_resource_id attributes.evidence")
}

func (a *azureAdapter) readActivityDelivery(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := azureActivityDeliverySpec()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "one activity export observation returns one row"}
	}
	if !shared.AuditServiceAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow logging or monitor"}
	}
	sub, _ := shared.NativeLiteral(req.Params, "subscription_id")
	workspace, _ := shared.NativeLiteral(req.Params, "workspace_resource_id")
	eventID, filterEvent := req.Params["event_data_id"].(string)
	if filterEvent && !azureACLPrincipalID.MatchString(eventID) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "event_data_id must be one Activity Log event UUID"}
	}
	parts := strings.Split(workspace, "/")
	if !shared.CloudRegionPattern.MatchString(sub) || len(parts) != 9 || parts[0] != "" || !strings.EqualFold(parts[1], "subscriptions") ||
		!strings.EqualFold(parts[3], "resourceGroups") || !strings.EqualFold(strings.Join(parts[5:8], "/"), "providers/Microsoft.OperationalInsights/workspaces") {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one subscription and one exact ARM workspace ID"}
	}
	for i := 1; i < len(parts); i++ {
		if !validAzureStorageSegment(parts[i]) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "workspace ID contains an invalid path segment"}
		}
	}
	if _, err := shared.ExactDetailScope(a.profile.Scopes.Subscriptions, sub, op.Name, "subscription_id"); err != nil {
		return provider.Page{}, err
	}
	if _, err := shared.ExactDetailScope(a.profile.Scopes.Subscriptions, parts[2], op.Name, "workspace subscription"); err != nil {
		return provider.Page{}, err
	}
	resource := "/subscriptions/" + sub
	row := shared.NewDeepDetailRow(a.Provider(), a.name, resource, sub, op.Service, "Microsoft.Insights/ActivityLog", "logging", "log_group", "global", sub)
	page := provider.Page{Rows: []map[string]any{row}, Scanned: 1}
	state := shared.AuditBatchEvidence(row)
	shared.SetPosture(row, "workspace_resource_id", workspace)
	if filterEvent {
		shared.SetPosture(row, "activity_event_data_id", eventID)
	}
	fail := func(err error) (provider.Page, error) {
		shared.AuditBatchIssue(&page, state, op.Name, resource, err)
		return page, nil
	}
	matched, err := a.hasActivityDestination(ctx, &page, req.RequestBudget, resource, "workspace", workspace, op.Name)
	if err != nil {
		return fail(err)
	}
	if !matched {
		state["delivery_status"] = "not_configured"
		return page, nil
	}
	if req.RequestBudget > 0 && req.RequestBudget-page.Requests < 2 {
		return fail(&provider.Error{Code: "query_budget_exceeded"})
	}
	armToken, err := a.accessToken(ctx, op.Name)
	if err != nil {
		return fail(err)
	}
	for i := 1; i < len(parts); i++ {
		parts[i] = url.PathEscape(parts[i])
	}
	var destination struct {
		ID, Location string
		Properties   struct{ CustomerID string }
	}
	page.Requests++
	err = azureDetailGET(ctx, "https://management.azure.com"+strings.Join(parts, "/")+"?api-version=2022-10-01", armToken, op.Name, &destination)
	if err != nil {
		return fail(err)
	}
	if !strings.EqualFold(destination.ID, workspace) || !azureACLPrincipalID.MatchString(destination.Properties.CustomerID) {
		return fail(shared.InvalidDatabaseResponse(op.Name, "Azure returned a different or invalid workspace"))
	}
	if _, err := verifyAzureResourceRegion(destination.Location, req.Region, a.profile.Regions, op.Name); err != nil {
		return fail(err)
	}
	query := "AzureActivity | where SubscriptionId =~ '" + sub + "'"
	if filterEvent {
		query += " and EventDataId =~ '" + eventID + "'"
	}
	query += " | summarize event_count=count(), last_event_at=max(TimeGenerated)"
	endpoint := "https://api.loganalytics.azure.com/v1/workspaces/" + destination.Properties.CustomerID + "/query"
	var ingestion string
	var ingestionResult *string
	if filterEvent {
		query += ", last_ingested_at=max(ingestion_time())"
		ingestionResult = &ingestion
	}
	count, last, err := a.azureLogAggregate(ctx, &page, op.Name, endpoint, query, ingestionResult)
	if err != nil {
		return fail(err)
	}
	observation := "no_events_observed"
	if count > 0 {
		observation = "events_observed"
		shared.SetPosture(row, "latest_activity_event_at", last)
		if filterEvent {
			state["activity_ingestion_time"] = "unavailable"
			if ingestion != "" {
				shared.SetPosture(row, "latest_activity_ingested_at", ingestion)
				state["activity_ingestion_time"] = "collected"
			}
		}
	}
	shared.SetPosture(row, "activity_events_observed", count)
	shared.SetPosture(row, "activity_export_observation", observation)
	state["delivery_status"] = "collected"
	return page, nil
}

func (a *azureAdapter) hasActivityDestination(ctx context.Context, page *provider.Page, budget int, resource, kind, destination, op string) (bool, error) {
	return a.findActivityDestination(ctx, page, budget, resource, op, func(setting map[string]any) (bool, error) {
		posture := setting["attributes"].(map[string]any)["posture"].(map[string]any)
		destinations, _ := posture["delivery_targets"].(map[string]string)
		return strings.EqualFold(destinations[kind], destination), nil
	})
}

func (a *azureAdapter) findActivityDestination(ctx context.Context, page *provider.Page, budget int, resource, op string, match func(map[string]any) (bool, error)) (bool, error) {
	cursor := ""
	var unresolved error
	seen := map[string]bool{}
	for budget == 0 || page.Requests < budget {
		settings, err := a.readDiagnosticSettings(ctx, provider.NativeRequest{Operation: shared.AzureAuditOperation, Params: map[string]any{"resource_id": resource}, PageToken: cursor})
		page.Requests += settings.Requests
		if err != nil {
			return false, err
		}
		for _, setting := range settings.Rows {
			found, err := match(setting)
			if err != nil {
				unresolved = err
			}
			if found {
				return true, nil
			}
		}
		cursor = settings.NextToken
		if cursor == "" {
			return false, unresolved
		}
		if seen[cursor] {
			return false, shared.InvalidDatabaseResponse(op, "Azure repeated a diagnostic settings continuation")
		}
		seen[cursor] = true
	}
	return false, &provider.Error{Code: "query_budget_exceeded"}
}

// azureLogAggregate executes a fixed resource- or workspace-scoped count and latest-time query.
func (a *azureAdapter) azureLogAggregate(ctx context.Context, page *provider.Page, op, endpoint, query string, ingestion *string) (int64, string, error) {
	token, err := a.tokenForScope(ctx, op, "https://api.loganalytics.io/.default")
	if err != nil {
		return 0, "", err
	}
	payload, _ := json.Marshal(map[string]string{"query": query, "timespan": "PT24H"})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, "", err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	client := providerkit.SafeHTTPClient()
	page.Requests++
	response, err := client.Do(request)
	if err != nil {
		return 0, "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return 0, "", shared.StorageHTTPError(op, "Log Analytics rejected the aggregate", response.StatusCode)
	}
	var results struct {
		Tables []struct {
			Name    string
			Columns []struct{ Name string }
			Rows    [][]json.RawMessage
		}
		Error json.RawMessage
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&results); err != nil || len(results.Error) != 0 && string(results.Error) != "null" || len(results.Tables) != 1 {
		return 0, "", shared.InvalidDatabaseResponse(op, "Log Analytics returned an incomplete aggregate")
	}
	table := results.Tables[0]
	cols := 2
	if ingestion != nil {
		cols = 3
	}
	if table.Name != "PrimaryResult" || len(table.Columns) != cols || table.Columns[0].Name != "event_count" || table.Columns[1].Name != "last_event_at" ||
		len(table.Rows) != 1 || len(table.Rows[0]) != cols || ingestion != nil && table.Columns[2].Name != "last_ingested_at" {
		return 0, "", shared.InvalidDatabaseResponse(op, "Log Analytics returned an unexpected aggregate schema")
	}
	var count *int64
	var last string
	if json.Unmarshal(table.Rows[0][0], &count) != nil || count == nil || *count < 0 || json.Unmarshal(table.Rows[0][1], &last) != nil {
		return 0, "", shared.InvalidDatabaseResponse(op, "Log Analytics returned an invalid count or timestamp")
	}
	if ingestion != nil && string(table.Rows[0][2]) != "null" {
		var stamp time.Time
		if json.Unmarshal(table.Rows[0][2], &stamp) != nil || *count == 0 || stamp.IsZero() {
			return 0, "", shared.InvalidDatabaseResponse(op, "invalid ingestion timestamp for observed samples")
		}
		*ingestion = stamp.UTC().Format(time.RFC3339Nano)
	}
	if *count == 0 {
		if last != "" {
			return 0, "", shared.InvalidDatabaseResponse(op, "zero samples included a timestamp")
		}
		return 0, "", nil
	}
	stamp, err := time.Parse(time.RFC3339Nano, last)
	if err != nil {
		return 0, "", shared.InvalidDatabaseResponse(op, "missing or invalid timestamp for observed samples")
	}
	return *count, stamp.UTC().Format(time.RFC3339Nano), nil
}
