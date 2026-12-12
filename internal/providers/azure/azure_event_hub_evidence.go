package azure

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/lazyregexp"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"math"
	"net/url"
	"strings"
	"time"
)

const azureEventHubOperation = "azure.monitor.get_activity_log_event_hub_evidence"

const azureNamespaceType = "Microsoft.EventHub/namespaces"

var azureHubEntityName = lazyregexp.New(`^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$`)

func azureEventHubSpec() provider.Operation {
	op := shared.Operation(azureEventHubOperation, model.ProviderAzure, "monitor", "Observe incoming messages on the explicit or default Event Hub configured for subscription Activity Logs over the last 24 complete UTC hours", shared.DetailParameters("subscription_id", "event_hub_resource_id"))
	op.CollectsProviderPages = true
	return shared.OperationEvidence(op, "Microsoft.Insights/diagnosticSettings/read Microsoft.EventHub/namespaces/read Microsoft.Insights/metrics/read", "attributes.posture.event_hub_resource_id attributes.posture.event_hub_configured attributes.posture.metric_window_start attributes.posture.metric_window_end attributes.posture.event_hub_messages_observed attributes.posture.metric_hours_observed attributes.evidence")
}

func activityHubMatch(row map[string]any, namespace, name string) (bool, error) {
	attrs := row["attributes"].(map[string]any)
	posture := attrs["posture"].(map[string]any)
	targets, _ := posture["delivery_targets"].(map[string]string)
	base, rule := splitARMRule(targets["event_hub_rule"])
	if !strings.EqualFold(base, namespace+"/authorizationRules") || !validAzureStorageSegment(rule) {
		return false, nil
	}
	hub := targets["event_hub"]
	if hub == "" {
		// Azure Monitor uses this entity for subscription Activity Logs when the setting omits the name.
		hub = "insights-operational-logs"
	}
	if !strings.EqualFold(hub, name) {
		return false, nil
	}
	state := attrs["evidence"].(map[string]any)
	categories, _ := posture["configured_log_categories"].([]map[string]any)
	incomplete := state["configured_log_categories"] != "collected"
	for _, category := range categories {
		enabled, known := category["enabled"].(bool)
		if !known || enabled && category["category"] == "" && category["category_group"] == "" {
			incomplete = true
			continue
		}
		if enabled {
			return true, nil
		}
	}
	if incomplete {
		return false, &provider.Error{Code: "missing_audit_data", Operation: azureEventHubOperation, Message: "could not confirm a named Event Hub and an enabled log category on the same setting"}
	}
	return false, nil
}

func splitARMRule(rule string) (string, string) {
	i := strings.LastIndexByte(rule, '/')
	if i < 0 {
		return "", ""
	}
	return rule[:i], rule[i+1:]
}

func (a *azureAdapter) readActivityEventHub(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := azureEventHubSpec()
	if err := shared.ValidateRegionalAudit(req, op); err != nil {
		return provider.Page{}, err
	}
	services := a.profile.Services
	if !shared.AuditServiceAllowed(a.profile, op.Service) || len(services) > 0 && !shared.StringIn(services, "*") && !shared.StringIn(services, "microsoft.eventhub") {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile must allow monitoring and microsoft.eventhub"}
	}
	sub, _ := shared.NativeLiteral(req.Params, "subscription_id")
	hub, _ := shared.NativeLiteral(req.Params, "event_hub_resource_id")
	parts := strings.Split(hub, "/")
	if len(parts) != 11 || parts[0] != "" || !strings.EqualFold(parts[1], "subscriptions") || !strings.EqualFold(parts[3], "resourceGroups") ||
		!strings.EqualFold(strings.Join(parts[5:8], "/"), "providers/"+azureNamespaceType) || !strings.EqualFold(parts[9], "eventhubs") ||
		!azureACLPrincipalID.MatchString(sub) || !azureACLPrincipalID.MatchString(parts[2]) || !validAzureStorageSegment(parts[4]) ||
		!azureHubEntityName.MatchString(parts[8]) || !azureHubEntityName.MatchString(parts[10]) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected exact subscription and Event Hub ARM resource IDs"}
	}
	for _, subscription := range []string{sub, parts[2]} {
		if _, err := shared.ExactDetailScope(a.profile.Scopes.Subscriptions, subscription, op.Name, "subscription_id"); err != nil {
			return provider.Page{}, err
		}
	}
	resource, namespace, name := "/subscriptions/"+sub, strings.Join(parts[:9], "/"), parts[10]
	row := shared.NewDeepDetailRow(a.Provider(), a.name, resource, sub, op.Service, "Microsoft.Insights/ActivityLog", "logging", "log_group", "global", sub)
	page := provider.Page{Rows: []map[string]any{row}, Scanned: 1}
	state := shared.AuditBatchEvidence(row)
	shared.SetPosture(row, "event_hub_resource_id", hub)
	fail := func(err error) (provider.Page, error) {
		issue := shared.AuditReadIssue(op.Name, resource, "could not verify the Event Hub configuration or its message count", err)
		page.Incomplete = issue
		state["event_hub_traffic"] = shared.StorageEvidenceState(issue)
		return page, nil
	}
	matched, err := a.findActivityDestination(ctx, &page, req.RequestBudget, resource, op.Name, func(setting map[string]any) (bool, error) {
		return activityHubMatch(setting, namespace, name)
	})
	if err != nil {
		return fail(err)
	}
	shared.SetPosture(row, "event_hub_configured", matched)
	if !matched {
		state["event_hub_traffic"] = "not_applicable"
		return page, nil
	}
	if req.RequestBudget > 0 && req.RequestBudget-page.Requests < 2 {
		return fail(&provider.Error{Code: "query_budget_exceeded"})
	}
	token, err := a.accessToken(ctx, op.Name)
	if err != nil {
		return fail(err)
	}
	u := url.URL{Scheme: "https", Host: "management.azure.com", Path: namespace}
	var ns struct{ ID, Location string }
	page.Requests++
	if err := azureDetailGET(ctx, u.String()+"?api-version=2024-01-01", token, op.Name, &ns); err != nil {
		return fail(err)
	}
	if !strings.EqualFold(ns.ID, namespace) {
		return fail(shared.InvalidDatabaseResponse(op.Name, "Azure returned a different Event Hub namespace"))
	}
	if _, err := verifyAzureResourceRegion(ns.Location, req.Region, a.profile.Regions, op.Name); err != nil {
		return fail(err)
	}
	end := time.Now().UTC().Truncate(time.Hour)
	start := end.Add(-24 * time.Hour)
	shared.SetPosture(row, "metric_window_start", start.Format(time.RFC3339))
	shared.SetPosture(row, "metric_window_end", end.Format(time.RFC3339))
	u.Path += "/providers/Microsoft.Insights/metrics"
	u.RawQuery = url.Values{"api-version": {"2023-10-01"}, "metricnamespace": {azureNamespaceType}, "metricnames": {"IncomingMessages"}, "aggregation": {"Total"}, "interval": {"PT1H"}, "timespan": {start.Format(time.RFC3339) + "/" + end.Format(time.RFC3339)}, "$filter": {"EntityName eq '" + name + "'"}, "ValidateDimensions": {"true"}}.Encode()
	var result azureHubMetrics
	page.Requests++
	if err := azureDetailGET(ctx, u.String(), token, op.Name, &result); err != nil {
		return fail(err)
	}
	total, hours, err := result.count(namespace, name, start, end)
	if err != nil {
		return fail(err)
	}
	shared.SetPosture(row, "metric_hours_observed", hours)
	state["event_hub_traffic"] = "no_samples"
	if hours > 0 {
		shared.SetPosture(row, "event_hub_messages_observed", total)
		state["event_hub_traffic"] = "collected"
	}
	return page, nil
}

type azureHubMetrics struct {
	Interval string
	Value    []struct {
		ID, Unit, ErrorCode string
		Name                struct{ Value string }
		Timeseries          *[]struct {
			Metadatavalues []struct {
				Name  struct{ Value string }
				Value string
			}
			Data []struct {
				TimeStamp time.Time
				Total     *float64
			}
		}
	}
}

func (m azureHubMetrics) count(namespace, hub string, start, end time.Time) (int64, int, error) {
	invalid := shared.InvalidDatabaseResponse(azureEventHubOperation, "invalid IncomingMessages metric, entity dimension, or hourly sample")
	if len(m.Value) != 1 || m.Interval != "PT1H" {
		return 0, 0, invalid
	}
	metric := m.Value[0]
	if !strings.EqualFold(metric.ID, namespace+"/providers/Microsoft.Insights/metrics/IncomingMessages") || metric.Name.Value != "IncomingMessages" ||
		metric.Unit != "Count" || metric.ErrorCode != "" && metric.ErrorCode != "Success" || metric.Timeseries == nil || len(*metric.Timeseries) > 1 {
		return 0, 0, invalid
	}
	var total int64
	samples := 0
	seen := map[int64]bool{}
	for _, series := range *metric.Timeseries {
		if len(series.Metadatavalues) != 1 || !strings.EqualFold(series.Metadatavalues[0].Name.Value, "EntityName") || !strings.EqualFold(series.Metadatavalues[0].Value, hub) {
			return 0, 0, invalid
		}
		for _, point := range series.Data {
			t := point.TimeStamp
			if t.Before(start) || !t.Before(end) || !t.Equal(t.Truncate(time.Hour)) || seen[t.Unix()] {
				return 0, 0, invalid
			}
			seen[t.Unix()] = true
			if point.Total == nil {
				continue
			}
			n := *point.Total
			if n < 0 || n >= 1<<53 || math.Trunc(n) != n {
				return 0, 0, invalid
			}
			total += int64(n)
			samples++
		}
	}
	return total, samples, nil
}
