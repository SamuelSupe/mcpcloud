package azure

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func (a *azureAdapter) queryMetrics(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	start, end, err := shared.RangeRequired(req, azureMetricsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	selector, err := shared.SingleMetricSelector(req.Metrics, 2, 2, azureMetricsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	if req.Region == "" || req.Region == "*" || !shared.CloudRegionPattern.MatchString(req.Region) {
		return provider.Page{}, &provider.Error{Code: "invalid_region", Operation: azureMetricsOperation, Message: "Azure subscription metrics require an exact region"}
	}
	subscription, err := a.subscription(req.Accounts, azureMetricsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	resourceID := selector.Dimensions["resource_id"]
	resourcePath := ""
	metricRegion := req.Region
	var page provider.Page
	if resourceID != "" {
		resourcePath, err = azureMetricResourcePath(subscription, selector.Parts[0], resourceID)
		if err != nil {
			return provider.Page{}, &provider.Error{Code: "invalid_scope", Operation: azureMetricsOperation, Message: err.Error()}
		}
		if req.RequestBudget == 1 {
			return page, &provider.Error{Code: "query_budget_exceeded", Operation: azureMetricsOperation, Message: "resource lookup and metric read require two requests"}
		}
		inventory, inventoryErr := a.graph(ctx, "Resources | where id =~ '"+escapeKQL(resourceID)+"' | project id, location, type, subscriptionId", []string{subscription}, "", 2)
		page.Requests = max(1, inventory.Requests)
		if inventoryErr != nil {
			return page, inventoryErr
		}
		if inventory.Incomplete != nil {
			return page, inventory.Incomplete
		}
		if inventory.NextToken != "" || len(inventory.Rows) != 1 || !strings.EqualFold(shared.StringValue(inventory.Rows[0]["id"]), resourceID) {
			return page, &provider.Error{Code: "invalid_scope", Operation: azureMetricsOperation, Message: "resource_id was not found in the selected subscription"}
		}
		metricRegion, err = verifyAzureResourceRegion(shared.StringValue(inventory.Rows[0]["region"]), req.Region, a.profile.Regions, azureMetricsOperation)
		if err != nil {
			return page, err
		}
	}
	token, err := a.accessToken(ctx, azureMetricsOperation)
	if err != nil {
		return page, err
	}
	step := req.Step
	if step <= 0 {
		step = 5 * time.Minute
	}
	values := url.Values{
		"api-version":     []string{"2023-10-01"},
		"region":          []string{metricRegion},
		"metricnamespace": []string{selector.Parts[0]},
		"metricnames":     []string{selector.Parts[1]},
		"timespan":        []string{start.Format(time.RFC3339) + "/" + end.Format(time.RFC3339)},
		"interval":        []string{azureDuration(step)},
		"aggregation":     []string{"Average,Total,Minimum,Maximum,Count"},
	}
	if len(selector.Dimensions) > 0 {
		filters := make([]string, 0, len(selector.Dimensions))
		for name, value := range selector.Dimensions {
			if name == "resource_id" {
				continue
			}
			filters = append(filters, name+" eq '"+strings.ReplaceAll(value, "'", "''")+"'")
		}
		if len(filters) > 0 {
			values.Set("$filter", strings.Join(filters, " and "))
		}
	}
	endpoint := "https://management.azure.com/subscriptions/" + url.PathEscape(subscription) + "/providers/microsoft.insights/metrics?" + values.Encode()
	if resourcePath != "" {
		values.Del("region")
		values.Del("aggregation") // Let the metric definition select its supported default.
		endpoint = "https://management.azure.com" + resourcePath + "/providers/Microsoft.Insights/metrics?" + values.Encode()
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return page, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	page.Requests++
	response, err := providerkit.SafeHTTPClient().Do(request)
	if err != nil {
		return page, &provider.Error{Code: "azure_api_error", Operation: azureMetricsOperation, Message: err.Error(), Retryable: true}
	}
	defer response.Body.Close()
	if err := shared.ProviderHTTPStatus(response, azureMetricsOperation, "azure_api_error"); err != nil {
		return page, err
	}
	var payload struct {
		Value []struct {
			ID        string `json:"id"`
			ErrorCode string `json:"errorCode"`
			Type      string `json:"type"`
			Name      struct {
				Value string `json:"value"`
			} `json:"name"`
			Unit       string `json:"unit"`
			TimeSeries []struct {
				Metadata []struct {
					Name struct {
						Value string `json:"value"`
					} `json:"name"`
					Value string `json:"value"`
				} `json:"metadatavalues"`
				Data []struct {
					Timestamp string   `json:"timeStamp"`
					Average   *float64 `json:"average"`
					Total     *float64 `json:"total"`
					Minimum   *float64 `json:"minimum"`
					Maximum   *float64 `json:"maximum"`
					Count     *float64 `json:"count"`
				} `json:"data"`
			} `json:"timeseries"`
		} `json:"value"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 32<<20)).Decode(&payload); err != nil {
		return page, &provider.Error{Code: "invalid_provider_response", Operation: azureMetricsOperation, Message: err.Error()}
	}
	if payload.Value == nil {
		return page, &provider.Error{Code: "invalid_provider_response", Operation: azureMetricsOperation, Message: "Azure Monitor omitted the metric result array"}
	}
	for _, metric := range payload.Value {
		if metric.ErrorCode != "" && !strings.EqualFold(metric.ErrorCode, "Success") {
			page.Incomplete = &provider.Error{Code: "azure_api_error", Operation: azureMetricsOperation, Message: "Azure Monitor reported a metric query failure"}
			continue
		}
		for _, series := range metric.TimeSeries {
			dimensions := make(map[string]string, len(series.Metadata))
			for _, item := range series.Metadata {
				dimensions[item.Name.Value] = item.Value
			}
			for _, point := range series.Data {
				page.Scanned++
				timestamp, err := time.Parse(time.RFC3339Nano, point.Timestamp)
				if err != nil {
					page.Incomplete = &provider.Error{Code: "invalid_provider_response", Operation: azureMetricsOperation, Message: "Azure Monitor returned an invalid point timestamp"}
					continue
				}
				value, statistic, ok := azureMetricValue(point.Average, point.Total, point.Minimum, point.Maximum, point.Count)
				if !ok {
					continue
				}
				id := metric.ID
				if resourceID != "" {
					id = resourceID
					dimensions["resource_id"] = resourceID
				}
				row := shared.MetricRow(model.ProviderAzure, a.name, selector.Raw, "monitor", id, metricRegion, subscription, timestamp, value, metric.Unit, dimensions)
				native := row["native"].(map[string]any)
				native["metric_namespace"] = selector.Parts[0]
				native["metric_name"] = metric.Name.Value
				native["statistic"] = statistic
				page.Rows = append(page.Rows, row)
			}
		}
	}
	return shared.FinishMetricPage(page)
}

func (a *azureAdapter) queryCosts(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	start, end, err := shared.RangeRequired(req, azureCostsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	subscription, err := a.subscription(req.Accounts, azureCostsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	token, err := a.accessToken(ctx, azureCostsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	values := url.Values{"api-version": []string{"2025-03-01"}}
	if req.PageToken != "" {
		if len(req.PageToken) > 4096 || strings.ContainsAny(req.PageToken, "\r\n\x00") {
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: azureCostsOperation, Message: "invalid provider cursor"}
		}
		values.Set("$skiptoken", req.PageToken)
	}
	endpoint := "https://management.azure.com/subscriptions/" + url.PathEscape(subscription) + "/providers/Microsoft.CostManagement/query?" + values.Encode()
	body := azureCostQueryBody(start, end)
	encoded, _ := json.Marshal(body)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(encoded))
	if err != nil {
		return provider.Page{}, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := providerkit.SafeHTTPClient().Do(request)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "azure_api_error", Operation: azureCostsOperation, Message: err.Error(), Retryable: true}
	}
	defer response.Body.Close()
	if err := shared.ProviderHTTPStatus(response, azureCostsOperation, "azure_api_error"); err != nil {
		return provider.Page{}, err
	}
	if response.StatusCode == http.StatusNoContent {
		return provider.Page{Requests: 1}, nil
	}
	return decodeAzureCostPage(response.Body, subscription, a.name)
}

// Currency is supplied as a response column, not a supported grouping dimension.
func azureCostQueryBody(start, end time.Time) map[string]any {
	return map[string]any{
		"type":       "ActualCost",
		"timeframe":  "Custom",
		"timePeriod": map[string]any{"from": start.Format(time.RFC3339), "to": end.Format(time.RFC3339)},
		"dataset": map[string]any{
			"granularity": "Daily",
			"aggregation": map[string]any{"totalCost": map[string]any{"name": "Cost", "function": "Sum"}},
			"grouping":    []map[string]any{{"type": "Dimension", "name": "ServiceName"}},
		},
	}
}

func decodeAzureCostPage(body io.Reader, subscription, profile string) (provider.Page, error) {
	var payload struct {
		Properties struct {
			NextLink string `json:"nextLink"`
			Columns  []struct {
				Name string `json:"name"`
			} `json:"columns"`
			Rows [][]any `json:"rows"`
		} `json:"properties"`
	}
	decoder := json.NewDecoder(io.LimitReader(body, 32<<20))
	decoder.UseNumber()
	if err := decoder.Decode(&payload); err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: azureCostsOperation, Message: err.Error()}
	}
	if payload.Properties.Rows == nil {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: azureCostsOperation, Message: "Azure Cost Management omitted rows"}
	}
	next, err := azureCostSkipToken(payload.Properties.NextLink, subscription)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: azureCostsOperation, Message: err.Error()}
	}
	columns := make([]string, len(payload.Properties.Columns))
	for i, column := range payload.Properties.Columns {
		columns[i] = strings.ToLower(column.Name)
	}
	rows := make([]map[string]any, 0, len(payload.Properties.Rows))
	for _, item := range payload.Properties.Rows {
		values := map[string]any{}
		for i, value := range item {
			if i < len(columns) {
				values[columns[i]] = value
			}
		}
		currency, _ := values["currency"].(string)
		amount := fmt.Sprint(firstNonNil(values["cost"], values["totalcost"], values["pretaxcost"]))
		date := azureCostDate(firstNonNil(values["usagedate"], values["date"]))
		service := shared.StringValue(firstNonNil(values["servicename"], values["service"]))
		id := strings.Join([]string{date, subscription, service, currency}, ":")
		row, err := shared.CostRow(model.ProviderAzure, profile, id, date, subscription, service, "", amount, currency)
		if err != nil {
			return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: azureCostsOperation, Message: err.Error()}
		}
		native := row["native"].(map[string]any)
		native["scope_type"] = "subscription"
		rows = append(rows, row)
	}
	return provider.Page{Rows: rows, NextToken: next, Scanned: len(rows), Requests: 1}, nil
}

func (a *azureAdapter) subscription(requested []string, operation string) (string, error) {
	subscriptions, err := shared.RestrictValues(a.profile.Scopes.Subscriptions, requested, operation, "subscription")
	if err != nil {
		return "", err
	}
	if len(subscriptions) != 1 {
		return "", &provider.Error{Code: "invalid_scope", Operation: operation, Message: "Azure metrics and costs require exactly one subscription target"}
	}
	return subscriptions[0], nil
}

func azureDuration(value time.Duration) string {
	seconds := int64(value.Seconds())
	if seconds%3600 == 0 {
		return fmt.Sprintf("PT%dH", seconds/3600)
	}
	if seconds%60 == 0 {
		return fmt.Sprintf("PT%dM", seconds/60)
	}
	return fmt.Sprintf("PT%dS", seconds)
}

func azureMetricValue(values ...*float64) (float64, string, bool) {
	names := []string{"Average", "Total", "Minimum", "Maximum", "Count"}
	for i, value := range values {
		if value != nil {
			return *value, names[i], true
		}
	}
	return 0, "", false
}

func azureCostSkipToken(nextLink, subscription string) (string, error) {
	if nextLink == "" {
		return "", nil
	}
	parsed, err := url.Parse(nextLink)
	expectedPath := "/subscriptions/" + subscription + "/providers/Microsoft.CostManagement/query"
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || !strings.EqualFold(parsed.Host, "management.azure.com") || !strings.EqualFold(parsed.Path, expectedPath) || parsed.User != nil {
		return "", fmt.Errorf("provider returned an unsafe next link")
	}
	token := parsed.Query().Get("$skiptoken")
	if token == "" || len(token) > 4096 {
		return "", fmt.Errorf("provider returned an invalid next link")
	}
	return token, nil
}

func firstNonNil(values ...any) any {
	for _, value := range values {
		if value != nil && fmt.Sprint(value) != "" {
			return value
		}
	}
	return nil
}

func azureCostDate(value any) string {
	raw := shared.StringValue(value)
	for _, layout := range []string{"20060102", time.DateOnly, time.RFC3339} {
		if parsed, err := time.Parse(layout, raw); err == nil {
			return parsed.Format(time.DateOnly)
		}
	}
	return ""
}
