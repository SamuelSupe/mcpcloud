package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

func (a *gcpAdapter) queryMetrics(ctx context.Context, scope string, req provider.QueryRequest) (provider.Page, error) {
	start, end, err := shared.RangeRequired(req, gcpMetricsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, err
	}
	selector, err := shared.SingleMetricSelector(req.Metrics, 1, 1, gcpMetricsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	filter, err := gcpMetricFilter(selector)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_metric", Operation: gcpMetricsOperation, Message: err.Error()}
	}
	step := req.Step
	if step <= 0 {
		step = 5 * time.Minute
	}
	if step < time.Minute {
		step = time.Minute
	}
	limit := req.Limit
	if limit <= 0 || limit > 100000 {
		limit = 500
	}
	values := url.Values{
		"filter":                       []string{filter},
		"interval.startTime":           []string{start.Format(time.RFC3339Nano)},
		"interval.endTime":             []string{end.Format(time.RFC3339Nano)},
		"aggregation.alignmentPeriod":  []string{fmt.Sprintf("%ds", int64(step.Seconds()))},
		"aggregation.perSeriesAligner": []string{"ALIGN_MEAN"},
		"view":                         []string{"FULL"},
		"pageSize":                     []string{strconv.Itoa(limit)},
	}
	if req.PageToken != "" {
		values.Set("pageToken", req.PageToken)
	}
	endpoint := "https://monitoring.googleapis.com/v3/" + scope + "/timeSeries?" + values.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return provider.Page{}, err
	}
	response, err := client.Do(request)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "gcp_api_error", Operation: gcpMetricsOperation, Message: err.Error(), Retryable: true}
	}
	defer response.Body.Close()
	if err := shared.ProviderHTTPStatus(response, gcpMetricsOperation, "gcp_api_error"); err != nil {
		return provider.Page{}, err
	}
	var payload struct {
		TimeSeries []struct {
			Metric struct {
				Type   string            `json:"type"`
				Labels map[string]string `json:"labels"`
			} `json:"metric"`
			Resource struct {
				Type   string            `json:"type"`
				Labels map[string]string `json:"labels"`
			} `json:"resource"`
			Points []struct {
				Interval struct {
					EndTime string `json:"endTime"`
				} `json:"interval"`
				Value struct {
					DoubleValue *float64 `json:"doubleValue"`
					Int64Value  *string  `json:"int64Value"`
				} `json:"value"`
			} `json:"points"`
		} `json:"timeSeries"`
		NextPageToken   string            `json:"nextPageToken"`
		ExecutionErrors []json.RawMessage `json:"executionErrors"`
		Unit            string            `json:"unit"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 32<<20)).Decode(&payload); err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: gcpMetricsOperation, Message: err.Error()}
	}
	page := provider.Page{NextToken: payload.NextPageToken, Requests: 1}
	if len(payload.ExecutionErrors) != 0 {
		page.Incomplete = &provider.Error{Code: "incomplete_metrics", Operation: gcpMetricsOperation, Message: "Cloud Monitoring reported errors while reading time series"}
	}
	for _, series := range payload.TimeSeries {
		dimensions := make(map[string]string, len(series.Metric.Labels)+len(series.Resource.Labels))
		for name, value := range series.Metric.Labels {
			dimensions["metric."+name] = value
		}
		for name, value := range series.Resource.Labels {
			dimensions["resource."+name] = value
		}
		resourceID := gcpMetricResourceID(series.Resource.Labels)
		page.Scanned += len(series.Points)
		for _, point := range series.Points {
			timestamp, err := time.Parse(time.RFC3339Nano, point.Interval.EndTime)
			value, ok := gcpPointValue(point.Value.DoubleValue, point.Value.Int64Value)
			if err != nil || !ok {
				page.Incomplete = &provider.Error{Code: "invalid_provider_response", Operation: gcpMetricsOperation, Message: "Cloud Monitoring returned an invalid timestamp or numeric point"}
				continue
			}
			location := series.Resource.Labels["location"]
			if location == "" {
				location = series.Resource.Labels["region"]
			}
			if location == "" {
				location = series.Resource.Labels["zone"]
			}
			row := shared.MetricRow(model.ProviderGCP, a.name, selector.Raw, "monitoring", resourceID, gcpRegionForLocation(location), scope, timestamp, value, payload.Unit, dimensions)
			if gcpRegionForLocation(location) != location {
				row["zone"] = location
			}
			native := row["native"].(map[string]any)
			native["metric_type"] = series.Metric.Type
			native["resource_type"] = series.Resource.Type
			page.Rows = append(page.Rows, row)
		}
	}
	return shared.FinishMetricPage(page)
}

func gcpMetricFilter(selector shared.MetricSelector) (string, error) {
	filter := `metric.type = "` + escapeGoogleFilter(selector.Parts[0]) + `"`
	// Keep the request filter identical when using a continuation token.
	for _, name := range slices.Sorted(maps.Keys(selector.Dimensions)) {
		value := selector.Dimensions[name]
		prefix, label, ok := strings.Cut(name, ".")
		if !ok || label == "" || !validGCPIdentifier(label) {
			return "", fmt.Errorf("GCP dimensions must use metric.<label> or resource.<label>")
		}
		switch prefix {
		case "metric":
			filter += ` AND metric.labels."` + label + `" = "` + escapeGoogleFilter(value) + `"`
		case "resource":
			filter += ` AND resource.labels."` + label + `" = "` + escapeGoogleFilter(value) + `"`
		default:
			return "", fmt.Errorf("GCP dimensions must use metric.<label> or resource.<label>")
		}
	}
	return filter, nil
}

func escapeGoogleFilter(value string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value)
}

func gcpPointValue(doubleValue *float64, int64Value *string) (any, bool) {
	if doubleValue != nil {
		return *doubleValue, true
	}
	if int64Value != nil {
		value, err := strconv.ParseInt(*int64Value, 10, 64)
		return value, err == nil
	}
	return 0, false
}

func gcpMetricResourceID(labels map[string]string) string {
	for _, key := range []string{"instance_id", "database_id", "cluster_name", "resource_id", "project_id"} {
		if value := labels[key]; value != "" {
			return value
		}
	}
	return ""
}

const maxBigQueryPolls = 16

type bigQueryCursor struct {
	Query     string `json:"q,omitempty"`
	JobID     string `json:"j"`
	Location  string `json:"l,omitempty"`
	PageToken string `json:"p,omitempty"`
	Poll      int    `json:"poll,omitempty"`
	RowsRead  uint64 `json:"rows,omitempty"`
	TotalRows string `json:"total,omitempty"`
}

func encodeBigQueryCursor(cursor bigQueryCursor) string {
	data, _ := json.Marshal(cursor)
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeBigQueryCursor(token string) (bigQueryCursor, error) {
	data, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(data) > 4096 {
		return bigQueryCursor{}, fmt.Errorf("invalid provider cursor")
	}
	var cursor bigQueryCursor
	if err := json.Unmarshal(data, &cursor); err != nil || cursor.JobID == "" || !validGCPIdentifier(cursor.JobID) {
		return bigQueryCursor{}, fmt.Errorf("invalid provider cursor")
	}
	if cursor.Location != "" && !validGCPIdentifier(cursor.Location) {
		return bigQueryCursor{}, fmt.Errorf("invalid provider cursor")
	}
	if cursor.Poll < 0 || cursor.Poll > maxBigQueryPolls {
		return bigQueryCursor{}, fmt.Errorf("invalid provider cursor")
	}
	return cursor, nil
}

type bigQueryResponse struct {
	JobComplete bool   `json:"jobComplete"`
	PageToken   string `json:"pageToken"`
	TotalRows   string `json:"totalRows"`
	Errors      []struct {
		Reason  string `json:"reason"`
		Message string `json:"message"`
	} `json:"errors"`
	JobReference struct {
		JobID    string `json:"jobId"`
		Location string `json:"location"`
	} `json:"jobReference"`
	Schema struct {
		Fields []struct {
			Name string `json:"name"`
		} `json:"fields"`
	} `json:"schema"`
	Rows []struct {
		Fields []struct {
			Value any `json:"v"`
		} `json:"f"`
	} `json:"rows"`
}

func (a *gcpAdapter) queryCosts(ctx context.Context, scope string, req provider.QueryRequest) (provider.Page, error) {
	if !strings.HasPrefix(scope, "projects/") {
		return provider.Page{}, &provider.Error{Code: "invalid_scope", Operation: gcpCostsOperation, Message: "GCP cost queries require a project scope"}
	}
	start, end, err := shared.RangeRequired(req, gcpCostsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	table := a.profile.Options["billing_table"]
	if table == "" {
		return provider.Page{}, &provider.Error{Code: "capability_unavailable", Operation: gcpCostsOperation, Message: "options.billing_table is not configured"}
	}
	project := a.profile.Options["billing_project"]
	if project == "" {
		project = strings.Split(table, ".")[0]
	}
	queryContext, _ := json.Marshal([]string{"gcp-costs-v1", a.name, scope, table, project, a.profile.Options["billing_location"], start.UTC().Format(time.RFC3339Nano), end.UTC().Format(time.RFC3339Nano)})
	binding := fmt.Sprintf("%x", sha256.Sum256(queryContext))
	var cursor bigQueryCursor
	if req.PageToken != "" {
		cursor, err = decodeBigQueryCursor(req.PageToken)
		if err != nil || cursor.Query != binding {
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: gcpCostsOperation, Message: "billing cursor does not match this query"}
		}
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, err
	}
	limit := req.Limit
	if limit <= 0 || limit > 100000 {
		limit = 500
	}
	var payload bigQueryResponse
	requests := 1
	if req.PageToken == "" {
		startUTC := start.UTC()
		endUTC := end.UTC()
		endDay := time.Date(endUTC.Year(), endUTC.Month(), endUTC.Day(), 0, 0, 0, 0, time.UTC)
		if endUTC.After(endDay) || !endDay.After(time.Date(startUTC.Year(), startUTC.Month(), startUTC.Day(), 0, 0, 0, 0, time.UTC)) {
			endDay = endDay.AddDate(0, 0, 1)
		}
		query := "SELECT FORMAT_DATE('%F', DATE(usage_start_time)) AS date, COALESCE(project.id, '') AS account, COALESCE(service.description, '') AS service, currency, CAST(SUM(cost + IFNULL((SELECT SUM(c.amount) FROM UNNEST(credits) AS c), 0)) AS STRING) AS amount FROM `" + table + "` WHERE DATE(usage_start_time) >= @start AND DATE(usage_start_time) < @end"
		parameters := []map[string]any{bigQueryParameter("start", "DATE", startUTC.Format("2006-01-02")), bigQueryParameter("end", "DATE", endDay.Format("2006-01-02"))}
		if strings.HasPrefix(scope, "projects/") {
			query += " AND project.id = @project"
			parameters = append(parameters, bigQueryParameter("project", "STRING", strings.TrimPrefix(scope, "projects/")))
		}
		query += " GROUP BY date, account, service, currency ORDER BY date, account, service, currency"
		body := map[string]any{"query": query, "useLegacySql": false, "maxResults": limit, "timeoutMs": 30000, "parameterMode": "NAMED", "queryParameters": parameters}
		if location := a.profile.Options["billing_location"]; location != "" {
			body["location"] = location
		}
		encoded, _ := json.Marshal(body)
		endpoint := "https://bigquery.googleapis.com/bigquery/v2/projects/" + url.PathEscape(project) + "/queries"
		if err := gcpJSONRequest(ctx, client, http.MethodPost, endpoint, encoded, gcpCostsOperation, &payload); err != nil {
			return provider.Page{}, err
		}
	} else {
		values := url.Values{"maxResults": []string{strconv.Itoa(limit)}, "timeoutMs": []string{"30000"}}
		if cursor.Location != "" {
			values.Set("location", cursor.Location)
		}
		if cursor.PageToken != "" {
			values.Set("pageToken", cursor.PageToken)
		}
		endpoint := "https://bigquery.googleapis.com/bigquery/v2/projects/" + url.PathEscape(project) + "/queries/" + url.PathEscape(cursor.JobID) + "?" + values.Encode()
		if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, gcpCostsOperation, &payload); err != nil {
			return provider.Page{}, err
		}
		if payload.JobReference.JobID == "" {
			payload.JobReference.JobID = cursor.JobID
		}
		if payload.JobReference.Location == "" {
			payload.JobReference.Location = cursor.Location
		}
	}
	if len(payload.Errors) > 0 {
		message := payload.Errors[0].Message
		if message == "" {
			message = payload.Errors[0].Reason
		}
		return provider.Page{}, &provider.Error{Code: "gcp_api_error", Operation: gcpCostsOperation, Message: message}
	}
	if (!payload.JobComplete || payload.PageToken != "") && !validGCPIdentifier(payload.JobReference.JobID) {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: gcpCostsOperation, Message: "BigQuery omitted a valid continuation job ID"}
	}
	if cursor.JobID != "" && cursor.JobID != payload.JobReference.JobID {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: gcpCostsOperation, Message: "BigQuery returned a different job"}
	}
	cursor.Query, cursor.JobID, cursor.Location = binding, payload.JobReference.JobID, payload.JobReference.Location
	if !payload.JobComplete {
		cursor.Poll++
		if cursor.Poll > maxBigQueryPolls {
			return provider.Page{}, &provider.Error{Code: "timeout", Operation: gcpCostsOperation, Message: "BigQuery cost query did not complete within poll limit", Retryable: true}
		}
		return provider.Page{NextToken: encodeBigQueryCursor(cursor), Requests: requests}, nil
	}
	// totalRows describes the job's entire result, including earlier pages.
	if cursor.TotalRows == "" {
		cursor.TotalRows = payload.TotalRows
	}
	cursor.RowsRead += uint64(len(payload.Rows))
	if cursor.TotalRows != "" {
		total, err := strconv.ParseUint(cursor.TotalRows, 10, 64)
		if err != nil || (payload.TotalRows != "" && payload.TotalRows != cursor.TotalRows) || cursor.RowsRead > total || (cursor.RowsRead < total) != (payload.PageToken != "") {
			return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: gcpCostsOperation, Message: "BigQuery billing rows do not match the reported job total"}
		}
	}
	next := ""
	if payload.PageToken != "" {
		if payload.PageToken == cursor.PageToken {
			return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: gcpCostsOperation, Message: "BigQuery repeated the billing page token"}
		}
		cursor.PageToken, cursor.Poll = payload.PageToken, 0
		next = encodeBigQueryCursor(cursor)
	}
	rows, err := a.bigQueryCostRows(payload)
	if err != nil {
		return provider.Page{}, err
	}
	return provider.Page{Rows: rows, NextToken: next, Scanned: len(rows), Requests: requests}, nil
}

func bigQueryParameter(name, typeName, value string) map[string]any {
	return map[string]any{"name": name, "parameterType": map[string]any{"type": typeName}, "parameterValue": map[string]any{"value": value}}
}

func gcpJSONRequest(ctx context.Context, client *http.Client, method, endpoint string, body []byte, operation string, target any) error {
	_, err := gcpJSONRequestStatus(ctx, client, method, endpoint, body, operation, target)
	return err
}

func gcpJSONRequestStatus(ctx context.Context, client *http.Client, method, endpoint string, body []byte, operation string, target any) (int, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return 0, err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, &provider.Error{Code: "gcp_api_error", Operation: operation, Message: err.Error(), Retryable: true}
	}
	defer response.Body.Close()
	if err := shared.ProviderHTTPStatus(response, operation, "gcp_api_error"); err != nil {
		return response.StatusCode, err
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 32<<20)).Decode(target); err != nil {
		return response.StatusCode, &provider.Error{Code: "invalid_provider_response", Operation: operation, Message: err.Error()}
	}
	return response.StatusCode, nil
}

func (a *gcpAdapter) bigQueryCostRows(payload bigQueryResponse) ([]map[string]any, error) {
	columns := make([]string, len(payload.Schema.Fields))
	for i, field := range payload.Schema.Fields {
		columns[i] = field.Name
	}
	rows := make([]map[string]any, 0, len(payload.Rows))
	for _, item := range payload.Rows {
		values := map[string]string{}
		for i, field := range item.Fields {
			if i >= len(columns) || field.Value == nil {
				continue
			}
			values[columns[i]] = fmt.Sprint(field.Value)
		}
		id := strings.Join([]string{values["date"], values["account"], values["service"], values["currency"]}, ":")
		row, err := shared.CostRow(model.ProviderGCP, a.name, id, values["date"], values["account"], values["service"], "", values["amount"], values["currency"])
		if err != nil {
			return nil, &provider.Error{Code: "invalid_provider_response", Operation: gcpCostsOperation, Message: err.Error()}
		}
		native := row["native"].(map[string]any)
		native["billing_table"] = a.profile.Options["billing_table"]
		rows = append(rows, row)
	}
	return rows, nil
}
