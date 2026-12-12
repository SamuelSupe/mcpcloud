package aws

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cloudwatchtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	costtypes "github.com/aws/aws-sdk-go-v2/service/costexplorer/types"
	"sort"
	"strings"
	"time"
)

func (a *awsAdapter) queryMetrics(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	start, end, err := shared.RangeRequired(req, awsMetricsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	region := req.Region
	if region == "" || region == "*" {
		if len(a.profile.Regions) > 0 && a.profile.Regions[0] != "*" {
			region = a.profile.Regions[0]
		} else {
			region = "us-east-1"
		}
	}
	cfg, err := a.sdkConfig(ctx, region, awsMetricsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	period := int32(req.Step.Seconds())
	if period <= 0 {
		period = 300
	}
	if period < 60 {
		period = 60
	}
	queries := make([]cloudwatchtypes.MetricDataQuery, 0, len(req.Metrics))
	selectors := make(map[string]shared.MetricSelector, len(req.Metrics))
	account := ""
	if len(req.Accounts) == 1 {
		account = req.Accounts[0]
	}
	for index, raw := range req.Metrics {
		selector, err := shared.ParseMetricSelector(raw, 2, 2)
		if err != nil {
			return provider.Page{}, &provider.Error{Code: "invalid_metric", Operation: awsMetricsOperation, Message: err.Error()}
		}
		dimensions := make([]cloudwatchtypes.Dimension, 0, len(selector.Dimensions))
		keys := make([]string, 0, len(selector.Dimensions))
		for name := range selector.Dimensions {
			keys = append(keys, name)
		}
		sort.Strings(keys)
		for _, name := range keys {
			value := selector.Dimensions[name]
			dimensions = append(dimensions, cloudwatchtypes.Dimension{Name: awsbase.String(name), Value: awsbase.String(value)})
		}
		id := fmt.Sprintf("m%d", index)
		selectors[id] = selector
		query := cloudwatchtypes.MetricDataQuery{
			Id: awsbase.String(id),
			MetricStat: &cloudwatchtypes.MetricStat{
				Metric: &cloudwatchtypes.Metric{Namespace: awsbase.String(selector.Parts[0]), MetricName: awsbase.String(selector.Parts[1]), Dimensions: dimensions},
				Period: awsbase.Int32(period), Stat: awsbase.String("Average"),
			},
			ReturnData: awsbase.Bool(true),
		}
		if account != "" {
			query.AccountId = awsbase.String(account)
		}
		queries = append(queries, query)
	}
	maxPoints := int32(req.Limit)
	if maxPoints <= 0 || maxPoints > 100800 {
		maxPoints = 500
	}
	input := &cloudwatch.GetMetricDataInput{StartTime: &start, EndTime: &end, MetricDataQueries: queries, MaxDatapoints: &maxPoints, ScanBy: cloudwatchtypes.ScanByTimestampAscending}
	if req.PageToken != "" {
		input.NextToken = awsbase.String(req.PageToken)
	}
	output, err := cloudwatch.NewFromConfig(cfg).GetMetricData(ctx, input)
	if err != nil {
		return provider.Page{}, awsSourceError(awsMetricsOperation, err)
	}
	return a.metricPage(output, selectors, region, account)
}

func (a *awsAdapter) metricPage(output *cloudwatch.GetMetricDataOutput, selectors map[string]shared.MetricSelector, region, account string) (provider.Page, error) {
	page := provider.Page{NextToken: awsbase.ToString(output.NextToken), Requests: 1}
	for _, result := range output.MetricDataResults {
		page.Scanned += max(len(result.Timestamps), len(result.Values))
		selector, ok := selectors[awsbase.ToString(result.Id)]
		if !ok {
			page.Incomplete = &provider.Error{Code: "invalid_provider_response", Operation: awsMetricsOperation, Message: "CloudWatch returned an unknown metric query ID"}
			continue
		}
		switch result.StatusCode {
		case "", cloudwatchtypes.StatusCodeComplete:
		case cloudwatchtypes.StatusCodePartialData:
			if page.NextToken == "" {
				page.Incomplete = &provider.Error{Code: "incomplete_metrics", Operation: awsMetricsOperation, Message: "CloudWatch returned partial data without a continuation"}
			}
		case cloudwatchtypes.StatusCodeForbidden:
			page.Incomplete = &provider.Error{Code: "permission_denied", Operation: awsMetricsOperation, Message: "CloudWatch denied the requested metric read"}
			continue
		case cloudwatchtypes.StatusCodeInternalError:
			page.Incomplete = &provider.Error{Code: "aws_api_error", Operation: awsMetricsOperation, Message: "CloudWatch could not complete the metric query", Retryable: true}
		default:
			page.Incomplete = &provider.Error{Code: "invalid_provider_response", Operation: awsMetricsOperation, Message: "CloudWatch returned an unknown metric status"}
			continue
		}
		if len(result.Timestamps) != len(result.Values) {
			page.Incomplete = &provider.Error{Code: "invalid_provider_response", Operation: awsMetricsOperation, Message: "CloudWatch returned mismatched timestamps and values"}
		}
		for i := 0; i < len(result.Timestamps) && i < len(result.Values); i++ {
			resourceID := shared.FirstDimension(selector.Dimensions)
			row := shared.MetricRow(model.ProviderAWS, a.name, selector.Raw, "cloudwatch", resourceID, region, account, result.Timestamps[i], result.Values[i], awsMetricUnit(selector.Parts[0], selector.Parts[1]), selector.Dimensions)
			native := row["native"].(map[string]any)
			native["namespace"] = selector.Parts[0]
			native["metric_name"] = selector.Parts[1]
			native["statistic"] = "Average"
			page.Rows = append(page.Rows, row)
		}
	}
	return shared.FinishMetricPage(page)
}

func awsMetricUnit(namespace, metric string) string {
	if namespace == "AWS/RDS" && metric == "DiskQueueDepth" {
		return "Count"
	}
	switch namespace {
	case "AWS/EC2", "AWS/RDS", "AWS/ElastiCache", "ContainerInsights":
		switch metric {
		case "CPUUtilization", "DatabaseConnectionsUsage", "FreeableMemoryPercent", "MemoryUtilization", "StorageSpaceUtilization":
			return "%"
		case "FreeableMemory", "FreeStorageSpace", "NetworkIn", "NetworkOut", "DiskReadBytes", "DiskWriteBytes":
			return "Bytes"
		case "NetworkReceiveThroughput", "NetworkTransmitThroughput", "ReadThroughput", "WriteThroughput":
			return "Bytes/Second"
		case "ReadIOPS", "WriteIOPS":
			return "Count/Second"
		case "DatabaseConnections", "DiskReadOps", "DiskWriteOps", "NetworkPacketsIn", "NetworkPacketsOut", "StatusCheckFailed", "StatusCheckFailed_Instance", "StatusCheckFailed_System":
			return "Count"
		case "ReadLatency", "WriteLatency":
			return "Seconds"
		}
	}
	return ""
}

func (a *awsAdapter) queryCosts(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	start, end, err := shared.RangeRequired(req, awsCostsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	cfg, err := a.sdkConfig(ctx, awsCostExplorerRegion(a.profile.Regions), awsCostsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	serviceKey, accountKey := "SERVICE", "LINKED_ACCOUNT"
	granularity := awsCostGranularity(start, end)
	startDate, endDate := awsCostExplorerDateBounds(start, end)
	input := &costexplorer.GetCostAndUsageInput{
		TimePeriod:  &costtypes.DateInterval{Start: awsbase.String(startDate), End: awsbase.String(endDate)},
		Granularity: granularity,
		Metrics:     []string{"UnblendedCost"},
		GroupBy:     []costtypes.GroupDefinition{{Type: costtypes.GroupDefinitionTypeDimension, Key: &serviceKey}, {Type: costtypes.GroupDefinitionTypeDimension, Key: &accountKey}},
	}
	if len(req.Accounts) > 0 {
		input.Filter = &costtypes.Expression{Dimensions: &costtypes.DimensionValues{Key: costtypes.DimensionLinkedAccount, Values: append([]string(nil), req.Accounts...)}}
	}
	if req.PageToken != "" {
		input.NextPageToken = awsbase.String(req.PageToken)
	}
	output, err := costexplorer.NewFromConfig(cfg).GetCostAndUsage(ctx, input)
	if err != nil {
		return provider.Page{}, awsSourceError(awsCostsOperation, err)
	}
	var rows []map[string]any
	for _, result := range output.ResultsByTime {
		date := ""
		if result.TimePeriod != nil && result.TimePeriod.Start != nil {
			date = *result.TimePeriod.Start
		}
		for _, group := range result.Groups {
			service, account := "", ""
			if len(group.Keys) > 0 {
				service = group.Keys[0]
			}
			if len(group.Keys) > 1 {
				account = group.Keys[1]
			}
			value, ok := group.Metrics["UnblendedCost"]
			if !ok || value.Amount == nil || value.Unit == nil {
				return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: awsCostsOperation, Message: "Cost Explorer omitted a group's amount or currency"}
			}
			id := strings.Join([]string{date, account, service}, ":")
			row, err := shared.CostRow(model.ProviderAWS, a.name, id, date, account, service, "", *value.Amount, *value.Unit)
			if err != nil {
				return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: awsCostsOperation, Message: err.Error()}
			}
			native := row["native"].(map[string]any)
			native["metric"] = "UnblendedCost"
			native["granularity"] = string(granularity)
			rows = append(rows, row)
		}
	}
	next := ""
	if output.NextPageToken != nil {
		next = *output.NextPageToken
	}
	return provider.Page{Rows: rows, NextToken: next, Scanned: len(rows), Requests: 1}, nil
}

func awsCostExplorerDateBounds(start, end time.Time) (string, string) {
	start = start.UTC()
	end = end.UTC()
	startDay := time.Date(start.Year(), start.Month(), start.Day(), 0, 0, 0, 0, time.UTC)
	endDay := time.Date(end.Year(), end.Month(), end.Day(), 0, 0, 0, 0, time.UTC)
	if end.After(endDay) {
		endDay = endDay.AddDate(0, 0, 1)
	}
	return startDay.Format("2006-01-02"), endDay.Format("2006-01-02")
}

// awsCostGranularity makes monthly billing explicit rather than silently
// aggregating daily CE results. A month request must be an exact UTC calendar
// boundary; all other ranges retain daily semantics.
func awsCostGranularity(start, end time.Time) costtypes.Granularity {
	if start.Location() == time.UTC && end.Location() == time.UTC && start.Day() == 1 && end.Day() == 1 &&
		start.Hour() == 0 && start.Minute() == 0 && start.Second() == 0 && start.Nanosecond() == 0 &&
		end.Hour() == 0 && end.Minute() == 0 && end.Second() == 0 && end.Nanosecond() == 0 && end.After(start) {
		return costtypes.GranularityMonthly
	}
	return costtypes.GranularityDaily
}

func awsCostExplorerRegion(regions []string) string {
	for _, region := range regions {
		if strings.HasPrefix(region, "cn-") {
			// Cost Explorer for the aws-cn partition uses the Ningxia endpoint.
			return "cn-northwest-1"
		}
	}
	return "us-east-1"
}

func awsSourceError(operation string, err error) error {
	message := err.Error()
	return &provider.Error{Code: "aws_api_error", Operation: operation, Message: message, Retryable: shared.ContainsAny(strings.ToLower(message), "throttl", "timeout", "limitexceeded")}
}
