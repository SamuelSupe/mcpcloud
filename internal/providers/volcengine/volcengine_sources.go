package volcengine

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"github.com/volcengine/volcengine-go-sdk/service/billing"
	"github.com/volcengine/volcengine-go-sdk/service/cloudmonitor"
	volc "github.com/volcengine/volcengine-go-sdk/volcengine"
	"strconv"
	"strings"
	"time"
)

func (a *volcengineAdapter) queryMetrics(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	start, end, err := shared.RangeRequired(req, volcengineMetricsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	if len(a.profile.Scopes.Accounts) != 1 {
		return provider.Page{}, &provider.Error{Code: "capability_unavailable", Operation: volcengineMetricsOperation, Message: "Volcengine metrics require exactly one configured account"}
	}
	accounts, err := shared.RestrictValues(a.profile.Scopes.Accounts, req.Accounts, volcengineMetricsOperation, "account")
	if err != nil {
		return provider.Page{}, err
	}
	selector, err := shared.SingleMetricSelector(req.Metrics, 3, 3, volcengineMetricsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	if len(selector.Dimensions) == 0 {
		return provider.Page{}, &provider.Error{Code: "invalid_metric", Operation: volcengineMetricsOperation, Message: "Volcengine metric selectors require at least one instance dimension"}
	}
	region := req.Region
	if region == "" || region == "*" {
		region = "cn-beijing"
	}
	sess, err := a.session(region, volcengineMetricsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	step := req.Step
	if step <= 0 {
		step = 5 * time.Minute
	}
	if step < 30*time.Second {
		step = 30 * time.Second
	}
	limit := req.Limit
	if limit <= 0 || limit >= 5000 {
		limit = 500
	}
	pageStart, pageEnd, next, err := shared.MetricWindow(start, end, time.Duration(limit)*step, req.PageToken, volcengineMetricsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	dimensions := make([]*cloudmonitor.DimensionForGetMetricDataInput, 0, len(selector.Dimensions))
	for name, value := range selector.Dimensions {
		dimensions = append(dimensions, &cloudmonitor.DimensionForGetMetricDataInput{Name: volc.String(name), Value: volc.String(value)})
	}
	input := &cloudmonitor.GetMetricDataInput{
		Namespace: volc.String(selector.Parts[0]), SubNamespace: volc.String(selector.Parts[1]), MetricName: volc.String(selector.Parts[2]),
		Instances: []*cloudmonitor.InstanceForGetMetricDataInput{{Dimensions: dimensions}},
		StartTime: volc.Int32(int32(pageStart.Unix())), EndTime: volc.Int32(int32(pageEnd.Unix())),
		Period: volc.String(fmt.Sprintf("%ds", int64(step.Seconds()))), StatisticsMethods: []*string{volc.String("avg")},
	}
	output, err := cloudmonitor.New(sess).GetMetricDataWithContext(ctx, input)
	if err != nil {
		return provider.Page{}, volcengineSourceError(volcengineMetricsOperation, err)
	}
	account := shared.ScopeTail(accounts[0])
	page := provider.Page{NextToken: next, Requests: 1}
	if output.Data == nil {
		return page, &provider.Error{Code: "invalid_provider_response", Operation: volcengineMetricsOperation, Message: "GetMetricData omitted data"}
	}
	for _, series := range output.Data.MetricDataResults {
		if series == nil {
			page.Incomplete = &provider.Error{Code: "invalid_provider_response", Operation: volcengineMetricsOperation, Message: "GetMetricData returned an invalid series"}
			continue
		}
		dimensionValues := map[string]string{}
		for _, dimension := range series.Dimensions {
			if dimension != nil {
				dimensionValues[shared.Deref(dimension.Name)] = shared.Deref(dimension.Value)
			}
		}
		for _, point := range series.DataPoints {
			if point == nil || point.Timestamp == nil || point.Value == nil {
				page.Incomplete = &provider.Error{Code: "invalid_provider_response", Operation: volcengineMetricsOperation, Message: "GetMetricData omitted a timestamp or value"}
				page.Scanned++
				continue
			}
			instant := time.Unix(int64(*point.Timestamp), 0)
			if instant.Before(pageStart) || !instant.Before(pageEnd) {
				continue
			}
			page.Scanned++
			row := shared.MetricRow(model.ProviderVolcengine, a.name, selector.Raw, "cloudmonitor", shared.FirstDimension(dimensionValues), region, account, instant, *point.Value, shared.Deref(output.Data.Unit), dimensionValues)
			native := row["native"].(map[string]any)
			native["namespace"] = selector.Parts[0]
			native["sub_namespace"] = selector.Parts[1]
			native["metric_name"] = selector.Parts[2]
			native["statistic"] = shared.Deref(series.StatisticsMethods)
			page.Rows = append(page.Rows, row)
		}
	}
	return shared.FinishMetricPage(page)
}

func (a *volcengineAdapter) queryCosts(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	start, end, err := shared.RangeRequired(req, volcengineCostsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	cursor, err := shared.DecodePeriodCursor(req.PageToken)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: volcengineCostsOperation, Message: err.Error()}
	}
	month := shared.MonthStart(start)
	if cursor.Period != "" {
		month, err = shared.PeriodInRange(cursor.Period, start, end)
		if err != nil {
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: volcengineCostsOperation, Message: err.Error()}
		}
	}
	limit := req.Limit
	if limit <= 0 || limit > 300 {
		limit = 300
	}
	region := "cn-beijing"
	if len(a.profile.Regions) > 0 && a.profile.Regions[0] != "*" {
		region = a.profile.Regions[0]
	}
	sess, err := a.session(region, volcengineCostsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	limit32, offset32, needTotal, ignoreZero := int32(limit), int32(cursor.Offset), int32(1), int32(1)
	input := &billing.ListBillDetailInput{BillPeriod: volc.String(month.Format("2006-01")), GroupPeriod: volc.Int32(1), Limit: &limit32, Offset: &offset32, NeedRecordNum: &needTotal, IgnoreZero: &ignoreZero}
	if len(req.Accounts) == 1 {
		account, err := strconv.ParseInt(shared.ScopeTail(req.Accounts[0]), 10, 64)
		if err != nil {
			return provider.Page{}, &provider.Error{Code: "invalid_scope", Operation: volcengineCostsOperation, Message: "Volcengine account scope must be numeric"}
		}
		input.OwnerID = []*int64{&account}
	}
	output, err := billing.New(sess).ListBillDetailWithContext(ctx, input)
	if err != nil {
		return provider.Page{}, volcengineSourceError(volcengineCostsOperation, err)
	}
	nextOffset, err := shared.NextCostOffset(volcengineCostsOperation, cursor.Offset, len(output.List), output.Total)
	if err != nil {
		return provider.Page{}, err
	}
	rows := make([]map[string]any, 0, len(output.List))
	for _, item := range output.List {
		if item == nil {
			return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: volcengineCostsOperation, Message: "billing page contained a null item"}
		}
		date, parsed, err := volcengineBillDate(shared.Deref(item.ExpenseDate), shared.Deref(item.ExpenseBeginTime))
		if err != nil {
			return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: volcengineCostsOperation, Message: err.Error()}
		}
		if parsed.Before(start) || !parsed.Before(end) {
			continue
		}
		currency := shared.Deref(item.Currency)
		service := shared.Deref(item.Product)
		if service == "" {
			service = shared.Deref(item.ProductZh)
		}
		account := shared.Deref(item.OwnerID)
		regionValue := volcengineBillRegion(shared.Deref(item.RegionCode), shared.Deref(item.Region))
		id := shared.Deref(item.BillDetailId)
		if id == "" {
			id = strings.Join([]string{date, account, service, shared.Deref(item.InstanceNo)}, ":")
		}
		row, err := shared.CostRow(model.ProviderVolcengine, a.name, id, date, account, service, regionValue, shared.Deref(item.PretaxAmount), currency)
		if err != nil {
			return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: volcengineCostsOperation, Message: err.Error()}
		}
		native := row["native"].(map[string]any)
		native["bill_category"] = shared.Deref(item.BillCategory)
		native["billing_mode"] = shared.Deref(item.BillingMode)
		rows = append(rows, row)
	}
	next := ""
	if nextOffset > 0 {
		next = shared.EncodePeriodCursor(shared.PeriodCursor{Period: month.Format("2006-01"), Offset: nextOffset})
	} else if candidate := shared.NextMonth(month); candidate.Before(end) {
		next = shared.EncodePeriodCursor(shared.PeriodCursor{Period: candidate.Format("2006-01")})
	}
	return provider.Page{Rows: rows, NextToken: next, Scanned: len(output.List), Requests: 1}, nil
}

func volcengineBillDate(expenseDate, begin string) (string, time.Time, error) {
	for _, value := range []string{expenseDate, begin} {
		for _, layout := range []string{"2006-01-02", "2006-01-02 15:04:05", "2006/1/2", "2006/1/2 15:04:05", time.RFC3339} {
			if parsed, err := time.Parse(layout, value); err == nil {
				return parsed.UTC().Format("2006-01-02"), parsed.UTC(), nil
			}
		}
	}
	return "", time.Time{}, fmt.Errorf("Volcengine daily bill has no valid expense date")
}

func volcengineBillRegion(code, name string) string {
	// Billing uses internal region codes rather than Resource Center region IDs.
	// Only translate aliases confirmed by live billing Region/RegionCode pairs;
	// retain unknown codes so the profile allowlist continues to fail closed.
	switch code {
	case "R000305":
		return "cn-beijing"
	case "R000310":
		return "cn-shanghai"
	}
	if code != "" {
		return code
	}
	return name
}

func volcengineSourceError(operation string, err error) error {
	message := err.Error()
	return &provider.Error{Code: "volcengine_api_error", Operation: operation, Message: message, Retryable: shared.ContainsAny(strings.ToLower(message), "throttl", "limit", "timeout")}
}
