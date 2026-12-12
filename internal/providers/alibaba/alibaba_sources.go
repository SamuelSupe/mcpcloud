package alibaba

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/numeric"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/bssopenapi"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/cms"
	"strconv"
	"strings"
	"time"
)

func (a *alibabaAdapter) queryMetrics(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	start, end, err := shared.RangeRequired(req, alibabaMetricsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	if len(a.profile.Scopes.Accounts) != 1 {
		return provider.Page{}, &provider.Error{Code: "capability_unavailable", Operation: alibabaMetricsOperation, Message: "Alibaba Cloud metrics require exactly one configured account"}
	}
	accounts, err := shared.RestrictValues(a.profile.Scopes.Accounts, req.Accounts, alibabaMetricsOperation, "account")
	if err != nil {
		return provider.Page{}, err
	}
	selector, err := shared.SingleMetricSelector(req.Metrics, 2, 2, alibabaMetricsOperation)
	if err != nil {
		return provider.Page{}, err
	}
	client, err := a.cmsClient(ctx, req.Region)
	if err != nil {
		return provider.Page{}, err
	}
	limit := req.Limit
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	step := req.Step
	if step <= 0 {
		step = 5 * time.Minute
	}
	dimensions, _ := json.Marshal(selector.Dimensions)
	request := cms.CreateDescribeMetricListRequest()
	request.Scheme = "https"
	setAlibabaTimeout(ctx, request.RpcRequest)
	request.Namespace = selector.Parts[0]
	request.MetricName = selector.Parts[1]
	request.StartTime = strconv.FormatInt(start.UnixMilli(), 10)
	request.EndTime = strconv.FormatInt(end.UnixMilli(), 10)
	request.Period = strconv.FormatInt(int64(step.Seconds()), 10)
	request.Length = strconv.Itoa(limit)
	request.NextToken = req.PageToken
	if len(selector.Dimensions) > 0 {
		request.Dimensions = string(dimensions)
	}
	response, err := client.DescribeMetricList(request)
	if err != nil {
		return provider.Page{}, alibabaSourceError(alibabaMetricsOperation, err)
	}
	if err := ctx.Err(); err != nil {
		return provider.Page{}, err
	}
	if !response.Success {
		return provider.Page{}, &provider.Error{Code: response.Code, Operation: alibabaMetricsOperation, Message: response.Message, Retryable: shared.ContainsAny(strings.ToLower(response.Code), "throttl", "limit")}
	}
	var datapoints []map[string]any
	if strings.TrimSpace(response.Datapoints) != "" {
		decoder := json.NewDecoder(strings.NewReader(response.Datapoints))
		decoder.UseNumber()
		if err := decoder.Decode(&datapoints); err != nil {
			return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: alibabaMetricsOperation, Message: err.Error()}
		}
	}
	account := shared.ScopeTail(accounts[0])
	page := provider.Page{Rows: make([]map[string]any, 0, len(datapoints)), NextToken: response.NextToken, Scanned: len(datapoints), Requests: 1}
	for _, point := range datapoints {
		timestamp, validTime := alibabaMetricTime(point)
		value, statistic, ok := alibabaMetricValue(point)
		if !validTime || !ok {
			page.Incomplete = &provider.Error{Code: "invalid_provider_response", Operation: alibabaMetricsOperation, Message: "CMS returned an invalid timestamp or numeric point"}
			continue
		}
		pointDimensions := make(map[string]string, len(selector.Dimensions))
		for name, value := range selector.Dimensions {
			pointDimensions[name] = value
		}
		for name, value := range point {
			if name == "timestamp" || name == "Timestamp" || alibabaStatisticName(name) {
				continue
			}
			if text, ok := value.(string); ok && len(text) <= 256 {
				pointDimensions[name] = text
			}
		}
		resourceID := shared.FirstDimension(pointDimensions)
		row := shared.MetricRow(model.ProviderAlibaba, a.name, selector.Raw, "cms", resourceID, req.Region, account, timestamp, value, alibabaMetricUnit(selector.Parts[0], selector.Parts[1]), pointDimensions)
		native := row["native"].(map[string]any)
		native["namespace"] = selector.Parts[0]
		native["metric_name"] = selector.Parts[1]
		native["statistic"] = statistic
		page.Rows = append(page.Rows, row)
	}
	return shared.FinishMetricPage(page)
}

// alibabaMetricUnit preserves CloudMonitor's published unit without rescaling
// values. Only exact namespace/metric pairs verified against
// DescribeMetricMetaList are listed; unknown metrics retain an empty unit.
func alibabaMetricUnit(namespace, metric string) string {
	if namespace == "acs_ecs_dashboard" && metric == "CPUUtilization" {
		return "%"
	}
	return ""
}

func (a *alibabaAdapter) alibabaKey(region, operation string) (alibabaClientKey, error) {
	key := alibabaClientKey{region: region}
	if a.profile.Credential.Source == "env" {
		key.access = shared.EnvValue(a.profile, "ALIBABA_CLOUD_ACCESS_KEY_ID", "ALIBABA_CLOUD_ACCESS_KEY_ID")
		key.secret = shared.EnvValue(a.profile, "ALIBABA_CLOUD_ACCESS_KEY_SECRET", "ALIBABA_CLOUD_ACCESS_KEY_SECRET")
		key.token = shared.EnvValue(a.profile, "ALIBABA_CLOUD_SECURITY_TOKEN", "ALIBABA_CLOUD_SECURITY_TOKEN")
		if key.access == "" || key.secret == "" {
			return alibabaClientKey{}, &provider.Error{Code: "missing_credentials", Operation: operation, Message: "Alibaba Cloud credential environment variables are not set"}
		}
	}
	return key, nil
}

func (a *alibabaAdapter) cmsClient(ctx context.Context, region string) (*cms.Client, error) {
	if region == "" || region == "*" {
		region = "cn-hangzhou"
	}
	cred, err := alibabaSDKCredential(a.profile, alibabaMetricsOperation)
	if err != nil {
		return nil, err
	}
	// Construct a fresh per-call client sharing SafeTransport(): alibaba-cloud-sdk-go
	// mutates client.httpClient.Timeout unsynchronized on every DoAction call.
	client, err := cms.NewClientWithOptions(region, alibabaSDKConfig(), cred)
	if err != nil {
		return nil, alibabaClientError(alibabaMetricsOperation, err)
	}
	client.SetTransport(alibabaSafeTransport(ctx))
	return client, nil
}

func (a *alibabaAdapter) bssClient(ctx context.Context) (*bssopenapi.Client, error) {
	cred, err := alibabaSDKCredential(a.profile, alibabaCostsOperation)
	if err != nil {
		return nil, err
	}
	client, err := bssopenapi.NewClientWithOptions("cn-hangzhou", alibabaSDKConfig(), cred)
	if err != nil {
		return nil, alibabaClientError(alibabaCostsOperation, err)
	}
	client.SetTransport(alibabaSafeTransport(ctx))
	return client, nil
}

func alibabaClientError(operation string, err error) error {
	if err == nil {
		return nil
	}
	return &provider.Error{Code: "authentication_error", Operation: operation, Message: err.Error()}
}

func alibabaSourceError(operation string, err error) error {
	return &provider.Error{Code: "alibaba_api_error", Operation: operation, Message: err.Error(), Retryable: shared.ContainsAny(strings.ToLower(err.Error()), "throttl", "timeout", "limit")}
}

func setAlibabaTimeout(ctx context.Context, request *requests.RpcRequest) {
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining > 0 {
			request.SetReadTimeout(remaining)
			request.SetConnectTimeout(shared.MinDuration(10*time.Second, remaining))
		}
	}
}

func alibabaMetricTime(point map[string]any) (time.Time, bool) {
	for _, key := range []string{"timestamp", "Timestamp"} {
		if value, ok := point[key]; ok {
			milliseconds, err := strconv.ParseInt(fmt.Sprint(value), 10, 64)
			if err == nil {
				return time.UnixMilli(milliseconds).UTC(), true
			}
		}
	}
	return time.Time{}, false
}

func alibabaMetricValue(point map[string]any) (json.Number, string, bool) {
	for _, key := range []string{"Average", "Value", "Sum", "Maximum", "Minimum"} {
		if value, ok := point[key]; ok {
			parsed, err := numeric.Canonical(fmt.Sprint(value))
			if err == nil {
				return parsed, key, true
			}
		}
	}
	return "", "", false
}

func alibabaStatisticName(name string) bool {
	for _, candidate := range []string{"Average", "Value", "Sum", "Maximum", "Minimum"} {
		if name == candidate {
			return true
		}
	}
	return false
}
