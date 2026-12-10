package tencent

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"testing"
	"time"
)

func testCloudAuditCLS(t *testing.T, a *tencentAdapter, account, region string) {
	const topic = "94df8784-8926-4784-9105-64043a6587cb"
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	var mode string
	var calls int
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "sts.tencentcloudapi.com" {
			return previous.RoundTrip(r)
		}
		if r.Method != http.MethodPost || r.Header.Get("Authorization") == "" || r.Header.Get("X-TC-Region") != region {
			return nil, fmt.Errorf("unexpected unsigned or unscoped request %s", r.URL)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			return nil, err
		}
		action := r.Header.Get("X-TC-Action")
		switch r.URL.Host + "/" + action {
		case "cloudaudit.tencentcloudapi.com/DescribeAuditTrack":
			if body["TrackId"] != float64(5) {
				return nil, fmt.Errorf("unexpected CloudAudit track")
			}
			acct, area, kind := account, region, "cls"
			switch mode {
			case "foreign":
				acct = "9999999"
			case "missing-owner":
				acct = ""
			case "other-region":
				area = "ap-beijing"
			case "cos":
				kind = "cos"
			}
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"Response":{"Name":"audit","Status":1,"Storage":{"StorageType":%q,"StorageRegion":%q,"StorageAccountId":%q,"StorageName":%q}}}`, kind, area, acct, topic)), nil
		case "cls.tencentcloudapi.com/DescribeTopics":
			calls++
			filters, _ := body["Filters"].([]any)
			if len(filters) != 1 || body["Limit"] != float64(1) {
				return nil, fmt.Errorf("unscoped topic listing")
			}
			filter := filters[0].(map[string]any)
			if values := filter["Values"].([]any); filter["Key"] != "topicId" || len(values) != 1 || values[0] != topic {
				return nil, fmt.Errorf("wrong CLS topic filter")
			}
			name := topic
			if mode == "wrong-topic" {
				name = "another-topic"
			}
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"Response":{"TotalCount":1,"Topics":[{"TopicId":%q}]}}`, name)), nil
		case "cls.tencentcloudapi.com/DescribeLogHistogram":
			calls++
			start := time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC)
			if body["TopicId"] != topic || body["From"] != float64(start.UnixMilli()) || body["To"] != float64(start.AddDate(0, 0, 1).UnixMilli()-1) || body["Query"] != "*" {
				return nil, fmt.Errorf("unexpected CLS histogram parameters")
			}
			if mode == "denied" {
				return shared.ProviderTestHTTPResponse(r, `{"Response":{"Error":{"Code":"UnauthorizedOperation","Message":"private details"}}}`), nil
			}
			count := "0"
			if mode == "count" {
				count = "17"
			}
			if mode == "missing-count" {
				count = "null"
			}
			return shared.ProviderTestHTTPResponse(r, `{"Response":{"TotalCount":`+count+`}}`), nil
		}
		return nil, fmt.Errorf("unexpected CloudAudit/CLS API: %s %s", r.URL, action)
	})
	adapter := *a
	adapter.profile.Services = []string{"logging", "cls"}
	req := provider.NativeRequest{Operation: tencentCLSAuditOperation, Region: region, Params: map[string]any{"track_id": "5", "utc_day": "2026-11-12"}}
	for _, tc := range []struct {
		mode, state, code string
		calls, budget     int
		total             any
	}{
		{"count", "collected", "", 2, 4, int64(17)}, {"empty", "collected", "", 2, 4, int64(0)}, {"missing-count", "unavailable", "invalid_provider_response", 2, 4, nil},
		{"denied", "permission_denied", "permission_denied", 2, 4, nil}, {"foreign", "unavailable", "scope_not_allowed", 0, 4, nil},
		{"missing-owner", "unavailable", "missing_audit_data", 0, 4, nil}, {"wrong-topic", "unavailable", "invalid_provider_response", 1, 4, nil},
		{"other-region", "unavailable", "scope_not_allowed", 0, 4, nil}, {"budget", "unavailable", "query_budget_exceeded", 0, 3, nil}, {"cos", "not_applicable", "", 0, 4, nil},
	} {
		mode, calls, req.RequestBudget = tc.mode, 0, tc.budget
		page, err := adapter.NativeRead(context.Background(), req)
		if err != nil || len(page.Rows) != 1 || calls != tc.calls || (tc.code == "") != (page.Incomplete == nil) || tc.code != "" && page.Incomplete.Code != tc.code {
			t.Fatalf("CLS %s: %+v %v (%d calls)", mode, page, err, calls)
		}
		at := page.Rows[0]["attributes"].(map[string]any)
		p, e := at["posture"].(map[string]any), at["evidence"].(map[string]any)
		if p["cls_records_observed"] != tc.total || e["cls_topic_activity"] != tc.state || e["delivery_status"] != "not_collected" {
			t.Fatalf("CLS %s lost scope or source metadata: %+v", mode, at)
		}
	}
}

func testCloudAuditKafka(t *testing.T, a *tencentAdapter, account, region string) {
	const instance, topic, id = "ckafka-audit", "audit", "inter-topic-123"
	before := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = before })
	mode := ""
	kafka, metrics := 0, 0
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "sts.tencentcloudapi.com" {
			return before.RoundTrip(r)
		}
		if r.Method != "POST" || r.Header.Get("Authorization") == "" || r.Header.Get("X-TC-Region") != region {
			return nil, fmt.Errorf("unsigned or unscoped CKafka request")
		}
		var input map[string]any
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			return nil, err
		}
		switch r.URL.Host + "/" + r.Header.Get("X-TC-Action") {
		case "cloudaudit.tencentcloudapi.com/DescribeAuditTrack":
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"Response":{"Name":"track","Storage":{"StorageType":"ckafka","StorageName":"%s/%s","StorageRegion":%q,"StorageAccountId":%q}}}`, instance, topic, region, account)), nil
		case "ckafka.tencentcloudapi.com/DescribeTopic":
			kafka++
			if input["SearchWord"] != topic || input["InstanceId"] != instance || input["Limit"] != float64(50) {
				return nil, fmt.Errorf("unscoped Kafka list")
			}
			name := topic + "-unrelated"
			if input["Offset"] == float64(1) && mode != "inexact" {
				name = topic
			}
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"Response":{"Result":{"TotalCount":2,"TopicList":[{"TopicName":%q,"TopicId":%q}]}}}`, name, id)), nil
		case "monitor.tencentcloudapi.com/GetMonitorData":
			metrics++
			dims := input["Instances"].([]any)[0].(map[string]any)["Dimensions"].([]any)
			if input["Namespace"] != "QCE/CKAFKA" || input["MetricName"] != "CtopicProCount" || input["Period"] != float64(3600) ||
				input["StartTime"] != "2026-12-02T00:00:00Z" || input["EndTime"] != "2026-12-02T23:59:59Z" || len(dims) != 2 || dims[0].(map[string]any)["Value"] != instance || dims[1].(map[string]any)["Value"] != id {
				return nil, fmt.Errorf("unscoped Kafka metric")
			}
			metricID, value := id, "9"
			if mode == "foreign-dimension" {
				metricID = "other-topic"
			}
			if mode == "zero" {
				value = "0"
			}
			if mode == "no-samples" {
				value = "null"
			}
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"Response":{"MetricName":"CtopicProCount","Period":3600,"DataPoints":[{"Dimensions":[{"Name":"instanceId","Value":%q},{"Name":"topicId","Value":%q}],"Timestamps":[1796169600],"Values":[%s]}]}}`, instance, metricID, value)), nil
		}
		return nil, fmt.Errorf("unexpected Kafka endpoint %s", r.URL)
	})
	adapter := *a
	adapter.profile.Services = []string{"cloudaudit", "ckafka", "monitor"}
	req := provider.NativeRequest{Operation: tencentKafkaAuditOperation, Region: region, Params: map[string]any{"track_id": "5", "utc_day": "2026-12-02"}}
	for _, tc := range []struct {
		mode, state, code      string
		pages, metrics, budget int
		count                  any
	}{
		{"traffic", "collected", "", 2, 1, 5, int64(9)}, {"zero", "collected", "", 2, 1, 5, int64(0)}, {"no-samples", "no_samples", "", 2, 1, 5, nil},
		{"inexact", "unavailable", "invalid_provider_response", 2, 0, 5, nil}, {"foreign-dimension", "unavailable", "invalid_provider_response", 2, 1, 5, nil},
		{"budget", "unavailable", "query_budget_exceeded", 1, 0, 4, nil},
	} {
		mode, kafka, metrics, req.RequestBudget = tc.mode, 0, 0, tc.budget
		page, err := adapter.NativeRead(context.Background(), req)
		if err != nil || len(page.Rows) != 1 || kafka != tc.pages || metrics != tc.metrics || (tc.code == "") != (page.Incomplete == nil) || tc.code != "" && page.Incomplete.Code != tc.code {
			t.Fatalf("Kafka %s: %+v %v; %d topic lookups, %d metrics", mode, page, err, kafka, metrics)
		}
		attrs := page.Rows[0]["attributes"].(map[string]any)
		p, state := attrs["posture"].(map[string]any), attrs["evidence"].(map[string]any)
		if p["ckafka_messages_observed"] != tc.count || state["ckafka_topic_activity"] != tc.state || state["delivery_status"] != "not_collected" {
			t.Fatalf("Kafka %s misattributed activity: %+v", mode, attrs)
		}
	}
}
