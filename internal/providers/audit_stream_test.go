package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"mcpcloud/internal/provider"
)

func testAzureEventHub(t *testing.T, a *azureAdapter, sub, diagnostic string) {
	namespace := "/subscriptions/" + sub + "/resourceGroups/audit/providers/Microsoft.EventHub/namespaces/audit-stream"
	hub := namespace + "/eventhubs/activity"
	rule := namespace + "/authorizationRules/export"
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	var mode string
	metricReads := 0
	http.DefaultTransport = providerTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "management.azure.com" {
			return previous.RoundTrip(r)
		}
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer arm-token" {
			return nil, fmt.Errorf("unexpected ARM method or token")
		}
		switch r.URL.Path {
		case diagnostic:
			prop := func(hubName, ruleID string, enabled bool) map[string]any {
				return map[string]any{"eventHubName": hubName, "eventHubAuthorizationRuleId": ruleID, "logs": []map[string]any{{"category": "Administrative", "enabled": enabled}}}
			}
			props := []map[string]any{prop("activity", rule, true)}
			switch mode {
			case "split":
				props = []map[string]any{prop("activity", rule, false), prop("other", rule, true), prop("activity", rule+"-other/extra", true)}
			case "implicit", "default-hub":
				props = []map[string]any{prop("", rule, true)}
			}
			values := []map[string]any{}
			for i, p := range props {
				key := fmt.Sprintf("export%d", i)
				values = append(values, map[string]any{"id": diagnostic + "/" + key, "name": key, "properties": p})
			}
			b, _ := json.Marshal(map[string]any{"value": values})
			return providerTestHTTPResponse(r, string(b)), nil
		case namespace:
			location := "eastasia"
			if mode == "foreign-region" {
				location = "westus"
			}
			return providerTestHTTPResponse(r, fmt.Sprintf(`{"id":%q,"location":%q}`, namespace, location)), nil
		case namespace + "/providers/Microsoft.Insights/metrics":
			metricReads++
			q := r.URL.Query()
			start, _, ok := strings.Cut(q.Get("timespan"), "/")
			entity := "activity"
			if mode == "default-hub" {
				entity = "insights-operational-logs"
			}
			if !ok || q.Get("$filter") != "EntityName eq '"+entity+"'" || q.Get("aggregation") != "Total" || q.Get("interval") != "PT1H" || q.Get("metricnamespace") != azureNamespaceType || q.Get("metricnames") != "IncomingMessages" {
				return nil, fmt.Errorf("unexpected metric scope: %s", r.URL)
			}
			if mode == "denied" {
				res := providerTestHTTPResponse(r, "")
				res.StatusCode = http.StatusForbidden
				return res, nil
			}
			total := "9"
			if mode == "dimension" {
				entity = "other"
			}
			if mode == "null" {
				total = "null"
			}
			if mode == "zero" {
				total = "0"
			}
			point := fmt.Sprintf(`{"timeStamp":%q,"total":%s}`, start, total)
			if mode == "duplicate" {
				point += "," + point
			}
			return providerTestHTTPResponse(r, fmt.Sprintf(`{"interval":"PT1H","value":[{"id":%q,"name":{"value":"IncomingMessages"},"unit":"Count","errorCode":"Success","timeseries":[{"metadatavalues":[{"name":{"value":"EntityName"},"value":%q}],"data":[%s]}]}]}`, namespace+"/providers/Microsoft.Insights/metrics/IncomingMessages", entity, point)), nil
		default:
			return nil, fmt.Errorf("unexpected Event Hub path: %s", r.URL)
		}
	})
	adapter := *a
	adapter.profile.Services = []string{"monitor", "microsoft.eventhub"}
	req := provider.NativeRequest{Operation: azureEventHubOperation, Region: "eastasia", Params: map[string]any{"subscription_id": sub, "event_hub_resource_id": hub}}
	for _, tc := range []struct {
		mode, state, code string
		configured, count any
		reads, budget     int
	}{
		{"traffic", "collected", "", true, int64(9), 1, 8}, {"zero", "collected", "", true, int64(0), 1, 8},
		{"null", "no_samples", "", true, nil, 1, 8}, {"dimension", "unavailable", "invalid_provider_response", true, nil, 1, 8},
		{"duplicate", "unavailable", "invalid_provider_response", true, nil, 1, 8}, {"denied", "permission_denied", "permission_denied", true, nil, 1, 8},
		{"split", "not_applicable", "", false, nil, 0, 8}, {"implicit", "not_applicable", "", false, nil, 0, 8}, {"default-hub", "collected", "", true, int64(9), 1, 8},
		{"foreign-region", "unavailable", "scope_not_allowed", true, nil, 0, 8}, {"budget", "unavailable", "query_budget_exceeded", true, nil, 0, 2},
	} {
		mode, metricReads, req.RequestBudget = tc.mode, 0, tc.budget
		req.Params["event_hub_resource_id"] = hub
		if mode == "default-hub" {
			req.Params["event_hub_resource_id"] = namespace + "/eventhubs/insights-operational-logs"
		}
		page, err := adapter.NativeRead(context.Background(), req)
		if err != nil || len(page.Rows) != 1 || (tc.code == "") != (page.Incomplete == nil) || tc.code != "" && page.Incomplete.Code != tc.code || metricReads != tc.reads {
			t.Fatalf("%s unexpected reads or status: %+v %v, metrics %d", mode, page, err, metricReads)
		}
		at := page.Rows[0]["attributes"].(map[string]any)
		posture, state := at["posture"].(map[string]any), at["evidence"].(map[string]any)
		if posture["event_hub_configured"] != tc.configured || posture["event_hub_messages_observed"] != tc.count || state["event_hub_traffic"] != tc.state || state["delivery_status"] != "not_collected" {
			t.Fatalf("%s incorrect configuration, count or attribution: %+v", mode, at)
		}
	}
	req.Params["event_hub_resource_id"] = strings.Replace(hub, sub, "12345678-1234-1234-1234-123456789999", 1)
	if _, err := adapter.NativeRead(context.Background(), req); !hasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("foreign namespace accepted: %v", err)
	}
}

func testCloudAuditCLS(t *testing.T, a *tencentAdapter, account, region string) {
	const topic = "94df8784-8926-4784-9105-64043a6587cb"
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	var mode string
	var calls int
	http.DefaultTransport = providerTestRoundTripper(func(r *http.Request) (*http.Response, error) {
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
			return providerTestHTTPResponse(r, fmt.Sprintf(`{"Response":{"Name":"audit","Status":1,"Storage":{"StorageType":%q,"StorageRegion":%q,"StorageAccountId":%q,"StorageName":%q}}}`, kind, area, acct, topic)), nil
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
			return providerTestHTTPResponse(r, fmt.Sprintf(`{"Response":{"TotalCount":1,"Topics":[{"TopicId":%q}]}}`, name)), nil
		case "cls.tencentcloudapi.com/DescribeLogHistogram":
			calls++
			start := time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC)
			if body["TopicId"] != topic || body["From"] != float64(start.UnixMilli()) || body["To"] != float64(start.AddDate(0, 0, 1).UnixMilli()-1) || body["Query"] != "*" {
				return nil, fmt.Errorf("unexpected CLS histogram parameters")
			}
			if mode == "denied" {
				return providerTestHTTPResponse(r, `{"Response":{"Error":{"Code":"UnauthorizedOperation","Message":"private details"}}}`), nil
			}
			count := "0"
			if mode == "count" {
				count = "17"
			}
			if mode == "missing-count" {
				count = "null"
			}
			return providerTestHTTPResponse(r, `{"Response":{"TotalCount":`+count+`}}`), nil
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

func testCTSLTS(t *testing.T, a *huaweiAdapter, project, region string) {
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	mode := ""
	calls := 0
	http.DefaultTransport = providerTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if !strings.Contains(r.Header.Get("Authorization"), "Access=fixture") {
			return nil, fmt.Errorf("unsigned CTS/LTS request")
		}
		if r.URL.Host == "cts."+region+".myhuaweicloud.com" && r.Method == "GET" && r.URL.Path == "/v3/"+project+"/trackers" {
			enabled := mode != "disabled"
			return providerTestHTTPResponse(r, fmt.Sprintf(`{"trackers":[{"id":"track-a","project_id":"project-a","tracker_name":"system","lts":{"is_lts_enabled":%t,"log_group_name":"CTS","log_topic_name":"system"}}]}`, enabled)), nil
		}
		if r.URL.Host != "lts."+region+".myhuaweicloud.com" {
			return nil, fmt.Errorf("foreign LTS endpoint: %s", r.URL)
		}
		calls++
		switch r.Method + " " + r.URL.Path {
		case "GET /v2/" + project + "/groups":
			list := `[{"log_group_name":"CTS","log_group_id":"group-a"}]`
			if mode == "duplicate-group" {
				list = `[{"log_group_name":"CTS","log_group_id":"group-a"},{"log_group_name":"CTS","log_group_id":"group-b"}]`
			}
			return providerTestHTTPResponse(r, `{"log_groups":`+list+`}`), nil
		case "GET /v2/" + project + "/groups/group-a/streams":
			if mode == "no-stream" {
				return providerTestHTTPResponse(r, `{"log_streams":[{"log_stream_name":"unrelated","log_stream_id":"stream-b"}]}`), nil
			}
			return providerTestHTTPResponse(r, `{"log_streams":[{"log_stream_name":"system","log_stream_id":"stream-a"}]}`), nil
		case "POST /v2/" + project + "/lts/keyword-count":
			var body map[string]any
			if json.NewDecoder(r.Body).Decode(&body) != nil || body["key_word"] != "createServer" || body["group_id"] != "group-a" || body["stream_id"] != "stream-a" || body["start_time"] != "1796169600000" || body["end_time"] != "1796255999999" {
				return nil, fmt.Errorf("unexpected LTS histogram body: %+v", body)
			}
			if mode == "denied" {
				res := providerTestHTTPResponse(r, `{"error_code":"LTS.0403","error_msg":"private-value"}`)
				res.StatusCode = http.StatusForbidden
				return res, nil
			}
			switch mode {
			case "incomplete":
				return providerTestHTTPResponse(r, `{"count":3,"isQueryComplete":false}`), nil
			case "empty":
				return providerTestHTTPResponse(r, `{"count":0,"isQueryComplete":true}`), nil
			default:
				return providerTestHTTPResponse(r, `{"count":8,"isQueryComplete":true}`), nil
			}
		}
		return nil, fmt.Errorf("unexpected LTS URL: %s", r.URL)
	})
	adapter := *a
	adapter.profile.Services = []string{"cts", "lts"}
	req := provider.NativeRequest{Operation: huaweiCTSLTSOperation, Region: region, Params: map[string]any{"tracker_id": "track-a", "project_id": project, "utc_day": "2026-12-02", "keyword": "createServer"}}
	for _, tc := range []struct {
		mode, state, code string
		calls, budget     int
		count             any
	}{
		{"matches", "collected", "", 3, 4, int64(8)}, {"empty", "collected", "", 3, 4, int64(0)}, {"incomplete", "unavailable", "incomplete_provider_result", 3, 4, int64(3)},
		{"denied", "permission_denied", "permission_denied", 3, 4, nil}, {"disabled", "not_applicable", "", 0, 4, nil},
		{"duplicate-group", "unavailable", "invalid_provider_response", 1, 4, nil}, {"no-stream", "unavailable", "invalid_provider_response", 2, 4, nil}, {"budget", "unavailable", "query_budget_exceeded", 0, 2, nil},
	} {
		mode, calls, req.RequestBudget = tc.mode, 0, tc.budget
		page, err := adapter.NativeRead(context.Background(), req)
		if err != nil || len(page.Rows) != 1 || calls != tc.calls || (tc.code == "") != (page.Incomplete == nil) || tc.code != "" && page.Incomplete.Code != tc.code {
			t.Fatalf("LTS %s: %+v %v, reads %d", mode, page, err, calls)
		}
		at := page.Rows[0]["attributes"].(map[string]any)
		posture, state := at["posture"].(map[string]any), at["evidence"].(map[string]any)
		if state["delivery_status"] != "not_collected" || state["lts_stream_activity"] != tc.state || posture["lts_matches_observed"] != tc.count {
			t.Fatalf("LTS %s count/attribution: %+v", mode, at)
		}
	}
}

func testCloudAuditKafka(t *testing.T, a *tencentAdapter, account, region string) {
	const instance, topic, id = "ckafka-audit", "audit", "inter-topic-123"
	before := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = before })
	mode := ""
	kafka, metrics := 0, 0
	http.DefaultTransport = providerTestRoundTripper(func(r *http.Request) (*http.Response, error) {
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
			return providerTestHTTPResponse(r, fmt.Sprintf(`{"Response":{"Name":"track","Storage":{"StorageType":"ckafka","StorageName":"%s/%s","StorageRegion":%q,"StorageAccountId":%q}}}`, instance, topic, region, account)), nil
		case "ckafka.tencentcloudapi.com/DescribeTopic":
			kafka++
			if input["SearchWord"] != topic || input["InstanceId"] != instance || input["Limit"] != float64(50) {
				return nil, fmt.Errorf("unscoped Kafka list")
			}
			name := topic + "-unrelated"
			if input["Offset"] == float64(1) && mode != "inexact" {
				name = topic
			}
			return providerTestHTTPResponse(r, fmt.Sprintf(`{"Response":{"Result":{"TotalCount":2,"TopicList":[{"TopicName":%q,"TopicId":%q}]}}}`, name, id)), nil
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
			return providerTestHTTPResponse(r, fmt.Sprintf(`{"Response":{"MetricName":"CtopicProCount","Period":3600,"DataPoints":[{"Dimensions":[{"Name":"instanceId","Value":%q},{"Name":"topicId","Value":%q}],"Timestamps":[1796169600],"Values":[%s]}]}}`, instance, metricID, value)), nil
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
