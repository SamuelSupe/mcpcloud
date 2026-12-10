package azure

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"strings"
	"testing"
)

func testAzureEventHub(t *testing.T, a *azureAdapter, sub, diagnostic string) {
	namespace := "/subscriptions/" + sub + "/resourceGroups/audit/providers/Microsoft.EventHub/namespaces/audit-stream"
	hub := namespace + "/eventhubs/activity"
	rule := namespace + "/authorizationRules/export"
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	var mode string
	metricReads := 0
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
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
			return shared.ProviderTestHTTPResponse(r, string(b)), nil
		case namespace:
			location := "eastasia"
			if mode == "foreign-region" {
				location = "westus"
			}
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"id":%q,"location":%q}`, namespace, location)), nil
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
				res := shared.ProviderTestHTTPResponse(r, "")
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
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"interval":"PT1H","value":[{"id":%q,"name":{"value":"IncomingMessages"},"unit":"Count","errorCode":"Success","timeseries":[{"metadatavalues":[{"name":{"value":"EntityName"},"value":%q}],"data":[%s]}]}]}`, namespace+"/providers/Microsoft.Insights/metrics/IncomingMessages", entity, point)), nil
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
	if _, err := adapter.NativeRead(context.Background(), req); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("foreign namespace accepted: %v", err)
	}
}
