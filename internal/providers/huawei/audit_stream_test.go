package huawei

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

func testCTSLTS(t *testing.T, a *huaweiAdapter, project, region string) {
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	mode := ""
	calls := 0
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if !strings.Contains(r.Header.Get("Authorization"), "Access=fixture") {
			return nil, fmt.Errorf("unsigned CTS/LTS request")
		}
		if r.URL.Host == "cts."+region+".myhuaweicloud.com" && r.Method == "GET" && r.URL.Path == "/v3/"+project+"/trackers" {
			enabled := mode != "disabled"
			return shared.ProviderTestHTTPResponse(r, fmt.Sprintf(`{"trackers":[{"id":"track-a","project_id":"project-a","tracker_name":"system","lts":{"is_lts_enabled":%t,"log_group_name":"CTS","log_topic_name":"system"}}]}`, enabled)), nil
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
			return shared.ProviderTestHTTPResponse(r, `{"log_groups":`+list+`}`), nil
		case "GET /v2/" + project + "/groups/group-a/streams":
			if mode == "no-stream" {
				return shared.ProviderTestHTTPResponse(r, `{"log_streams":[{"log_stream_name":"unrelated","log_stream_id":"stream-b"}]}`), nil
			}
			return shared.ProviderTestHTTPResponse(r, `{"log_streams":[{"log_stream_name":"system","log_stream_id":"stream-a"}]}`), nil
		case "POST /v2/" + project + "/lts/keyword-count":
			var body map[string]any
			if json.NewDecoder(r.Body).Decode(&body) != nil || body["key_word"] != "createServer" || body["group_id"] != "group-a" || body["stream_id"] != "stream-a" || body["start_time"] != "1796169600000" || body["end_time"] != "1796255999999" {
				return nil, fmt.Errorf("unexpected LTS histogram body: %+v", body)
			}
			if mode == "denied" {
				res := shared.ProviderTestHTTPResponse(r, `{"error_code":"LTS.0403","error_msg":"private-value"}`)
				res.StatusCode = http.StatusForbidden
				return res, nil
			}
			switch mode {
			case "incomplete":
				return shared.ProviderTestHTTPResponse(r, `{"count":3,"isQueryComplete":false}`), nil
			case "empty":
				return shared.ProviderTestHTTPResponse(r, `{"count":0,"isQueryComplete":true}`), nil
			default:
				return shared.ProviderTestHTTPResponse(r, `{"count":8,"isQueryComplete":true}`), nil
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
