package alibaba

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func TestAlibabaMetricPointsKeepIntegersAndReportInvalidReadings(t *testing.T) {
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_ID", "test")
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "test")
	start := time.Unix(1760000000, 0)
	end := start.Add(time.Hour)
	old := http.DefaultClient.Transport
	t.Cleanup(func() { http.DefaultClient.Transport = old })
	http.DefaultClient.Transport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Query().Get("Action") == "DescribeEndpoints" {
			return shared.ProviderTestHTTPResponse(r, `{"Success":true,"Endpoints":{"Endpoint":[{"Endpoint":"metrics.example.invalid"}]}}`), nil
		}
		response, _ := json.Marshal(map[string]any{"Success": true, "Datapoints": `[{"timestamp":1760000000000,"Average":null,"Sum":9007199254740993},{"timestamp":1760000300000,"Average":"NaN"},{"Value":3}]`})
		return shared.ProviderTestHTTPResponse(r, string(response)), nil
	})
	a := newAlibabaAdapter("test", config.Profile{Credential: config.Credential{Source: "env"}, Scopes: config.Scopes{Accounts: []string{"123"}}, Regions: []string{"cn-shanghai"}})
	p, err := a.queryMetrics(t.Context(), provider.QueryRequest{Region: "cn-shanghai", Metrics: []string{"acs_ecs_dashboard::NetworkIn"}, Start: &start, End: &end})
	data, marshalErr := json.Marshal(p.Rows)
	if err != nil || marshalErr != nil || p.Incomplete == nil || len(p.Rows) != 1 || p.Rows[0]["value"] != json.Number("9007199254740993") {
		t.Fatalf("rows=%s, incomplete=%v, error=%v, marshal error=%v", data, p.Incomplete, err, marshalErr)
	}
}

func TestAlibabaMetricUnitExactIdentity(t *testing.T) {
	for _, tt := range []struct{ namespace, metric, want string }{
		{"acs_ecs_dashboard", "CPUUtilization", "%"},
		{"acs_rds_dashboard", "CPUUtilization", ""},
		{"acs_ecs_dashboard", "cpuutilization", ""},
		{"acs_ecs_dashboard", "CPUUtilizationExtra", ""},
		{"acs_ecs_dashboard", "NetworkOut", ""},
		{"", "", ""},
	} {
		if got := alibabaMetricUnit(tt.namespace, tt.metric); got != tt.want {
			t.Errorf("unit(%q, %q) = %q, want %q", tt.namespace, tt.metric, got, tt.want)
		}
	}
}
