package azure

import (
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func azureTestSubscription() *azureAdapter {
	a := newAzureAdapter("az", config.Profile{Scopes: config.Scopes{Subscriptions: []string{"sub-a"}}})
	key := azureCredCacheKey{factoryPtr: reflect.ValueOf(newAzureClientSecretCredential).Pointer()}
	_, _ = a.credCache.GetOrLoad(key, func() (azcore.TokenCredential, error) { return r2StaticTokenCred{}, nil })
	return a
}

func TestAzureMetricRequestBudgetAndEmbeddedErrors(t *testing.T) {
	a := azureTestSubscription()
	const id = "/subscriptions/sub-a/resourceGroups/rg/providers/Microsoft.Network/loadBalancers/lb"
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	var calls int
	var failMetrics bool
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method == "POST" {
			return shared.ProviderTestHTTPResponse(r, `{"data":[{"id":"`+id+`","location":"eastus","subscriptionId":"sub-a"}]}`), nil
		}
		if failMetrics {
			resp := shared.ProviderTestHTTPResponse(r, "{}")
			resp.StatusCode = http.StatusServiceUnavailable
			return resp, nil
		}
		return shared.ProviderTestHTTPResponse(r, `{"value":[{"errorCode":"InvalidSamplingType","timeseries":[]}]}`), nil
	})
	start := shared.StableObservedTime
	end := start.Add(time.Hour)
	req := provider.QueryRequest{Source: model.SourceMetrics, Region: "eastus", Metrics: []string{"Microsoft.Network/loadBalancers::ByteCount?resource_id=" + id}, Start: &start, End: &end, RequestBudget: 1}
	if _, err := a.Query(t.Context(), req); !shared.HasProviderErrorCode(err, "query_budget_exceeded") || calls != 0 {
		t.Errorf("budget of one permitted %d requests, err %v", calls, err)
	}
	req.RequestBudget, calls = 2, 0
	page, err := a.Query(t.Context(), req)
	if !shared.HasProviderErrorCode(err, "azure_api_error") || page.Requests != 2 || calls != 2 {
		t.Errorf("embedded metric error: calls=%d page=%+v err=%v", calls, page, err)
	}
	failMetrics, calls = true, 0
	page, err = a.Query(t.Context(), req)
	if err == nil || page.Requests != 2 || calls != 2 {
		t.Errorf("failed metric request: calls=%d page=%+v err=%v", calls, page, err)
	}
}

func TestAzureResourceMetricsScopeBoundary(t *testing.T) {
	id := "/subscriptions/sub-a/resourceGroups/rg/providers/Microsoft.Network/loadBalancers/lb"
	if path, err := azureMetricResourcePath("sub-a", "Microsoft.Network/loadBalancers", id); err != nil || path != id {
		t.Fatalf("path=%q err=%v", path, err)
	}
	for _, bad := range []string{
		"https://evil.example" + id,
		"/subscriptions/sub-b/resourceGroups/rg/providers/Microsoft.Network/loadBalancers/lb",
		id + "?query=x", id + "%2f..", id + "/../name",
		"/subscriptions/sub-a/resourceGroups/../providers/Microsoft.Network/loadBalancers/lb",
	} {
		if _, err := azureMetricResourcePath("sub-a", "Microsoft.Network/loadBalancers", bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := azureMetricResourcePath("sub-a", "Microsoft.Compute/virtualMachines", id); err == nil {
		t.Fatal("accepted wrong namespace")
	}
}
