package azure

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func TestAzureCostsNoContentIsAnEmptyPage(t *testing.T) {
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		response := shared.ProviderTestHTTPResponse(r, "")
		response.StatusCode = http.StatusNoContent
		return response, nil
	})
	start := shared.StableObservedTime
	end := start.Add(24 * time.Hour)
	page, err := azureTestSubscription().queryCosts(t.Context(), provider.QueryRequest{Start: &start, End: &end})
	if err != nil || len(page.Rows) != 0 || page.Requests != 1 || page.Incomplete != nil || page.NextToken != "" {
		t.Fatalf("empty Azure bill: %+v, %v", page, err)
	}
}

func TestAzureCostCurrencyIsResponseColumn(t *testing.T) {
	// The live subscription rejects Currency as a grouping dimension (HTTP 400).
	raw, _ := json.Marshal(azureCostQueryBody(time.Date(2026, 10, 9, 0, 0, 0, 0, time.UTC), time.Date(2026, 10, 10, 0, 0, 0, 0, time.UTC)))
	if strings.Contains(string(raw), `"Currency"`) || !strings.Contains(string(raw), `"ServiceName"`) {
		t.Fatalf("unsupported grouping: %s", raw)
	}
	page, err := decodeAzureCostPage(strings.NewReader(`{"properties":{"columns":[{"name":"Currency"},{"name":"ServiceName"},{"name":"UsageDate"},{"name":"Cost"}],"rows":[["USD","Storage",20261009,9007199254740993.125]]}}`), "sub", "profile")
	if err != nil || len(page.Rows) != 1 {
		t.Fatalf("decode: %+v %v", page, err)
	}
	row := page.Rows[0]
	rawAmount, err := json.Marshal(row["amount"])
	if err != nil || row["currency"] != "USD" || string(rawAmount) != "9007199254740993.125" || row["date"] != "2026-10-09" {
		t.Fatalf("cost column mapping: %#v", row)
	}
	for _, fields := range []string{`null,20261009,5`, `"USD",null,5`, `"USD",20260231,5`} {
		_, err = decodeAzureCostPage(strings.NewReader(`{"properties":{"columns":[{"name":"Currency"},{"name":"UsageDate"},{"name":"Cost"}],"rows":[[`+fields+`]]}}`), "sub", "profile")
		if !shared.HasProviderErrorCode(err, "invalid_provider_response") {
			t.Errorf("accepted invalid daily cost [%s]: %v", fields, err)
		}
	}
	if _, err := decodeAzureCostPage(strings.NewReader(`{"properties":{}}`), "sub", "profile"); !shared.HasProviderErrorCode(err, "invalid_provider_response") {
		t.Errorf("treated missing cost rows as an empty bill: %v", err)
	}
}
