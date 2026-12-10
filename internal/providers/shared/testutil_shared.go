package shared

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

func EnvCredentialProfile(env map[string]string) config.Profile {
	return config.Profile{Credential: config.Credential{Source: "env", Env: env}}
}

type ProviderTestRoundTripper func(*http.Request) (*http.Response, error)

func (f ProviderTestRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

var StableObservedTime = MustParseProviderTestTime("2026-01-02T03:04:05Z")

func MustParseProviderTestTime(value string) (resultTime time.Time) {
	resultTime, err := time.Parse(time.RFC3339, value)
	if err != nil {
		panic(err)
	}
	return resultTime
}

func AsProviderError(err error, target **provider.Error) bool {
	if err == nil {
		return false
	}
	value, ok := err.(*provider.Error)
	if ok {
		*target = value
	}
	return ok
}

func HasProviderErrorCode(err error, code string) bool {
	var providerErr *provider.Error
	return AsProviderError(err, &providerErr) && providerErr.Code == code
}

type TestFataler interface {
	Helper()
	Fatalf(format string, args ...any)
}

type TestReporter interface {
	TestFataler
	Errorf(format string, args ...any)
}

func RequireDeepProviderError(t TestFataler, err error, operation, code string) {
	t.Helper()
	var providerErr *provider.Error
	if !AsProviderError(err, &providerErr) || providerErr.Code != code || providerErr.Operation != operation {
		t.Fatalf("error = %#v, want provider error code=%q operation=%q", err, code, operation)
	}
}

func ProviderTestHTTPResponse(request *http.Request, body string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    request,
	}
}

func CheckAuditArchiveResult(t TestFataler, page provider.Page, err error, state, errorCode string, count any) {
	t.Helper()
	if err != nil || len(page.Rows) != 1 || (errorCode == "") != (page.Incomplete == nil) ||
		page.Incomplete != nil && page.Incomplete.Code != errorCode {
		t.Fatalf("unexpected audit archive result: %+v %v", page, err)
	}
	attrs := page.Rows[0]["attributes"].(map[string]any)
	posture := attrs["posture"].(map[string]any)
	evidence := attrs["evidence"].(map[string]any)
	if evidence["delivery_status"] != state || posture["archive_objects_observed"] != count || page.NextToken != "" {
		t.Fatalf("unexpected archive evidence: %+v", attrs)
	}
	encoded, _ := json.Marshal(page.Rows)
	for _, raw := range []string{"PT1H.json", "trace_CloudTrace", "file.json.gz", "private provider response"} {
		if strings.Contains(string(encoded), raw) {
			t.Fatalf("archive output leaked object names or provider response: %s", encoded)
		}
	}
}

func IAMTestAttrs(t TestFataler, page provider.Page, err error) map[string]any {
	t.Helper()
	if err != nil || len(page.Rows) != 1 {
		t.Fatalf("unexpected IAM read: %+v %v", page, err)
	}
	encoded, _ := json.Marshal(page.Rows)
	if strings.Contains(string(encoded), "private-") {
		t.Fatalf("unfiltered IAM response: %s", encoded)
	}
	attrs := page.Rows[0]["attributes"].(map[string]any)
	if attrs["evidence"].(map[string]any)["effective_access"] != "not_collected" {
		t.Fatalf("unexpected effective permission evidence: %+v", attrs)
	}
	return attrs
}

func AssertOperationRejectsParams(t TestReporter, operation provider.Operation, names ...string) {
	t.Helper()
	for _, name := range names {
		if err := operation.ValidateParams(map[string]any{name: "value"}); err == nil {
			t.Errorf("%s accepted unsupported parameter %q", operation.Name, name)
		}
	}
}

func OperationNames(operations []provider.Operation) []string {
	names := make([]string, 0, len(operations))
	for _, operation := range operations {
		names = append(names, operation.Name)
	}
	return names
}

func AssertNativeProductNames(t TestReporter, adapter provider.Adapter, operations []provider.Operation) {
	t.Helper()
	seen := map[string]bool{}
	for _, operation := range operations {
		if _, ok := NativeProductFor(adapter.Provider(), operation.Name); !ok {
			continue
		}
		if seen[operation.Name] {
			t.Fatalf("%s has duplicate product operation %q", adapter.Provider(), operation.Name)
		}
		seen[operation.Name] = true
	}
	if len(seen) != len(NativeProductCatalog) {
		t.Fatalf("%s product operation count = %d, want %d", adapter.Provider(), len(seen), len(NativeProductCatalog))
	}
	for _, spec := range NativeProductCatalog {
		name := NativeProductOperationName(adapter.Provider(), spec)
		if !seen[name] {
			t.Errorf("%s missing product operation %q", adapter.Provider(), name)
		}
	}
}

func DetailParameterValue(name string) string {
	switch name {
	case "project_id":
		return "project-a"
	case "zone":
		return "us-east1-a"
	case "subscription_id":
		return "sub-a"
	case "resource_group":
		return "rg-a"
	case "server_id":
		return "server-a"
	case "instance":
		return "web-1"
	default:
		return "i-1"
	}
}

func DeepParameterValue(name string) string {
	switch name {
	case "db_instance_identifier", "db_instance_id", "instance", "instance_id":
		return "db-1"
	case "project_id":
		return "project-a"
	case "location":
		return "us-east1"
	case "cluster", "cluster_id", "name":
		return "cluster-a"
	case "subscription_id":
		return "sub-a"
	case "resource_group":
		return "rg-a"
	default:
		return "value"
	}
}

func CloneStringAny(values map[string]any) map[string]any {
	clone := make(map[string]any, len(values))
	for key, value := range values {
		clone[key] = value
	}
	return clone
}

func CapabilityForSource(capabilities []provider.Capability, source model.Source) provider.Capability {
	for _, capability := range capabilities {
		if capability.Source == source {
			return capability
		}
	}
	return provider.Capability{}
}

func AssertDetailRowSafe(t TestReporter, row map[string]any, providerName, scopeKey, scopeValue string) {
	t.Helper()
	encoded, err := json.Marshal(row)
	if err != nil {
		t.Fatalf("marshal %s detail row: %v", providerName, err)
	}
	lower := strings.ToLower(string(encoded))
	for _, forbidden := range []string{"userdata", "customdata", "metadata", "admin", "password", "console", "vnc", "arbitrary"} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("%s detail row contains forbidden payload key %q: %s", providerName, forbidden, encoded)
		}
	}
	scope, ok := row["scope"].(map[string]any)
	if !ok || scope[scopeKey] != scopeValue {
		t.Errorf("%s detail scope = %#v, want %s=%q", providerName, row["scope"], scopeKey, scopeValue)
	}
}

func AssertDeepDetailRowSafe(t TestReporter, row map[string]any, providerName, scopeKey, scopeValue string) {
	t.Helper()
	encoded, err := json.Marshal(row)
	if err != nil {
		t.Fatalf("marshal %s deep detail row: %v", providerName, err)
	}
	var decoded any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal %s deep detail row: %v", providerName, err)
	}
	forbidden := map[string]bool{
		"password": true, "connectionstring": true, "endpoint": true, "kubeconfig": true,
		"certificate": true, "token": true, "secret": true, "userdata": true, "customdata": true, "metadata": true,
		"owner": true, "kmsmasterkeyid": true,
	}
	var walk func(any)
	walk = func(value any) {
		switch item := value.(type) {
		case map[string]any:
			for key, nested := range item {
				normalized := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(key))
				if forbidden[normalized] {
					t.Errorf("%s deep detail row contains forbidden payload key %q: %s", providerName, key, encoded)
				}
				walk(nested)
			}
		case []any:
			for _, nested := range item {
				walk(nested)
			}
		}
	}
	walk(decoded)
	scope, ok := row["scope"].(map[string]any)
	if !ok || scope[scopeKey] != scopeValue {
		t.Errorf("%s deep detail scope = %#v, want %s=%q", providerName, row["scope"], scopeKey, scopeValue)
	}
}

func RequireOperation(t TestFataler, operations []provider.Operation, name string) provider.Operation {
	t.Helper()
	for _, operation := range operations {
		if operation.Name == name {
			return operation
		}
	}
	t.Fatalf("operation %q not found in %+v", name, OperationNames(operations))
	return provider.Operation{}
}
