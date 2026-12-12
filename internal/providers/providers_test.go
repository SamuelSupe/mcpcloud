//go:build !no_aws && !no_gcp && !no_azure && !no_alibaba && !no_huawei && !no_tencent && !no_volcengine

package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestCommonResourceNormalizationKeepsStableFieldsAndClassifiesKinds(t *testing.T) {
	row := shared.BaseRow(model.ProviderAWS, "aws-prod", "arn:aws:ec2:region:account:instance/i-1", "web-1", "ec2", "AWS::EC2::Instance", "ap-southeast-1", "123456789012", shared.StableObservedTime)
	if row["provider"] != "aws" || row["profile"] != "aws-prod" || row["domain"] != "compute" || row["kind"] != "instance" {
		t.Fatalf("baseRow() = %#v, want canonical compute instance fields", row)
	}
	scope, ok := row["scope"].(map[string]any)
	if !ok || scope["account_id"] != "123456789012" {
		t.Fatalf("baseRow() scope = %#v, want account id", row["scope"])
	}
	if row["native"].(map[string]any)["resource_type"] != "AWS::EC2::Instance" {
		t.Fatalf("baseRow() native = %#v, want stable resource type", row["native"])
	}
}

func TestInventoryKindsIncludeProviderSpecificResources(t *testing.T) {
	for _, tc := range []struct {
		cloud  model.Provider
		source model.Source
		kind   string
	}{
		{model.ProviderAWS, model.SourceResources, "network_interface"},
		{model.ProviderAWS, model.SourceResources, "nat_gateway"},
		{model.ProviderAWS, model.SourceResources, "group"},
		{model.ProviderAWS, model.SourceIAM, "group"},
		{model.ProviderAzure, model.SourceResources, "container"},
		{model.ProviderTencent, model.SourceResources, "nat_gateway"},
	} {
		if !slices.Contains(provider.CoreKinds, tc.kind) {
			t.Errorf("schema does not accept %s", tc.kind)
		}
		for _, capabilities := range [][]provider.Capability{provider.BaselineCapabilities(), shared.Capabilities(tc.cloud, "list", "", "", config.Profile{})} {
			found := slices.ContainsFunc(capabilities, func(c provider.Capability) bool {
				return c.Provider == tc.cloud && c.Source == tc.source && slices.Contains(c.Kinds, tc.kind)
			})
			if !found {
				t.Errorf("%s capabilities for %s omit %s", tc.source, tc.cloud, tc.kind)
			}
		}
	}
}

func TestNativeInventoryPassesRegionToGlobalSearch(t *testing.T) {
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_ID", "test-id")
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "test-secret")
	t.Setenv("TENCENTCLOUD_SECRET_ID", "test-id")
	t.Setenv("TENCENTCLOUD_SECRET_KEY", "test-key")
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	for _, tc := range []struct {
		cloud         model.Provider
		region, other string
	}{
		{model.ProviderAlibaba, "cn-shanghai", "cn-hangzhou"},
		{model.ProviderTencent, "ap-shanghai", "ap-guangzhou"},
	} {
		p := config.Profile{Provider: tc.cloud, Credential: config.Credential{Source: "env"}, Regions: []string{tc.other, tc.region}}
		a, err := provider.NewAdapter("test", p)
		if err != nil {
			t.Fatal(err)
		}
		var region string
		var calls int
		http.DefaultTransport = shared.ProviderTestRoundTripper(func(r *http.Request) (*http.Response, error) {
			calls++
			if tc.cloud == model.ProviderAlibaba {
				if r.FormValue("Filter.1.Key") == "RegionId" {
					region = r.FormValue("Filter.1.Value.1")
				}
				return shared.ProviderTestHTTPResponse(r, `{"Resources":[],"NextToken":"next"}`), nil
			}
			var body struct {
				Filters []struct {
					Key    string
					Values []string
				}
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				return nil, err
			}
			if len(body.Filters) == 1 && body.Filters[0].Key == "RegionCode" && len(body.Filters[0].Values) == 1 {
				region = body.Filters[0].Values[0]
			}
			return shared.ProviderTestHTTPResponse(r, `{"Response":{"Resources":[],"NextToken":"next"}}`), nil
		})
		req := provider.NativeRequest{Region: tc.region, Operation: string(tc.cloud) + ".compute.list_instances"}
		page, err := a.NativeRead(t.Context(), req)
		if err != nil || page.NextToken != "next" || region != tc.region {
			t.Errorf("%s region=%q next=%q, err=%v", tc.cloud, region, page.NextToken, err)
		}
		req.Params = map[string]any{"region": tc.other}
		if _, err := a.NativeRead(t.Context(), req); !shared.HasProviderErrorCode(err, "invalid_parameter") || calls != 1 {
			t.Errorf("%s conflicting regions: calls=%d err=%v", tc.cloud, calls, err)
		}
	}
}

func TestCommonResourceNormalizationClassifiesBlockStorageBeforeGenericStorage(t *testing.T) {
	volume := shared.BaseRow(model.ProviderVolcengine, "volcengine-prod", "vol-1", "data", "storageebs", "Volcengine::StorageEBS::Volume", "cn-shanghai", "2118159236", shared.StableObservedTime)
	if volume["domain"] != "compute" || volume["kind"] != "disk" {
		t.Fatalf("EBS volume classification = (%v, %v), want (compute, disk)", volume["domain"], volume["kind"])
	}

	bucket := shared.BaseRow(model.ProviderVolcengine, "volcengine-prod", "bucket-1", "objects", "tos", "Volcengine::TOS::Bucket", "cn-shanghai", "2118159236", shared.StableObservedTime)
	if bucket["domain"] != "storage" || bucket["kind"] != "bucket" {
		t.Fatalf("TOS bucket classification = (%v, %v), want (storage, bucket)", bucket["domain"], bucket["kind"])
	}
}

func TestVolcengineResourceNormalizationRejectsLookalikeTypes(t *testing.T) {
	tests := []struct {
		name       string
		service    string
		nativeType string
		domain     string
		kind       string
	}{
		{name: "ecs instance", service: "ecs", nativeType: "Volcengine::ECS::Instance", domain: "compute", kind: "instance"},
		{name: "ecs invocation", service: "ecs", nativeType: "Volcengine::ECS::Invocation", domain: "other", kind: "resource"},
		{name: "file nas instance", service: "FileNAS", nativeType: "Volcengine::FileNAS::Instance", domain: "other", kind: "resource"},
		{name: "ebs volume", service: "storage_ebs", nativeType: "Volcengine::StorageEBS::Volume", domain: "compute", kind: "disk"},
		{name: "ebs snapshot policy", service: "storage_ebs", nativeType: "Volcengine::StorageEBS::SnapshotPolicy", domain: "other", kind: "resource"},
		{name: "short ebs snapshot", service: "storage_ebs", nativeType: "snapshot", domain: "other", kind: "resource"},
		{name: "tos bucket", service: "tos", nativeType: "Volcengine::TOS::Bucket", domain: "storage", kind: "bucket"},
		{name: "autoscaling hook", service: "auto_scaling", nativeType: "Volcengine::AutoScaling::ScalingLifecycleHook", domain: "other", kind: "resource"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			row := shared.BaseRow(model.ProviderVolcengine, "volcengine-prod", "id", "name", tt.service, tt.nativeType, "cn-shanghai", "2118159236", shared.StableObservedTime)
			if row["domain"] != tt.domain || row["kind"] != tt.kind {
				t.Fatalf("classification = (%v, %v), want (%s, %s)", row["domain"], row["kind"], tt.domain, tt.kind)
			}
		})
	}
}

func TestMetricSelectorRejectsMalformedAndOversizedInput(t *testing.T) {
	dimensions := make([]string, 17)
	for i := range dimensions {
		dimensions[i] = "d" + string(rune('a'+i)) + "=value"
	}
	tests := []string{
		"",
		" metric",
		strings.Repeat("a", 257),
		"metric?name=value&name=other",
		"metric?bad%zz=value",
		"metric?=value",
		"metric?" + strings.Join(dimensions, "&"),
	}

	for _, raw := range tests {
		t.Run(raw, func(t *testing.T) {
			if _, err := shared.ParseMetricSelector(raw, 1, 1); err == nil {
				t.Fatalf("parseMetricSelector(%q) succeeded, want rejection", raw)
			}
		})
	}
}

func TestNativeSelectorsRejectUnsafeIdentifiersAndLiterals(t *testing.T) {
	if got, err := shared.NativeIdentifier(map[string]any{"service": "compute.instances"}, "service"); err != nil || got != "compute.instances" {
		t.Fatalf("nativeIdentifier(valid) = %q, %v; want compute.instances", got, err)
	}
	for _, value := range []string{
		"service name",
		"service\nname",
		"service' OR '1'='1",
		strings.Repeat("x", 257),
	} {
		if _, err := shared.NativeIdentifier(map[string]any{"service": value}, "service"); err == nil {
			t.Errorf("nativeIdentifier(%q) accepted an unsafe selector", value)
		}
	}
	if _, err := shared.NativeIdentifier(map[string]any{"service": 42}, "service"); err == nil {
		t.Fatal("nativeIdentifier() accepted a non-string selector")
	}
	if _, err := shared.NativeLiteral(map[string]any{"name": strings.Repeat("x", 1025)}, "name"); err == nil {
		t.Fatal("nativeLiteral() accepted an oversized literal")
	}
	if _, err := shared.NativeLiteral(map[string]any{"name": "vm\r\nnext"}, "name"); err == nil {
		t.Fatal("nativeLiteral() accepted a control-character literal")
	}
}

func TestMetricAndCostRowsUseProviderScopeIdentifiers(t *testing.T) {
	tests := []struct {
		name         string
		provider     model.Provider
		metricScope  string
		costScope    string
		metricKey    string
		costKey      string
		metricForbid string
		costForbid   string
	}{
		{name: "gcp project", provider: model.ProviderGCP, metricScope: "project-a", costScope: "project-a", metricKey: "project_id", costKey: "project_id", metricForbid: "account_id", costForbid: "account_id"},
		{name: "azure subscription", provider: model.ProviderAzure, metricScope: "sub-1", costScope: "sub-1", metricKey: "subscription_id", costKey: "subscription_id", metricForbid: "account_id", costForbid: "project_id"},
		{name: "huawei metric project and cost account", provider: model.ProviderHuawei, metricScope: "project-a", costScope: "account-a", metricKey: "project_id", costKey: "account_id", metricForbid: "account_id", costForbid: "project_id"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			metric := shared.MetricRow(tt.provider, "profile", "metric", "monitor", "resource-1", "region-1", tt.metricScope, shared.StableObservedTime, 1, "", nil)
			metricScope, ok := metric["scope"].(map[string]any)
			if !ok {
				t.Fatalf("metricRow() scope = %#v, want map", metric["scope"])
			}
			if got := metricScope[tt.metricKey]; got != tt.metricScope {
				t.Fatalf("metricRow() scope[%q] = %#v, want %q", tt.metricKey, got, tt.metricScope)
			}
			if _, ok := metricScope[tt.metricForbid]; ok {
				t.Fatalf("metricRow() populated forbidden scope key %q: %#v", tt.metricForbid, metricScope)
			}

			cost, err := shared.CostRow(tt.provider, "profile", "cost-1", "2026-08-25", tt.costScope, "service", "region-1", "1", "USD")
			if err != nil {
				t.Fatal(err)
			}
			costScope, ok := cost["scope"].(map[string]any)
			if !ok {
				t.Fatalf("costRow() scope = %#v, want map", cost["scope"])
			}
			if got := costScope[tt.costKey]; got != tt.costScope {
				t.Fatalf("costRow() scope[%q] = %#v, want %q", tt.costKey, got, tt.costScope)
			}
			if _, ok := costScope[tt.costForbid]; ok {
				t.Fatalf("costRow() populated forbidden scope key %q: %#v", tt.costForbid, costScope)
			}
		})
	}
}

func TestNativeProductCatalogCoversAllProvidersAndCapabilityOperations(t *testing.T) {
	globalNames := map[string]bool{}
	for _, adapter := range nativeProductTestAdapters() {
		operations := adapter.Operations()
		shared.AssertNativeProductNames(t, adapter, operations)
		for _, operation := range operations {
			if _, ok := shared.NativeProductFor(adapter.Provider(), operation.Name); !ok {
				continue
			}
			if globalNames[operation.Name] {
				t.Fatalf("duplicate product operation name %q across providers", operation.Name)
			}
			globalNames[operation.Name] = true
		}

		capabilitiesBySource := map[model.Source]map[string]bool{}
		for _, capability := range adapter.Capabilities() {
			if capabilitiesBySource[capability.Source] == nil {
				capabilitiesBySource[capability.Source] = map[string]bool{}
			}
			for _, operation := range capability.Operations {
				capabilitiesBySource[capability.Source][operation] = true
			}
		}
		for _, spec := range shared.NativeProductCatalog {
			name := shared.NativeProductOperationName(adapter.Provider(), spec)
			if !capabilitiesBySource[spec.Source][name] {
				t.Errorf("%s capability source %s does not expose product operation %q", adapter.Provider(), spec.Source, name)
			}
		}
	}
	if want := len(model.Providers) * len(shared.NativeProductCatalog); len(globalNames) != want {
		t.Fatalf("unique native product operations = %d, want %d", len(globalNames), want)
	}
}

func TestNativeProductSchemasAreTypedAndClosed(t *testing.T) {
	forbidden := []string{"query", "url", "action", "view_arn", "resource_type", "service", "type"}
	for _, adapter := range nativeProductTestAdapters() {
		productOperations := make([]provider.Operation, 0, len(shared.NativeProductCatalog))
		for _, operation := range adapter.Operations() {
			if _, ok := shared.NativeProductFor(adapter.Provider(), operation.Name); !ok {
				continue
			}
			productOperations = append(productOperations, operation)
			for _, name := range forbidden {
				if _, ok := operation.Parameters[name]; ok {
					t.Errorf("%s operation %q exposes forbidden parameter %q", adapter.Provider(), operation.Name, name)
				}
			}
		}
		if len(productOperations) != len(shared.NativeProductCatalog) {
			t.Fatalf("%s product operations = %d, want %d", adapter.Provider(), len(productOperations), len(shared.NativeProductCatalog))
		}
		for _, operation := range productOperations {
			for _, name := range forbidden {
				if err := operation.ValidateParams(map[string]any{name: "blocked"}); err == nil {
					t.Errorf("%s schema accepted undeclared parameter %q", operation.Name, name)
				}
			}
		}
		for _, name := range forbidden {
			operation := productOperations[0]
			if _, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: operation.Name, Params: map[string]any{name: "blocked"}}); err == nil {
				t.Errorf("%s direct NativeRead accepted undeclared parameter %q", operation.Name, name)
			}
		}
	}
}

func TestNativeProductRowsFilterTargetKindsAndPreservePageStats(t *testing.T) {
	for _, spec := range shared.NativeProductCatalog {
		t.Run(spec.Suffix, func(t *testing.T) {
			allowedKind := spec.Kinds[0]
			rows := []map[string]any{{"domain": spec.Domain, "kind": allowedKind}}
			if len(spec.Kinds) > 1 {
				rows = append(rows, map[string]any{"domain": spec.Domain, "kind": spec.Kinds[1]})
			}
			rows = append(rows,
				map[string]any{"domain": "other", "kind": allowedKind},
				map[string]any{"domain": spec.Domain, "kind": "unrelated"},
			)
			page, err := shared.CompleteNativeProduct(provider.Page{Rows: rows, NextToken: "next-" + spec.Suffix, Scanned: 41, Requests: 3}, nil, spec, "test."+spec.Suffix)
			if err != nil {
				t.Fatalf("completeNativeProduct() error = %v", err)
			}
			wantRows := 1
			if len(spec.Kinds) > 1 {
				wantRows++
			}
			if len(page.Rows) != wantRows {
				t.Fatalf("filtered rows = %#v, want %d target-kind rows", page.Rows, wantRows)
			}
			for _, row := range page.Rows {
				if row["domain"] != spec.Domain || !shared.StringIn(spec.Kinds, row["kind"].(string)) {
					t.Fatalf("filtered row = %#v, contains a non-target domain/kind", row)
				}
			}
			if page.NextToken != "next-"+spec.Suffix || page.Scanned != 41 || page.Requests != 3 {
				t.Fatalf("page stats = %#v, want cursor and scan/request accounting preserved", page)
			}
		})
	}
}

func TestVolcengineNativeProductsRejectLookalikeIndexedResources(t *testing.T) {
	instanceSpec, ok := shared.NativeProductFor(model.ProviderVolcengine, "volcengine.compute.list_instances")
	if !ok {
		t.Fatal("Volcengine instance product is not registered")
	}
	instanceRows := []map[string]any{
		{"domain": "compute", "kind": "instance", "native": map[string]any{"resource_type": "Volcengine::ECS::Instance"}},
		{"domain": "compute", "kind": "instance", "native": map[string]any{"resource_type": "Volcengine::ECS::Invocation"}},
		{"domain": "compute", "kind": "instance", "native": map[string]any{"resource_type": "Volcengine::FileNAS::Instance"}},
	}
	page, err := shared.CompleteNativeProduct(provider.Page{Rows: instanceRows}, nil, instanceSpec, "volcengine.compute.list_instances")
	if err != nil || len(page.Rows) != 1 || page.Rows[0]["native"].(map[string]any)["resource_type"] != "Volcengine::ECS::Instance" {
		t.Fatalf("Volcengine instance product rows = %#v, err=%v, want only ECS instances", page.Rows, err)
	}

	diskSpec, ok := shared.NativeProductFor(model.ProviderVolcengine, "volcengine.compute.list_disks")
	if !ok {
		t.Fatal("Volcengine disk product is not registered")
	}
	diskRows := []map[string]any{
		{"domain": "compute", "kind": "disk", "native": map[string]any{"resource_type": "Volcengine::StorageEBS::Volume"}},
		{"domain": "compute", "kind": "disk", "native": map[string]any{"resource_type": "snapshot"}},
	}
	page, err = shared.CompleteNativeProduct(provider.Page{Rows: diskRows}, nil, diskSpec, "volcengine.compute.list_disks")
	if err != nil || len(page.Rows) != 1 || page.Rows[0]["native"].(map[string]any)["resource_type"] != "Volcengine::StorageEBS::Volume" {
		t.Fatalf("Volcengine disk product rows = %#v, err=%v, want only EBS volumes", page.Rows, err)
	}

	bucketSpec, ok := shared.NativeProductFor(model.ProviderVolcengine, "volcengine.storage.list_buckets")
	if !ok {
		t.Fatal("Volcengine bucket product is not registered")
	}
	bucketRows := []map[string]any{
		{"domain": "storage", "kind": "bucket", "native": map[string]any{"resource_type": "Volcengine::TOS::Bucket"}},
		{"domain": "storage", "kind": "bucket", "native": map[string]any{"resource_type": "Volcengine::AutoScaling::ScalingGroup"}},
		{"domain": "storage", "kind": "bucket", "native": map[string]any{"resource_type": "snapshot"}},
	}
	page, err = shared.CompleteNativeProduct(provider.Page{Rows: bucketRows}, nil, bucketSpec, "volcengine.storage.list_buckets")
	if err != nil || len(page.Rows) != 1 || page.Rows[0]["native"].(map[string]any)["resource_type"] != "Volcengine::TOS::Bucket" {
		t.Fatalf("Volcengine bucket product rows = %#v, err=%v, want only TOS buckets", page.Rows, err)
	}

	iamSpec, ok := shared.NativeProductFor(model.ProviderVolcengine, "volcengine.iam.list_resources")
	if !ok {
		t.Fatal("Volcengine IAM product is not registered")
	}
	iamRows := []map[string]any{
		{"domain": "iam", "kind": "user", "native": map[string]any{"resource_type": "Volcengine::IAM::User"}},
		{"domain": "iam", "kind": "role", "native": map[string]any{"resource_type": "Volcengine::IAM::Role"}},
		{"domain": "iam", "kind": "policy", "native": map[string]any{"resource_type": "Volcengine::IAM::Policy"}},
		{"domain": "iam", "kind": "role", "native": map[string]any{"resource_type": "Volcengine::IAM::Group"}},
		{"domain": "iam", "kind": "policy", "native": map[string]any{"resource_type": "Volcengine::StorageEBS::SnapshotPolicy"}},
	}
	page, err = shared.CompleteNativeProduct(provider.Page{Rows: iamRows}, nil, iamSpec, "volcengine.iam.list_resources")
	if err != nil || len(page.Rows) != 4 {
		t.Fatalf("Volcengine IAM product rows = %#v, err=%v, want only IAM resource types", page.Rows, err)
	}
	for _, row := range page.Rows {
		typeName := row["native"].(map[string]any)["resource_type"]
		if !strings.HasPrefix(typeName.(string), "Volcengine::IAM::") {
			t.Fatalf("Volcengine IAM product row = %#v, contains non-IAM resource type", row)
		}
	}
}

func TestInstanceDetailCatalogRegistersSevenOperationsAndResourceCapabilities(t *testing.T) {
	wantServices := map[model.Provider]string{
		model.ProviderAWS:        "ec2",
		model.ProviderGCP:        "compute",
		model.ProviderAzure:      "compute",
		model.ProviderAlibaba:    "ecs",
		model.ProviderHuawei:     "ecs",
		model.ProviderTencent:    "cvm",
		model.ProviderVolcengine: "ecs",
	}
	seen := map[string]bool{}
	for _, adapter := range nativeProductTestAdapters() {
		spec, ok := shared.InstanceDetailCatalog[adapter.Provider()]
		if !ok {
			t.Fatalf("instance detail catalog has no %s entry", adapter.Provider())
		}
		operation := shared.RequireOperation(t, adapter.Operations(), spec.Operation)
		if operation.Service != wantServices[adapter.Provider()] {
			t.Errorf("%s detail service = %q, want %q", operation.Name, operation.Service, wantServices[adapter.Provider()])
		}
		if seen[operation.Name] {
			t.Fatalf("duplicate instance detail operation %q", operation.Name)
		}
		seen[operation.Name] = true
		resourceCapability := shared.CapabilityForSource(adapter.Capabilities(), model.SourceResources)
		if !shared.StringIn(resourceCapability.Operations, operation.Name) {
			t.Errorf("%s resources capability does not expose detail operation", operation.Name)
		}
		params := map[string]any{}
		for _, required := range spec.Required {
			params[required] = shared.DetailParameterValue(required)
		}
		if err := shared.ValidateInstanceDetailRequest(spec, provider.NativeRequest{Params: params}); err != nil {
			t.Errorf("%s valid required parameters rejected: %v", operation.Name, err)
		}
		if err := operation.ValidateParams(map[string]any{"unknown": "blocked"}); err == nil {
			t.Errorf("%s schema accepted unknown parameter", operation.Name)
		}
		for _, forbidden := range []string{"query", "url", "action", "view_arn", "user_data", "metadata", "password", "console", "vnc"} {
			if err := operation.ValidateParams(map[string]any{forbidden: "blocked"}); err == nil {
				t.Errorf("%s schema accepted forbidden parameter %q", operation.Name, forbidden)
			}
		}
		for _, forbidden := range []string{"action", "url", "metadata", "user_data"} {
			if _, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: operation.Name, Params: map[string]any{forbidden: "blocked"}}); err == nil {
				t.Errorf("%s direct NativeRead accepted forbidden parameter %q", operation.Name, forbidden)
			}
		}
		if err := shared.ValidateInstanceDetailRequest(spec, provider.NativeRequest{Params: params, PageToken: "opaque"}); !shared.HasProviderErrorCode(err, "cursor_not_supported") {
			t.Errorf("%s cursor validation error = %#v, want cursor_not_supported", operation.Name, err)
		}
		missing := map[string]any{}
		for _, required := range spec.Required[1:] {
			missing[required] = shared.DetailParameterValue(required)
		}
		if err := shared.ValidateInstanceDetailRequest(spec, provider.NativeRequest{Params: missing}); !shared.HasProviderErrorCode(err, "missing_parameter") {
			t.Errorf("%s missing required parameter error = %#v, want missing_parameter", operation.Name, err)
		}
	}
	if len(seen) != len(model.Providers) {
		t.Fatalf("instance detail operations = %d, want %d", len(seen), len(model.Providers))
	}
}

func TestDeepDetailCatalogRegistersClosedOperationsAndCapabilities(t *testing.T) {
	seen := map[string]bool{}
	for _, adapter := range nativeProductTestAdapters() {
		specs := shared.DeepDetailCatalog[adapter.Provider()]
		want := 2
		if adapter.Provider() == model.ProviderAzure {
			want += len(shared.AzureNetworkTypes) + 5
		}
		if adapter.Provider() == model.ProviderGCP {
			want += len(shared.GcpNetworkTypes) + 8
		}
		if adapter.Provider() == model.ProviderAlibaba {
			want = 9
		}
		if adapter.Provider() == model.ProviderVolcengine {
			want = 4
		}
		if len(specs) != want {
			t.Fatalf("%s deep detail catalog entries = %d, want %d", adapter.Provider(), len(specs), want)
		}
		capability := shared.CapabilityForSource(adapter.Capabilities(), model.SourceResources)
		for _, spec := range specs {
			operation := shared.RequireOperation(t, adapter.Operations(), spec.Operation)
			if operation.Service != spec.Service || !shared.StringIn(capability.Operations, spec.Operation) {
				t.Fatalf("%s deep operation = %#v, want service %q and resources exposure", spec.Operation, operation, spec.Service)
			}
			if seen[spec.Operation] {
				t.Fatalf("duplicate deep detail operation %q", spec.Operation)
			}
			seen[spec.Operation] = true
			params := map[string]any{}
			for _, name := range spec.Required {
				params[name] = shared.DeepParameterValue(name)
			}
			if err := shared.ValidateDeepDetailRequest(spec, provider.NativeRequest{Params: params}); err != nil {
				t.Errorf("%s valid required parameters rejected: %v", spec.Operation, err)
			}
			for _, name := range spec.Required {
				missing := shared.CloneStringAny(params)
				delete(missing, name)
				if err := shared.ValidateDeepDetailRequest(spec, provider.NativeRequest{Params: missing}); !shared.HasProviderErrorCode(err, "missing_parameter") {
					t.Errorf("%s missing %s error = %#v, want missing_parameter", spec.Operation, name, err)
				}
			}
			cursorError := "cursor_not_supported"
			if spec.Domain == "live_pods" {
				cursorError = "invalid_cursor"
			}
			if err := shared.ValidateDeepDetailRequest(spec, provider.NativeRequest{Params: params, PageToken: "opaque"}); !shared.HasProviderErrorCode(err, cursorError) {
				t.Errorf("%s cursor error = %#v, want %s", spec.Operation, err, cursorError)
			}
			for _, forbidden := range []string{"query", "url", "action", "view_arn", "password", "connection_string", "endpoint", "kubeconfig", "certificate", "token", "secret", "user_data", "metadata"} {
				if _, ok := operation.Parameters[forbidden]; ok {
					t.Errorf("%s schema exposes forbidden parameter %q", spec.Operation, forbidden)
				}
				if err := operation.ValidateParams(map[string]any{forbidden: "blocked"}); err == nil {
					t.Errorf("%s schema accepted forbidden parameter %q", spec.Operation, forbidden)
				}
				if _, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: spec.Operation, Params: map[string]any{forbidden: "blocked"}}); err == nil {
					t.Errorf("%s direct NativeRead accepted forbidden parameter %q", spec.Operation, forbidden)
				}
			}
		}
	}
	want := len(model.Providers)*2 + 22 + len(shared.AzureNetworkTypes) + len(shared.GcpNetworkTypes)
	if len(seen) != want {
		t.Fatalf("deep detail operation count = %d, want %d", len(seen), want)
	}
}

func TestInstanceDetailScopesFailClosed(t *testing.T) {
	operation := "aws.ec2.describe_instance"
	for _, tt := range []struct {
		name       string
		requested  string
		configured []string
		code       string
	}{
		{name: "invalid requested region", requested: "not a region", configured: []string{"us-east-1"}, code: "invalid_region"},
		{name: "requested region outside allowlist", requested: "us-west-2", configured: []string{"us-east-1"}, code: "scope_not_allowed"},
		{name: "wildcard with no unique configured region", requested: "*", configured: []string{"*"}, code: "missing_region"},
		{name: "wildcard with multiple configured regions", requested: "*", configured: []string{"us-east-1", "us-west-2"}, code: "missing_region"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := shared.ExactDetailRegion(tt.requested, tt.configured, operation); !shared.HasProviderErrorCode(err, tt.code) {
				t.Fatalf("exactDetailRegion() error = %#v, want %s", err, tt.code)
			}
		})
	}
	if got, err := shared.ExactDetailRegion("", []string{"us-east-1"}, operation); err != nil || got != "us-east-1" {
		t.Fatalf("exactDetailRegion() = (%q, %v), want unique configured region", got, err)
	}
	for _, accounts := range [][]string{nil, {"a", "b"}} {
		if _, err := shared.SingleDetailAccount(config.Profile{Scopes: config.Scopes{Accounts: accounts}}, operation); !shared.HasProviderErrorCode(err, "capability_unavailable") {
			t.Errorf("singleDetailAccount(%v) error = %#v, want capability_unavailable", accounts, err)
		}
	}
	if got, err := shared.SingleDetailAccount(config.Profile{Scopes: config.Scopes{Accounts: []string{"account-a"}}}, operation); err != nil || got != "account-a" {
		t.Fatalf("singleDetailAccount() = (%q, %v), want one account", got, err)
	}
	for _, tt := range []struct {
		name       string
		configured []string
		requested  string
		code       string
	}{
		{name: "empty project", configured: []string{"project-a"}, requested: "", code: "missing_parameter"},
		{name: "project scope is not configured", configured: nil, requested: "project-a", code: "capability_unavailable"},
		{name: "project outside allowlist", configured: []string{"project-a"}, requested: "project-b", code: "scope_not_allowed"},
		{name: "subscription outside allowlist", configured: []string{"sub-a"}, requested: "sub-b", code: "scope_not_allowed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := shared.ExactDetailScope(tt.configured, tt.requested, "detail", "scope"); !shared.HasProviderErrorCode(err, tt.code) {
				t.Fatalf("exactDetailScope() error = %#v, want %s", err, tt.code)
			}
		})
	}
	if got, err := shared.ExactDetailScope([]string{"project-a"}, "projects/project-a", "detail", "project_id"); err != nil || got != "project-a" {
		t.Fatalf("exactDetailScope() = (%q, %v), want normalized allowed project", got, err)
	}
}

func TestInstanceDetailErrorsRetainOperationAndAvoidRawProviderDetails(t *testing.T) {
	operation := "gcp.compute.instances.get"
	upstream := &provider.Error{Code: "provider_denied", Operation: "compute.instances.get", Message: "permission denied"}
	err := shared.AttributeInstanceDetailError(upstream, operation)
	var providerErr *provider.Error
	if !shared.AsProviderError(err, &providerErr) || providerErr.Operation != operation || providerErr.Code != upstream.Code || providerErr.Message != upstream.Message {
		t.Fatalf("attributeInstanceDetailError() = %#v, want safe operation attribution", err)
	}
	wrapped := shared.AttributeInstanceDetailError(fmt.Errorf("upstream failure"), operation)
	if !shared.AsProviderError(wrapped, &providerErr) || providerErr.Operation != operation || providerErr.Code != "provider_api_error" {
		t.Fatalf("attributeInstanceDetailError(non-provider) = %#v, want provider_api_error attribution", wrapped)
	}
}
