//go:build !no_aws && !no_gcp && !no_azure && !no_alibaba && !no_huawei && !no_tencent && !no_volcengine

package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func contractAdapter(cloud model.Provider, name string, profile config.Profile) provider.Adapter {
	profile.Provider = cloud
	if cloud == model.ProviderGCP && profile.Options["asset_scope"] == "" && len(profile.Scopes.Organizations) == 0 && len(profile.Scopes.Projects) == 0 {
		profile.Scopes.Organizations = []string{"12345"}
	}
	adapter, err := provider.NewAdapter(name, profile)
	if err != nil {
		panic(fmt.Sprintf("contractAdapter(%s, %s): %v", cloud, name, err))
	}
	return adapter
}

func BenchmarkAdapterOperationsAll7(b *testing.B) {
	aws := contractAdapter(model.ProviderAWS, "aws-prod", config.Profile{Provider: model.ProviderAWS})
	gcp := contractAdapter(model.ProviderGCP, "gcp-prod", config.Profile{Provider: model.ProviderGCP})
	az := contractAdapter(model.ProviderAzure, "azure-prod", config.Profile{Provider: model.ProviderAzure})
	ali := contractAdapter(model.ProviderAlibaba, "ali-prod", config.Profile{Provider: model.ProviderAlibaba})
	hw := contractAdapter(model.ProviderHuawei, "hw-prod", config.Profile{Provider: model.ProviderHuawei})
	tc := contractAdapter(model.ProviderTencent, "tc-prod", config.Profile{Provider: model.ProviderTencent})
	vc := contractAdapter(model.ProviderVolcengine, "vc-prod", config.Profile{Provider: model.ProviderVolcengine})
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if len(aws.Operations()) == 0 || len(gcp.Operations()) == 0 || len(az.Operations()) == 0 ||
			len(ali.Operations()) == 0 || len(hw.Operations()) == 0 || len(tc.Operations()) == 0 || len(vc.Operations()) == 0 {
			b.Fatal("empty ops")
		}
	}
}

func TestPodScopeRejectedBeforeCredentials(t *testing.T) {
	a := contractAdapter(model.ProviderAzure, "test", config.Profile{Scopes: config.Scopes{Subscriptions: []string{"allowed"}}})
	_, err := a.NativeRead(context.Background(), provider.NativeRequest{Operation: "azure.kubernetes.pods.list", Params: map[string]any{"subscription_id": "foreign", "resource_group": "rg", "cluster": "cluster"}})
	if !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("Azure foreign scope: %v", err)
	}
	g := contractAdapter(model.ProviderGCP, "test", config.Profile{Scopes: config.Scopes{Projects: []string{"allowed"}}})
	_, err = g.NativeRead(context.Background(), provider.NativeRequest{Operation: "gcp.kubernetes.pods.list", Params: map[string]any{"project_id": "foreign", "location": "asia-southeast1-b", "cluster": "cluster"}})
	if !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("GCP foreign scope: %v", err)
	}
}

func TestNetworkDetailsRejectForeignScopeBeforeCredentials(t *testing.T) {
	azure := contractAdapter(model.ProviderAzure, "test", config.Profile{Scopes: config.Scopes{Subscriptions: []string{"allowed"}}})
	_, err := azure.NativeRead(context.Background(), provider.NativeRequest{Operation: "azure.network.load_balancers.get", Params: map[string]any{"subscription_id": "foreign", "resource_group": "rg", "name": "lb"}})
	if err == nil {
		t.Fatal("foreign subscription accepted")
	}
	gcp := contractAdapter(model.ProviderGCP, "test", config.Profile{Scopes: config.Scopes{Projects: []string{"allowed"}}})
	_, err = gcp.NativeRead(context.Background(), provider.NativeRequest{Operation: "gcp.compute.routers.get", Params: map[string]any{"project_id": "foreign", "location": "asia-southeast1", "name": "router"}})
	if err == nil {
		t.Fatal("foreign project accepted")
	}
}

func TestProviderOperationSchemasKeepTypedReadOnlyBoundaries(t *testing.T) {
	awsOperations := contractAdapter(model.ProviderAWS, "aws-prod", config.Profile{Provider: model.ProviderAWS}).Operations()
	awsOperation := shared.RequireOperation(t, awsOperations, "aws.resourceexplorer.search")
	if err := awsOperation.ValidateParams(map[string]any{"service": "ec2", "resource_type": "instance"}); err != nil {
		t.Fatalf("AWS typed parameters rejected: %v", err)
	}
	shared.AssertOperationRejectsParams(t, awsOperation, "query", "view_arn", "action", "url")

	gcpOperations := contractAdapter(model.ProviderGCP, "gcp-prod", config.Profile{Provider: model.ProviderGCP}).Operations()
	for _, operationName := range []string{"gcp.cloudasset.search_all_resources", "gcp.cloudasset.search_all_iam_policies"} {
		operation := shared.RequireOperation(t, gcpOperations, operationName)
		if err := operation.ValidateParams(map[string]any{"scope": "projects/example"}); err != nil {
			t.Fatalf("GCP %s scope parameter rejected: %v", operation.Name, err)
		}
		shared.AssertOperationRejectsParams(t, operation, "query")
	}

	azureOperations := contractAdapter(model.ProviderAzure, "azure-prod", config.Profile{Provider: model.ProviderAzure}).Operations()
	azureOperation := shared.RequireOperation(t, azureOperations, "azure.resourcegraph.resources")
	allowedAzure := map[string]any{
		"subscriptions":  []string{"sub-1"},
		"resource_type":  "Microsoft.Compute/virtualMachines",
		"resource_group": "rg-1",
		"name":           "vm-1",
		"location":       "eastasia",
	}
	if err := azureOperation.ValidateParams(allowedAzure); err != nil {
		t.Fatalf("Azure typed parameters rejected: %v", err)
	}
	shared.AssertOperationRejectsParams(t, azureOperation, "query", "raw_query", "url", "action", "view_arn")
}

func TestSevenCloudCapabilityStatusesReflectBillingConfiguration(t *testing.T) {
	tests := []struct {
		name    string
		adapter provider.Adapter
		want    map[model.Source]string
	}{
		{
			name:    "aws",
			adapter: contractAdapter(model.ProviderAWS, "aws-prod", config.Profile{}),
			want:    map[model.Source]string{model.SourceResources: "inventory", model.SourceIAM: "inventory", model.SourceMetrics: "available", model.SourceCosts: "available"},
		},
		{
			name:    "gcp without billing table",
			adapter: contractAdapter(model.ProviderGCP, "gcp-prod", config.Profile{Scopes: config.Scopes{Organizations: []string{"12345"}}}),
			want:    map[model.Source]string{model.SourceResources: "inventory", model.SourceIAM: "available", model.SourceMetrics: "not_configured", model.SourceCosts: "not_configured", model.SourceAuditPosture: "available"},
		},
		{
			name:    "azure",
			adapter: contractAdapter(model.ProviderAzure, "azure-prod", config.Profile{}),
			want:    map[model.Source]string{model.SourceResources: "inventory", model.SourceIAM: "available", model.SourceMetrics: "not_configured", model.SourceCosts: "available"},
		},
		{
			name:    "alibaba",
			adapter: contractAdapter(model.ProviderAlibaba, "alibaba-prod", config.Profile{}),
			want:    map[model.Source]string{model.SourceResources: "inventory", model.SourceIAM: "inventory", model.SourceMetrics: "not_configured", model.SourceCosts: "available"},
		},
		{
			name:    "huawei",
			adapter: contractAdapter(model.ProviderHuawei, "huawei-prod", config.Profile{}),
			want:    map[model.Source]string{model.SourceResources: "inventory", model.SourceIAM: "inventory", model.SourceMetrics: "not_configured", model.SourceCosts: "not_configured"},
		},
		{
			name:    "tencent without billing currency",
			adapter: contractAdapter(model.ProviderTencent, "tencent-prod", config.Profile{}),
			want:    map[model.Source]string{model.SourceResources: "inventory", model.SourceIAM: "inventory", model.SourceMetrics: "not_configured", model.SourceCosts: "not_configured"},
		},
		{
			name:    "volcengine",
			adapter: contractAdapter(model.ProviderVolcengine, "volcengine-prod", config.Profile{}),
			want:    map[model.Source]string{model.SourceResources: "inventory", model.SourceIAM: "inventory", model.SourceMetrics: "not_configured", model.SourceCosts: "available"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.want[model.SourceNetworkRules] = "not_configured"
			if _, ok := tt.want[model.SourceAuditPosture]; !ok {
				tt.want[model.SourceAuditPosture] = "not_configured"
			}
			tt.want[model.SourceStorageAccess] = "unsupported"
			if provider.StorageAccessCapability(tt.adapter.Provider()).Status == "available" {
				tt.want[model.SourceStorageAccess] = "not_configured"
			}
			tt.want[model.SourceDatabasePosture] = "unsupported"
			if provider.DatabasePostureCapability(tt.adapter.Provider()).Status == "available" {
				tt.want[model.SourceDatabasePosture] = "not_configured"
			}
			got := map[model.Source]string{}
			for _, capability := range tt.adapter.Capabilities() {
				if capability.Provider != tt.adapter.Provider() {
					t.Errorf("capability provider = %q, want %q", capability.Provider, tt.adapter.Provider())
				}
				if _, exists := got[capability.Source]; exists {
					t.Fatalf("duplicate capability source %q", capability.Source)
				}
				got[capability.Source] = capability.Status
			}
			if len(got) != len(tt.want) {
				t.Fatalf("capability sources = %#v, want %#v", got, tt.want)
			}
			for source, wantStatus := range tt.want {
				if got[source] != wantStatus {
					t.Errorf("%s capability status = %q, want %q", source, got[source], wantStatus)
				}
			}
		})
	}
}

func TestConfiguredCostCapabilitiesBecomeAvailable(t *testing.T) {
	tests := []struct {
		name    string
		adapter provider.Adapter
	}{
		{
			name: "gcp billing export table",
			adapter: contractAdapter(model.ProviderGCP, "gcp-prod", config.Profile{Scopes: config.Scopes{Projects: []string{"billing-project"}}, Options: map[string]string{
				"billing_table": "billing-project.billing_dataset.billing_export",
			}}),
		},
		{
			name:    "tencent billing currency",
			adapter: contractAdapter(model.ProviderTencent, "tencent-prod", config.Profile{Options: map[string]string{"billing_currency": "USD"}, Scopes: config.Scopes{Accounts: []string{"1000000001"}}}),
		},
		{
			name:    "huawei billing site",
			adapter: contractAdapter(model.ProviderHuawei, "huawei-prod", config.Profile{Options: map[string]string{"billing_site": "china"}}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			found := false
			for _, capability := range tt.adapter.Capabilities() {
				if capability.Source == model.SourceCosts {
					found = true
					if capability.Status != "available" {
						t.Fatalf("cost capability = %#v, want available", capability)
					}
				}
			}
			if !found {
				t.Fatal("adapter omitted the costs capability")
			}
		})
	}
}

func TestConfiguredMetricCapabilitiesBecomeAvailableForScopedProviders(t *testing.T) {
	tests := []struct {
		name    string
		adapter provider.Adapter
	}{
		{
			name:    "gcp project",
			adapter: contractAdapter(model.ProviderGCP, "gcp-prod", config.Profile{Scopes: config.Scopes{Projects: []string{"project-a"}}}),
		},
		{
			name:    "azure exact region",
			adapter: contractAdapter(model.ProviderAzure, "azure-prod", config.Profile{Regions: []string{"eastasia"}}),
		},
		{
			name:    "alibaba account",
			adapter: contractAdapter(model.ProviderAlibaba, "alibaba-prod", config.Profile{Scopes: config.Scopes{Accounts: []string{"123456789012"}}}),
		},
		{
			name:    "huawei project",
			adapter: contractAdapter(model.ProviderHuawei, "huawei-prod", config.Profile{Scopes: config.Scopes{Projects: []string{"project-a"}}}),
		},
		{
			name:    "tencent account and region",
			adapter: contractAdapter(model.ProviderTencent, "tencent-prod", config.Profile{Scopes: config.Scopes{Accounts: []string{"1000000001"}}, Regions: []string{"ap-singapore"}}),
		},
		{
			name:    "volcengine account",
			adapter: contractAdapter(model.ProviderVolcengine, "volcengine-prod", config.Profile{Scopes: config.Scopes{Accounts: []string{"2000000001"}}}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, capability := range tt.adapter.Capabilities() {
				if capability.Source == model.SourceMetrics && capability.Status != "available" {
					t.Fatalf("metrics capability = %#v, want available", capability)
				}
			}
		})
	}
}

func TestMetricQueriesFailClosedWithoutAUniqueProviderScope(t *testing.T) {
	start := shared.StableObservedTime.Add(-time.Hour)
	end := shared.StableObservedTime
	request := func(metric string, accounts ...string) provider.QueryRequest {
		return provider.QueryRequest{
			Source:   model.SourceMetrics,
			Accounts: accounts,
			Region:   "ap-singapore",
			Metrics:  []string{metric},
			Start:    &start,
			End:      &end,
		}
	}
	tests := []struct {
		name    string
		adapter provider.Adapter
		request provider.QueryRequest
		code    string
	}{
		{
			name:    "alibaba no account",
			adapter: contractAdapter(model.ProviderAlibaba, "alibaba-prod", config.Profile{}),
			request: request("acs.ecs::CPUUtilization?instanceId=i-1"),
			code:    "capability_unavailable",
		},
		{
			name:    "alibaba multiple accounts",
			adapter: contractAdapter(model.ProviderAlibaba, "alibaba-prod", config.Profile{Scopes: config.Scopes{Accounts: []string{"123456789012", "123456789013"}}}),
			request: request("acs.ecs::CPUUtilization?instanceId=i-1"),
			code:    "capability_unavailable",
		},
		{
			name:    "huawei no project",
			adapter: contractAdapter(model.ProviderHuawei, "huawei-prod", config.Profile{}),
			request: request("SYS.ECS::cpu_util?resource_id=i-1"),
			code:    "capability_unavailable",
		},
		{
			name:    "huawei multiple projects",
			adapter: contractAdapter(model.ProviderHuawei, "huawei-prod", config.Profile{Scopes: config.Scopes{Projects: []string{"project-a", "project-b"}}}),
			request: request("SYS.ECS::cpu_util?resource_id=i-1"),
			code:    "invalid_scope",
		},
		{
			name:    "tencent no account",
			adapter: contractAdapter(model.ProviderTencent, "tencent-prod", config.Profile{}),
			request: request("QCE/CVM::CPUUsage?InstanceId=i-1"),
			code:    "capability_unavailable",
		},
		{
			name:    "tencent multiple accounts",
			adapter: contractAdapter(model.ProviderTencent, "tencent-prod", config.Profile{Scopes: config.Scopes{Accounts: []string{"1000000001", "1000000002"}}}),
			request: request("QCE/CVM::CPUUsage?InstanceId=i-1"),
			code:    "capability_unavailable",
		},
		{
			name:    "tencent wildcard region",
			adapter: contractAdapter(model.ProviderTencent, "tencent-prod", config.Profile{Scopes: config.Scopes{Accounts: []string{"1000000001"}}, Regions: []string{"*"}}),
			request: func() provider.QueryRequest {
				req := request("QCE/CVM::CPUUsage?InstanceId=i-1")
				req.Region = "*"
				return req
			}(),
			code: "invalid_region",
		},
		{
			name:    "volcengine no account",
			adapter: contractAdapter(model.ProviderVolcengine, "volcengine-prod", config.Profile{}),
			request: request("VCM::ECS::CPUUtilization?resource_id=i-1"),
			code:    "capability_unavailable",
		},
		{
			name:    "volcengine multiple accounts",
			adapter: contractAdapter(model.ProviderVolcengine, "volcengine-prod", config.Profile{Scopes: config.Scopes{Accounts: []string{"2000000001", "2000000002"}}}),
			request: request("VCM::ECS::CPUUtilization?resource_id=i-1"),
			code:    "capability_unavailable",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.adapter.Query(context.Background(), tt.request)
			var providerErr *provider.Error
			if !shared.AsProviderError(err, &providerErr) || providerErr.Code != tt.code {
				t.Fatalf("metrics query error = %#v, want provider.Error{Code: %s}", err, tt.code)
			}
		})
	}
}

func TestSevenCloudReadinessStatusesDoNotExposeCredentialValues(t *testing.T) {
	const secret = "provider-test-secret-value"

	tests := []struct {
		name    string
		adapter provider.Adapter
		env     map[string]string
	}{
		{
			name:    "aws",
			adapter: contractAdapter(model.ProviderAWS, "aws-prod", shared.EnvCredentialProfile(map[string]string{"AWS_ACCESS_KEY_ID": "MCP_TEST_AWS_ACCESS", "AWS_SECRET_ACCESS_KEY": "MCP_TEST_AWS_SECRET"})),
			env:     map[string]string{"MCP_TEST_AWS_ACCESS": secret, "MCP_TEST_AWS_SECRET": secret},
		},
		{
			name:    "gcp",
			adapter: contractAdapter(model.ProviderGCP, "gcp-prod", shared.EnvCredentialProfile(map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": "MCP_TEST_GCP_CREDENTIALS"})),
			env:     map[string]string{"MCP_TEST_GCP_CREDENTIALS": secret},
		},
		{
			name:    "azure",
			adapter: contractAdapter(model.ProviderAzure, "azure-prod", shared.EnvCredentialProfile(map[string]string{"AZURE_TENANT_ID": "MCP_TEST_AZURE_TENANT", "AZURE_CLIENT_ID": "MCP_TEST_AZURE_CLIENT", "AZURE_CLIENT_SECRET": "MCP_TEST_AZURE_SECRET"})),
			env:     map[string]string{"MCP_TEST_AZURE_TENANT": secret, "MCP_TEST_AZURE_CLIENT": secret, "MCP_TEST_AZURE_SECRET": secret},
		},
		{
			name:    "alibaba",
			adapter: contractAdapter(model.ProviderAlibaba, "alibaba-prod", shared.EnvCredentialProfile(map[string]string{"ALIBABA_CLOUD_ACCESS_KEY_ID": "MCP_TEST_ALIBABA_ACCESS", "ALIBABA_CLOUD_ACCESS_KEY_SECRET": "MCP_TEST_ALIBABA_SECRET"})),
			env:     map[string]string{"MCP_TEST_ALIBABA_ACCESS": secret, "MCP_TEST_ALIBABA_SECRET": secret},
		},
		{
			name:    "huawei",
			adapter: contractAdapter(model.ProviderHuawei, "huawei-prod", shared.EnvCredentialProfile(map[string]string{"HUAWEICLOUD_SDK_AK": "MCP_TEST_HUAWEI_AK", "HUAWEICLOUD_SDK_SK": "MCP_TEST_HUAWEI_SK"})),
			env:     map[string]string{"MCP_TEST_HUAWEI_AK": secret, "MCP_TEST_HUAWEI_SK": secret},
		},
		{
			name:    "tencent",
			adapter: contractAdapter(model.ProviderTencent, "tencent-prod", shared.EnvCredentialProfile(map[string]string{"TENCENTCLOUD_SECRET_ID": "MCP_TEST_TENCENT_ID", "TENCENTCLOUD_SECRET_KEY": "MCP_TEST_TENCENT_KEY"})),
			env:     map[string]string{"MCP_TEST_TENCENT_ID": secret, "MCP_TEST_TENCENT_KEY": secret},
		},
		{
			name:    "volcengine",
			adapter: contractAdapter(model.ProviderVolcengine, "volcengine-prod", shared.EnvCredentialProfile(map[string]string{"VOLCENGINE_ACCESS_KEY_ID": "MCP_TEST_VOLC_ACCESS", "VOLCENGINE_SECRET_ACCESS_KEY": "MCP_TEST_VOLC_SECRET"})),
			env:     map[string]string{"MCP_TEST_VOLC_ACCESS": secret, "MCP_TEST_VOLC_SECRET": secret},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for name, value := range tt.env {
				t.Setenv(name, value)
			}
			status := tt.adapter.Readiness(context.Background())
			if !status.Ready || status.Status != "configured_unverified" || status.Error != "" {
				t.Fatalf("Readiness() = %#v, want configured_unverified without an error", status)
			}
			encoded, err := json.Marshal(status)
			if err != nil {
				t.Fatalf("json.Marshal(Readiness()) error = %v", err)
			}
			if strings.Contains(string(encoded), secret) {
				t.Fatalf("Readiness() JSON contains credential value: %s", encoded)
			}
		})
	}
}

func TestReadOperationSchemasRejectRawQueryAndURLLikeParameters(t *testing.T) {
	tests := []struct {
		name       string
		operations []provider.Operation
		wantNames  []string
		allowed    map[string]any
	}{
		{
			name:       "aws resource explorer",
			operations: contractAdapter(model.ProviderAWS, "aws-prod", config.Profile{}).Operations(),
			wantNames:  []string{"aws.resourceexplorer.search"},
		},
		{
			name:       "gcp cloud asset",
			operations: contractAdapter(model.ProviderGCP, "gcp-prod", config.Profile{}).Operations(),
			wantNames:  []string{"gcp.cloudasset.search_all_resources", "gcp.cloudasset.search_all_iam_policies"},
		},
		{
			name:       "azure resource graph",
			operations: contractAdapter(model.ProviderAzure, "azure-prod", config.Profile{}).Operations(),
			wantNames:  []string{"azure.resourcegraph.resources"},
			allowed: map[string]any{
				"subscriptions":  []string{"sub-1"},
				"resource_type":  "Microsoft.Compute/virtualMachines",
				"resource_group": "rg-1",
				"name":           "vm-1",
				"location":       "eastasia",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, name := range tt.wantNames {
				operation := shared.RequireOperation(t, tt.operations, name)
				for _, forbidden := range []string{"query", "url", "action", "view_arn"} {
					if _, ok := operation.Parameters[forbidden]; ok {
						t.Errorf("%s schema exposes forbidden parameter %q: %#v", operation.Name, forbidden, operation.Parameters)
					}
				}
				if err := operation.ValidateParams(map[string]any{"query": "provider-side query"}); err == nil {
					t.Errorf("%s accepted removed query parameter", operation.Name)
				}
			}
			if len(tt.allowed) > 0 {
				if err := shared.RequireOperation(t, tt.operations, tt.wantNames[0]).ValidateParams(tt.allowed); err != nil {
					t.Fatalf("Azure typed parameters rejected: %v", err)
				}
			}
		})
	}
}

func TestDeepDetailScopeValidationFailsClosedPerProvider(t *testing.T) {
	tests := []struct {
		name    string
		adapter provider.Adapter
		spec    shared.DeepDetailSpec
		params  map[string]any
		region  string
		code    string
	}{
		{name: "aws account", adapter: contractAdapter(model.ProviderAWS, "aws-prod", config.Profile{Regions: []string{"us-east-1"}}), spec: shared.DeepDetailCatalog[model.ProviderAWS][0], params: map[string]any{"db_instance_identifier": "db-1"}, region: "us-east-1", code: "capability_unavailable"},
		{name: "gcp project", adapter: contractAdapter(model.ProviderGCP, "gcp-prod", config.Profile{Scopes: config.Scopes{Projects: []string{"allowed-project"}}}), spec: shared.DeepDetailCatalog[model.ProviderGCP][0], params: map[string]any{"project_id": "project-a", "instance": "db-1"}, code: "scope_not_allowed"},
		{name: "azure subscription", adapter: contractAdapter(model.ProviderAzure, "azure-prod", config.Profile{}), spec: shared.DeepDetailCatalog[model.ProviderAzure][0], params: map[string]any{"subscription_id": "sub-a", "resource_group": "rg-a", "name": "db-1"}, code: "capability_unavailable"},
		{name: "alibaba account", adapter: contractAdapter(model.ProviderAlibaba, "alibaba-prod", config.Profile{Regions: []string{"cn-shanghai"}}), spec: shared.DeepDetailCatalog[model.ProviderAlibaba][0], params: map[string]any{"db_instance_id": "db-1"}, region: "cn-shanghai", code: "capability_unavailable"},
		{name: "huawei project", adapter: contractAdapter(model.ProviderHuawei, "huawei-prod", config.Profile{}), spec: shared.DeepDetailCatalog[model.ProviderHuawei][0], params: map[string]any{"project_id": "project-a", "instance_id": "db-1"}, code: "capability_unavailable"},
		{name: "tencent account", adapter: contractAdapter(model.ProviderTencent, "tencent-prod", config.Profile{Regions: []string{"ap-singapore"}}), spec: shared.DeepDetailCatalog[model.ProviderTencent][0], params: map[string]any{"instance_id": "db-1"}, region: "ap-singapore", code: "capability_unavailable"},
		{name: "volcengine account", adapter: contractAdapter(model.ProviderVolcengine, "volcengine-prod", config.Profile{Regions: []string{"cn-beijing"}}), spec: shared.DeepDetailCatalog[model.ProviderVolcengine][0], params: map[string]any{"instance_id": "db-1"}, region: "cn-beijing", code: "capability_unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: tt.spec.Operation, Region: tt.region, Params: tt.params})
			if !shared.HasProviderErrorCode(err, tt.code) {
				t.Fatalf("%s NativeRead error = %#v, want %s before SDK access", tt.spec.Operation, err, tt.code)
			}
		})
	}
}

func nativeProductTestAdapters() []provider.Adapter {
	return []provider.Adapter{
		contractAdapter(model.ProviderAWS, "aws-prod", config.Profile{Provider: model.ProviderAWS}),
		contractAdapter(model.ProviderGCP, "gcp-prod", config.Profile{Provider: model.ProviderGCP}),
		contractAdapter(model.ProviderAzure, "azure-prod", config.Profile{Provider: model.ProviderAzure}),
		contractAdapter(model.ProviderAlibaba, "alibaba-prod", config.Profile{Provider: model.ProviderAlibaba}),
		contractAdapter(model.ProviderHuawei, "huawei-prod", config.Profile{Provider: model.ProviderHuawei}),
		contractAdapter(model.ProviderTencent, "tencent-prod", config.Profile{Provider: model.ProviderTencent}),
		contractAdapter(model.ProviderVolcengine, "volcengine-prod", config.Profile{Provider: model.ProviderVolcengine}),
	}
}

func TestRegionalDatabaseConfigurationUsesFixedReads(t *testing.T) {
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_ID", "fixture")
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "fixture")
	t.Setenv("TENCENTCLOUD_SECRET_ID", "fixture")
	t.Setenv("TENCENTCLOUD_SECRET_KEY", "fixture")
	t.Setenv("VOLCENGINE_ACCESS_KEY_ID", "fixture")
	t.Setenv("VOLCENGINE_SECRET_ACCESS_KEY", "fixture")
	t.Setenv("HUAWEICLOUD_SDK_AK", "fixture")
	t.Setenv("HUAWEICLOUD_SDK_SK", "fixture")
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	const account = "123456789"
	const project = "12345678901234567890123456789012"
	omitHBAPriority := false
	hbaStatus, tlsHistory := "success", "normal"
	const hbaRules = `[{"priority":3,"type":"host","database":"main","user":"operator","address":"192.0.2.0/24","method":"scram-sha-256"},{%s"type":"hostnossl","database":"main","user":"operator","address":"192.0.2.0","mask":"255.255.255.0","method":"reject","unused":"private-hba-detail"}]`
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(req *http.Request) (*http.Response, error) {
		action := req.URL.Query().Get("Action")
		host := req.URL.Hostname()
		if host == "rds.cn-north-4.myhuaweicloud.com" && req.Method == http.MethodGet {
			switch req.URL.Path {
			case "/v3/" + project + "/instances":
				if req.URL.Query().Get("id") != "pg-demo" || req.URL.Query().Get("limit") != "1" {
					return nil, fmt.Errorf("Huawei HBA verification was not limited to the requested instance")
				}
				return shared.ProviderTestHTTPResponse(req, `{"instances":[{"id":"pg-demo","datastore":{"type":"PostgreSQL"}}]}`), nil
			case "/v3/" + project + "/instances/pg-demo/hba-info":
				priority := `"priority":0,`
				if omitHBAPriority {
					priority = ""
				}
				return shared.ProviderTestHTTPResponse(req, fmt.Sprintf(hbaRules, priority)), nil
			case "/v3/" + project + "/instances/pg-demo/hba-info/history":
				snapshot := fmt.Sprintf(hbaRules, `"priority":0,`)
				if hbaStatus == "mismatch" {
					snapshot = strings.Replace(snapshot, "reject", "md5", 1)
				}
				if hbaStatus == "empty" {
					return shared.ProviderTestHTTPResponse(req, `[]`), nil
				}
				status := hbaStatus
				if status == "mismatch" {
					status = "success"
				}
				return shared.ProviderTestHTTPResponse(req, fmt.Sprintf(`[{"time":"2026-12-03 01:00:00","status":%q,"after_confs":%s},{"time":"2026-12-03 00:00:00","status":"failed","fail_reason":"private-hba-detail"}]`, status, snapshot)), nil
			case "/v3/" + project + "/instances/pg-demo/configuration-histories", "/v3/" + project + "/instances/mysql-demo/configuration-histories":
				param := req.URL.Query().Get("param_name")
				if (param != "ssl" && param != "require_secure_transport") || req.URL.Query().Get("end_time") == "" {
					return nil, fmt.Errorf("unscoped TLS history: %v", req.URL)
				}
				if tlsHistory == "denied" {
					resp := shared.ProviderTestHTTPResponse(req, `{"error_code":"RDS.0030","error_msg":"denied"}`)
					resp.StatusCode = http.StatusForbidden
					return resp, nil
				}
				if tlsHistory == "empty" {
					return shared.ProviderTestHTTPResponse(req, `{"total_count":0,"histories":[]}`), nil
				}
				// The first page is newer. The older page must not override it.
				when, value := "2026-12-03T00:00:00+0000", "on"
				if req.URL.Query().Get("offset") == "1" {
					when, value = "2026-12-01T22:00:00+0000", "off"
					if tlsHistory == "repeat" {
						when = "2026-12-03T00:00:00+0000"
					}
				} else if tlsHistory == "mismatch" {
					value = "off"
				}
				return shared.ProviderTestHTTPResponse(req, fmt.Sprintf(`{"total_count":2,"histories":[{"parameter_name":%q,"new_value":%q,"update_result":"SUCCESS","applied":%t,"update_time":%q,"apply_time":"2026-12-03T01:00:00+0000"}]}`, param, value, param == "ssl", when)), nil
			case "/v3/" + project + "/instances/mysql-demo/configurations":
				return shared.ProviderTestHTTPResponse(req, `{"datastore_name":"mysql","configuration_parameters":[{"name":"require_secure_transport","value":"ON","restart_required":true}]}`), nil
			case "/v3/" + project + "/instances/pg-demo/configurations":
				return shared.ProviderTestHTTPResponse(req, `{"datastore_name":"postgresql","configuration_parameters":[{"name":"ssl","value":"on"}]}`), nil
			}
		}
		if strings.HasSuffix(host, ".aliyuncs.com") {
			if err := req.ParseForm(); err != nil {
				return nil, err
			}
			if host == "sts.cn-hangzhou.aliyuncs.com" && req.Form.Get("Action") == "GetCallerIdentity" {
				return shared.ProviderTestHTTPResponse(req, `{"AccountId":"123456789"}`), nil
			}
			if host != "rds.aliyuncs.com" || req.Form.Get("DBInstanceId") != "pgm-demo" {
				return nil, fmt.Errorf("unexpected Alibaba RDS request to %s", host)
			}
			switch req.Form.Get("Action") {
			case "DescribeDBInstanceAttribute":
				return shared.ProviderTestHTTPResponse(req, `{"Items":{"DBInstanceAttribute":[{"DBInstanceId":"pgm-demo","RegionId":"cn-hangzhou","Engine":"PostgreSQL"}]}}`), nil
			case "DescribeDBInstanceIPArrayList":
				return shared.ProviderTestHTTPResponse(req, `{"Items":{"DBInstanceIPArray":[{"DBInstanceIPArrayName":"default","SecurityIPList":"192.0.2.1,2001:db8::9/64"}]}}`), nil
			case "DescribePGHbaConfig":
				return shared.ProviderTestHTTPResponse(req, `{"DBInstanceId":"pgm-demo","DefaultHbaItems":{"HbaItem":[{"Type":"host"}]},"RunningHbaItems":{"HbaItem":[{"PriorityId":7,"Type":"hostssl","User":"all","Database":"main","Address":"192.0.2.0/24","Method":"scram-sha-256","Option":"sensitive-option"},{"PriorityId":3,"Type":"hostnossl","User":"all","Database":"main","Address":"192.0.2.0/24","Method":"reject"},{"PriorityId":1,"Type":"local"}]}}`), nil
			case "DescribeDBInstanceTDE":
				return shared.ProviderTestHTTPResponse(req, `{"TDEStatus":"Enabled"}`), nil
			case "DescribeBackupPolicy":
				return shared.ProviderTestHTTPResponse(req, `{"BackupRetentionPeriod":7}`), nil
			}
		}
		if strings.HasSuffix(host, ".tencentcloudapi.com") {
			switch req.Header.Get("X-TC-Action") {
			case "GetCallerIdentity":
				return shared.ProviderTestHTTPResponse(req, `{"Response":{"AccountId":"123456789"}}`), nil
			case "DescribeDBSecurityGroups":
				return shared.ProviderTestHTTPResponse(req, `{"Response":{"Groups":[]}}`), nil
			case "DescribeSSLStatus":
				return shared.ProviderTestHTTPResponse(req, `{"Response":{"Error":{"Code":"UnauthorizedOperation","Message":"sensitive detail"}}}`), nil
			case "DescribeBackupConfig":
				return shared.ProviderTestHTTPResponse(req, `{"Response":{"BackupExpireDays":0}}`), nil
			}
		}
		if strings.HasSuffix(host, ".volcengineapi.com") {
			switch action {
			case "GetCallerIdentity":
				return shared.ProviderTestHTTPResponse(req, `{"Result":{"AccountId":123456789}}`), nil
			case "DescribeBackupPolicy":
				return shared.ProviderTestHTTPResponse(req, `{"Result":{"DataBackupRetentionDay":8}}`), nil
			case "DescribeDBInstanceTDE":
				if req.Method != http.MethodPost || req.URL.Query().Get("Version") != "2022-01-01" {
					return nil, fmt.Errorf("unexpected Volcengine TDE contract")
				}
				return shared.ProviderTestHTTPResponse(req, `{"Result":{"TDEStatus":"Disable"}}`), nil
			}
		}
		return nil, fmt.Errorf("unexpected provider request to %s (%s)", host, action)
	})
	base := config.Profile{Credential: config.Credential{Source: "env"}, Scopes: config.Scopes{Accounts: []string{account}}}
	for _, test := range []struct {
		cloud       model.Provider
		adapter     provider.Adapter
		region, id  string
		calls, days int
	}{
		{model.ProviderAlibaba, contractAdapter(model.ProviderAlibaba, "test", base), "cn-hangzhou", "pgm-demo", 6, 7},
		{model.ProviderTencent, contractAdapter(model.ProviderTencent, "test", base), "ap-singapore", "cdb-demo", 4, 0},
		{model.ProviderVolcengine, contractAdapter(model.ProviderVolcengine, "test", base), "cn-beijing", "mysql-demo", 3, 8},
	} {
		t.Run(string(test.cloud), func(t *testing.T) {
			op := shared.RegionalDatabaseSecurityOperation(test.cloud)
			page, err := test.adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: op.Name, Region: test.region, Params: map[string]any{"instance_id": test.id}})
			if err != nil || len(page.Rows) != 1 {
				t.Fatalf("unexpected native result: %+v, %v", page, err)
			}
			attrs := page.Rows[0]["attributes"].(map[string]any)
			posture := attrs["posture"].(map[string]any)
			evidence := attrs["evidence"].(map[string]any)
			if page.Requests != test.calls || fmt.Sprint(posture["backup_retention_days"]) != fmt.Sprint(test.days) || evidence["backup_retention_days"] != "collected" {
				t.Fatalf("incorrect backup settings: %+v", page)
			}
			switch test.cloud {
			case model.ProviderAlibaba:
				counts, _ := posture["postgresql_hba_rule_counts"].(map[string]int)
				if page.Incomplete != nil || posture["transport_encryption_enabled"] != nil || evidence["transport_encryption_enabled"] != "not_collected" || posture["transport_encryption_required"] != nil || posture["transparent_data_encryption_enabled"] != true ||
					counts["hostssl"] != 1 || counts["hostnossl"] != 1 || counts["other"] != 1 || counts["host"] != 0 || strings.Contains(fmt.Sprint(page.Rows), "sensitive-option") {
					t.Fatalf("incorrect Alibaba evidence: %+v", page)
				}
			case model.ProviderTencent:
				if page.Incomplete == nil || page.Incomplete.Code != "permission_denied" || evidence["transport_encryption_enabled"] != "permission_denied" {
					t.Fatalf("incorrect Tencent evidence: %+v", page)
				}
			case model.ProviderVolcengine:
				if page.Incomplete != nil || posture["transparent_data_encryption_enabled"] != false {
					t.Fatalf("incorrect Volcengine TDE evidence: %+v", page)
				}
			}
		})
	}
	a := contractAdapter(model.ProviderAlibaba, "test", base)
	request := provider.NativeRequest{Operation: "alibaba.rds.evaluate_postgresql_hba", Region: "cn-hangzhou", Params: map[string]any{"instance_id": "pgm-demo", "client_ip": "192.0.2.5", "database": "main", "database_user": "reader"}}
	page, err := a.NativeRead(context.Background(), request)
	if err != nil || page.Incomplete != nil || len(page.Rows) != 1 || page.Requests != 3 {
		t.Fatalf("unexpected HBA evaluation: %+v %v", page, err)
	}
	posture := page.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)
	if posture["tls_hba_decision"] != "authentication_required" || posture["plaintext_hba_decision"] != "rejected" || posture["hba_tls_required"] != true ||
		strings.Contains(fmt.Sprint(page.Rows), "sensitive-option") {
		t.Fatalf("incorrect HBA evaluation for the selected source: %+v", page.Rows)
	}
	request.Params["client_ip"] = "198.51.100.1"
	page, err = a.NativeRead(context.Background(), request)
	if err != nil || len(page.Rows) != 1 || page.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)["hba_tls_required"] != nil {
		t.Fatalf("an unmatched source was treated as a TLS requirement: %+v %v", page, err)
	}
	huawei := contractAdapter(model.ProviderHuawei, "huawei-prod", config.Profile{Credential: base.Credential, Scopes: config.Scopes{Projects: []string{project}}})
	for _, test := range []struct {
		id, observed string
		restart      any
	}{
		{"mysql-demo", "transport_encryption_configured_required", true},
		{"pg-demo", "transport_encryption_configured_enabled", nil},
	} {
		page, err := huawei.NativeRead(context.Background(), provider.NativeRequest{Operation: "huawei.rds.get_tls_parameter_evidence", Region: "cn-north-4", Params: map[string]any{"project_id": project, "instance_id": test.id}})
		if err != nil || len(page.Rows) != 1 || page.Requests != 3 || page.Incomplete != nil {
			t.Fatalf("unexpected Huawei TLS evidence: %+v %v", page, err)
		}
		posture := page.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)
		if posture[test.observed] != true || posture["tls_parameter_change_requires_restart"] != test.restart || posture["transport_encryption_required"] != nil {
			t.Fatalf("Huawei configured parameter conflated with applied enforcement: %+v", posture)
		}
		wantStatus := "pending"
		if test.id == "pg-demo" {
			wantStatus = "applied"
			if posture["tls_parameter_applied_at"] != "2026-12-03T01:00:00Z" {
				t.Fatalf("missing confirmed application timestamp: %v", posture)
			}
		}
		if posture["tls_parameter_apply_status"] != wantStatus {
			t.Fatalf("wrong TLS apply status: %+v", posture)
		}
	}
	for _, tc := range []struct {
		mode   string
		budget int
		code   string
	}{
		{"empty", 4, ""}, {"mismatch", 4, ""}, {"denied", 4, "permission_denied"}, {"repeat", 4, "invalid_provider_response"}, {"normal", 2, "query_budget_exceeded"},
	} {
		tlsHistory = tc.mode
		page, err := huawei.NativeRead(context.Background(), provider.NativeRequest{Operation: "huawei.rds.get_tls_parameter_evidence", Region: "cn-north-4", RequestBudget: tc.budget, Params: map[string]any{"project_id": project, "instance_id": "pg-demo"}})
		if err != nil || len(page.Rows) != 1 || page.Requests > tc.budget {
			t.Fatalf("TLS %s: %+v %v", tc.mode, page, err)
		}
		posture := page.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)
		if posture["transport_encryption_configured_enabled"] != true || posture["tls_parameter_apply_status"] != nil || (tc.code == "" && page.Incomplete != nil) || (tc.code != "" && (page.Incomplete == nil || page.Incomplete.Code != tc.code)) {
			t.Fatalf("TLS %s: %+v", tc.mode, page)
		}
	}
	req := provider.NativeRequest{Operation: "huawei.rds.evaluate_postgresql_hba", Region: "cn-north-4", Params: map[string]any{
		"project_id": project, "instance_id": "pg-demo", "client_ip": "192.0.2.5", "database": "main", "database_user": "operator",
	}}
	for _, tc := range []struct {
		omitPriority bool
		tls, clear   string
		hbaRequired  any
		history      string
		apply        any
	}{
		{false, "authentication_required", "rejected", true, "success", "applied"},
		{false, "authentication_required", "rejected", true, "setting", "pending"},
		{false, "authentication_required", "rejected", true, "failed", "failed"},
		{false, "authentication_required", "rejected", true, "mismatch", nil},
		{false, "authentication_required", "rejected", true, "empty", nil},
		{true, "unknown", "unknown", nil, "success", nil},
	} {
		omitHBAPriority, hbaStatus = tc.omitPriority, tc.history
		page, err := huawei.NativeRead(context.Background(), req)
		if err != nil || page.Incomplete != nil || len(page.Rows) != 1 || page.Requests != 3 {
			t.Fatalf("unexpected Huawei HBA result: %+v %v", page, err)
		}
		attrs := page.Rows[0]["attributes"].(map[string]any)
		posture := attrs["posture"].(map[string]any)
		state := attrs["evidence"].(map[string]any)
		if posture["tls_hba_decision"] != tc.tls || posture["plaintext_hba_decision"] != tc.clear || posture["hba_tls_required"] != tc.hbaRequired ||
			posture["hba_configuration_apply_status"] != tc.apply || state["hba_runtime"] != "not_collected" || strings.Contains(fmt.Sprint(page.Rows), "private-hba-detail") {
			t.Fatalf("unexpected Huawei HBA decisions: %+v", attrs)
		}
	}
}

func TestRegionalDiskEvidenceUsesScopedReads(t *testing.T) {
	for _, name := range []string{"ALIBABA_CLOUD_ACCESS_KEY_ID", "ALIBABA_CLOUD_ACCESS_KEY_SECRET", "HUAWEICLOUD_SDK_AK", "HUAWEICLOUD_SDK_SK", "TENCENTCLOUD_SECRET_ID", "TENCENTCLOUD_SECRET_KEY", "VOLCENGINE_ACCESS_KEY_ID", "VOLCENGINE_SECRET_ACCESS_KEY"} {
		t.Setenv(name, "fixture")
	}
	const account = "123456789"
	const project = "12345678901234567890123456789012"
	const key = "12345678-1234-1234-1234-123456789012"
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	var ebsMode string
	http.DefaultTransport = shared.ProviderTestRoundTripper(func(req *http.Request) (*http.Response, error) {
		host := req.URL.Hostname()
		switch {
		case strings.HasSuffix(host, ".aliyuncs.com"):
			if err := req.ParseForm(); err != nil {
				return nil, err
			}
			switch req.Form.Get("Action") {
			case "GetCallerIdentity":
				return shared.ProviderTestHTTPResponse(req, `{"AccountId":"123456789"}`), nil
			case "DescribeDisks":
				switch req.Form.Get("DiskIds") {
				case `["d-test"]`:
					return shared.ProviderTestHTTPResponse(req, `{"Disks":{"Disk":[{"DiskId":"d-test","RegionId":"cn-hangzhou","Encrypted":false,"InstanceId":"i-owner"}]}}`), nil
				case `["d-missing"]`:
					return shared.ProviderTestHTTPResponse(req, `{"Disks":{"Disk":[{"DiskId":"d-missing","RegionId":"cn-hangzhou"}]}}`), nil
				case `["d-encrypted"]`:
					return shared.ProviderTestHTTPResponse(req, `{"Disks":{"Disk":[{"DiskId":"d-encrypted","RegionId":"cn-hangzhou","Encrypted":true,"KMSKeyId":"`+key+`"}]}}`), nil
				}
			case "DescribeKey":
				if host == "kms.cn-hangzhou.aliyuncs.com" && req.Form.Get("KeyId") == key {
					return shared.ProviderTestHTTPResponse(req, `{"KeyMetadata":{"KeyId":"`+key+`","Arn":"acs:kms:cn-hangzhou:`+account+`:key/`+key+`"}}`), nil
				}
			case "ListAliasesByKeyId":
				if host == "kms.cn-hangzhou.aliyuncs.com" && req.Form.Get("KeyId") == key {
					return shared.ProviderTestHTTPResponse(req, `{"TotalCount":1,"PageNumber":1,"Aliases":{"Alias":[{"KeyId":"`+key+`","AliasName":"alias/acs/ecs","AliasArn":"acs:kms:cn-hangzhou:`+account+`:alias/acs/ecs"}]}}`), nil
				}
			}
		case strings.HasSuffix(host, ".myhuaweicloud.com"):
			if req.URL.Path == "/v2/"+project+"/cloudsnapshots/snap-test" {
				return shared.ProviderTestHTTPResponse(req, `{"snapshot":{"id":"snap-test","volume_id":"disk-source","metadata":{"__system__encrypted":"1","__system__cmkid":"hidden-key"},"os-extended-snapshot-attributes:project_id":"12345678901234567890123456789012"}}`), nil
			}
			if req.URL.Path == "/v2/"+project+"/cloudsnapshots/snap-standard" {
				out := shared.ProviderTestHTTPResponse(req, `{"error":{"code":"EVS.0010","message":"not found"}}`)
				out.StatusCode = http.StatusNotFound
				return out, nil
			}
			if req.URL.Path == "/v5/"+project+"/snapshots/snap-standard" && req.Method == http.MethodGet {
				return shared.ProviderTestHTTPResponse(req, `{"snapshot":{"id":"snap-standard","project_id":"12345678901234567890123456789012","category":"standard","volume_id":"disk-source","encrypted":true,"cmk_id":"`+key+`","encrypt_algorithm":"AES-256"}}`), nil
			}
			if req.URL.Path == "/v1.0/"+project+"/kms/describe-key" && req.Method == http.MethodPost {
				var input struct {
					Key string `json:"key_id"`
				}
				if json.NewDecoder(req.Body).Decode(&input) == nil && input.Key == key {
					return shared.ProviderTestHTTPResponse(req, `{"key_info":{"key_id":"`+key+`","default_key_flag":"0"}}`), nil
				}
			}
		case strings.HasSuffix(host, ".tencentcloudapi.com"):
			switch req.Header.Get("X-TC-Action") {
			case "GetCallerIdentity":
				return shared.ProviderTestHTTPResponse(req, `{"Response":{"AccountId":"123456789"}}`), nil
			case "DescribeDisks":
				return shared.ProviderTestHTTPResponse(req, `{"Response":{"DiskSet":[{"DiskId":"disk-test","InstanceId":"ins-owner","Encrypt":true,"EncryptType":"ENCRYPT_V2","KmsKeyId":"`+key+`"}]}}`), nil
			case "DescribeKey":
				var input struct{ KeyId string }
				if host == "kms.tencentcloudapi.com" && json.NewDecoder(req.Body).Decode(&input) == nil && input.KeyId == key {
					return shared.ProviderTestHTTPResponse(req, `{"Response":{"KeyMetadata":{"KeyId":"`+key+`","Owner":"CBS"}}}`), nil
				}
			case "DescribeSnapshots":
				return shared.ProviderTestHTTPResponse(req, `{"Response":{"SnapshotSet":[{"SnapshotId":"snap-foreign"}]}}`), nil
			}
		case strings.HasSuffix(host, ".volcengineapi.com"):
			switch req.URL.Query().Get("Action") {
			case "GetCallerIdentity":
				return shared.ProviderTestHTTPResponse(req, `{"Result":{"AccountId":123456789}}`), nil
			case "DescribeSnapshots":
				if ebsMode == "direct" {
					return shared.ProviderTestHTTPResponse(req, `{"Result":{"Snapshots":[{"SnapshotId":"snap-test","VolumeId":"vol-source","Encrypted":false}]}}`), nil
				}
				return shared.ProviderTestHTTPResponse(req, `{"Result":{"Snapshots":[{"SnapshotId":"snap-test","VolumeId":"vol-source"}]}}`), nil
			case "DescribeVolumes":
				if ebsMode != "" {
					return shared.ProviderTestHTTPResponse(req, `{"Result":{"Volumes":[{"VolumeId":"vol-encrypted","Encrypted":true,"KMSKeyId":"`+key+`"}]}}`), nil
				}
				return shared.ProviderTestHTTPResponse(req, `{"Result":{"Volumes":[{"VolumeId":"vol-encrypted","InstanceId":"i-owned"}]}}`), nil
			case "GetResource":
				var input struct{ Identifier, TypeName string }
				if err := json.NewDecoder(req.Body).Decode(&input); err != nil {
					return nil, err
				}
				var properties string
				switch input.Identifier + "/" + input.TypeName {
				case "snap-test/Volcengine::StorageEBS::Snapshot":
					properties = `{"SnapshotId":"snap-test","VolumeId":"vol-source"}`
				case "vol-encrypted/Volcengine::StorageEBS::Volume":
					properties = `{"VolumeId":"vol-encrypted","Encrypted":true,"KmsKeyId":"` + key + `","Sensitive":"hidden-key"}`
				default:
					return nil, fmt.Errorf("unexpected CloudControl request: %+v", input)
				}
				return shared.ProviderTestHTTPResponse(req, fmt.Sprintf(`{"ResponseMetadata":{"Region":"cn-beijing"},"Result":{"TypeName":%q,"ResourceDescription":{"Identifier":%q,"Properties":%q}}}`, input.TypeName, input.Identifier, properties)), nil
			case "DescribeKey":
				var input struct{ KeyID string }
				if err := json.NewDecoder(req.Body).Decode(&input); err != nil || input.KeyID != key {
					return nil, fmt.Errorf("unexpected Volcengine KMS request")
				}
				id, name := key, "managed_ebs_key"
				if ebsMode == "managed-ring" {
					name = "service-generated"
				}
				if ebsMode == "foreign-key" {
					id = "different"
				}
				return shared.ProviderTestHTTPResponse(req, fmt.Sprintf(`{"ResponseMetadata":{"Region":"cn-beijing"},"Result":{"Key":{"ID":%q,"KeyName":%q,"Trn":%q}}}`, id, name, "trn:kms:cn-beijing:"+account+":keyrings/demo/keys/"+name)), nil
			case "QueryKeyring":
				if req.Method != "GET" || req.URL.Query().Get("KeyringName") != "demo" {
					return nil, fmt.Errorf("unexpected keyring selector")
				}
				ringType := "ManagedKeyring"
				if ebsMode == "direct" {
					ringType = "CustomKeyring"
				}
				return shared.ProviderTestHTTPResponse(req, `{"Result":{"Keyring":{"KeyringName":"demo","KeyringType":"`+ringType+`","TRN":"trn:kms:cn-beijing:`+account+`:keyrings/demo"}}}`), nil
			case "DescribeResourceType":
				const snapshotType = "Volcengine::StorageEBS::Snapshot"
				if req.URL.Query().Get("TypeName") != snapshotType {
					return nil, fmt.Errorf("unexpected CloudControl schema query: %s", req.URL)
				}
				return shared.ProviderTestHTTPResponse(req, fmt.Sprintf(`{"ResponseMetadata":{"Region":"cn-beijing"},"Result":{"TypeName":%q,"Schema":{"typeName":%q,"properties":{"SnapshotId":{"type":"string"},"KmsKeyId":{"type":"string","description":"hidden-key"}},"writeOnlyProperties":["/properties/KmsKeyId"]}}}`, snapshotType, snapshotType)), nil
			}
		}
		return nil, fmt.Errorf("unexpected disk request: %s %s", req.Method, req.URL)
	})
	base := config.Profile{Credential: config.Credential{Source: "env"}, Scopes: config.Scopes{Accounts: []string{account}}}
	evsProfile := base
	evsProfile.Scopes = config.Scopes{Projects: []string{project}}
	for _, tc := range []struct {
		adapter                     provider.Adapter
		operation, region, kind, id string
		encrypted                   any
		evidence                    string
		manager                     any
	}{
		{contractAdapter(model.ProviderAlibaba, "test", base), provider.AlibabaDiskPostureOperation, "cn-hangzhou", "disk", "d-test", false, "collected", nil},
		{contractAdapter(model.ProviderAlibaba, "test", base), provider.AlibabaDiskPostureOperation, "cn-hangzhou", "disk", "d-missing", nil, "unavailable", nil},
		{contractAdapter(model.ProviderAlibaba, "test", base), provider.AlibabaDiskPostureOperation, "cn-hangzhou", "disk", "d-encrypted", true, "collected", "platform"},
		{contractAdapter(model.ProviderHuawei, "test", evsProfile), provider.HuaweiSnapshotPostureOperation, "cn-north-4", "snapshot", "snap-test", true, "collected", nil},
		{contractAdapter(model.ProviderHuawei, "test", evsProfile), provider.HuaweiSnapshotPostureOperation, "cn-north-4", "snapshot", "snap-standard", true, "collected", "customer"},
		{contractAdapter(model.ProviderTencent, "test", base), provider.TencentDiskPostureOperation, "ap-guangzhou", "disk", "disk-test", true, "collected", "platform"},
		{contractAdapter(model.ProviderVolcengine, "test", base), provider.VolcengineSnapshotPostureOperation, "cn-beijing", "snapshot", "snap-test", nil, "not_collected", nil},
		{contractAdapter(model.ProviderVolcengine, "test", base), provider.VolcengineDiskPostureOperation, "cn-beijing", "disk", "vol-encrypted", true, "collected", "platform"},
	} {
		t.Run(tc.operation+"/"+tc.id, func(t *testing.T) {
			req := provider.NativeRequest{Operation: tc.operation, Region: tc.region, Params: map[string]any{tc.kind + "_id": tc.id}}
			if tc.operation == provider.HuaweiSnapshotPostureOperation {
				req.Params["project_id"] = project
			}
			page, err := tc.adapter.NativeRead(context.Background(), req)
			if err != nil || page.Incomplete != nil || len(page.Rows) != 1 {
				t.Fatalf("unexpected native disk result: %+v, %v", page, err)
			}
			attrs := page.Rows[0]["attributes"].(map[string]any)
			evidence := attrs["evidence"].(map[string]any)
			body, _ := json.Marshal(page.Rows[0])
			if attrs["encrypted"] != tc.encrypted || evidence["encrypted"] != tc.evidence || attrs["encryption_key_manager"] != tc.manager || strings.Contains(string(body), "hidden-key") || strings.Contains(string(body), key) {
				t.Fatalf("unexpected disk evidence: %s", body)
			}
			if tc.id == "snap-standard" && (page.Requests != 3 || attrs["snapshot_category"] != "standard" || attrs["encryption_algorithm"] != "AES-256" || attrs["encryption_key_reference_present"] != true) {
				t.Fatalf("unexpected Huawei standard snapshot metadata: %s, requests=%d", body, page.Requests)
			}
			if tc.operation == provider.VolcengineSnapshotPostureOperation {
				schema, _ := attrs["encryption_schema"].(map[string]string)
				if page.Requests != 4 || evidence["encryption_schema"] != "collected" ||
					schema["encrypted"] != "not_declared" || schema["kms_key_reference"] != "write_only" {
					t.Fatalf("unexpected CloudControl schema evidence: %s, requests=%d", body, page.Requests)
				}
			}
		})
	}
	volc := contractAdapter(model.ProviderVolcengine, "test", base)
	request := provider.NativeRequest{Operation: provider.VolcengineDiskPostureOperation, Region: "cn-beijing", RequestBudget: 3, Params: map[string]any{"disk_id": "vol-encrypted"}}
	page, err := volc.NativeRead(context.Background(), request)
	if err != nil || page.Incomplete == nil || page.Incomplete.Code != "query_budget_exceeded" || len(page.Rows) != 1 || page.Requests != 3 {
		t.Fatalf("Volcengine budget dropped CloudControl evidence: %+v %v", page, err)
	}
	attrs := page.Rows[0]["attributes"].(map[string]any)
	if attrs["encrypted"] != true || attrs["encryption_key_manager"] != nil {
		t.Fatalf("missing key budget produced an incorrect verdict: %+v", attrs)
	}
	for _, tc := range []struct {
		mode     string
		manager  any
		requests int
		partial  bool
	}{
		{"direct", "customer", 4, false}, // Customer key with the same name as the EBS default.
		{"managed-ring", "platform", 4, false},
		{"foreign-key", nil, 3, true},
	} {
		ebsMode = tc.mode
		request.RequestBudget = 4
		page, err := volc.NativeRead(context.Background(), request)
		if err != nil || len(page.Rows) != 1 || page.Requests != tc.requests || (page.Incomplete != nil) != tc.partial {
			t.Fatalf("%s EBS and KMS response: %+v %v", tc.mode, page, err)
		}
		attrs := page.Rows[0]["attributes"].(map[string]any)
		if attrs["encrypted"] != true || attrs["encryption_key_manager"] != tc.manager || strings.Contains(fmt.Sprint(attrs), key) {
			t.Fatalf("%s key ownership: %+v", tc.mode, attrs)
		}
	}
	ebsMode = "direct"
	unencrypted, err := volc.NativeRead(context.Background(), provider.NativeRequest{Operation: provider.VolcengineSnapshotPostureOperation, Region: "cn-beijing", Params: map[string]any{"snapshot_id": "snap-test"}})
	if err != nil || len(unencrypted.Rows) != 1 || unencrypted.Requests != 2 || unencrypted.Rows[0]["attributes"].(map[string]any)["encrypted"] != false {
		t.Fatalf("direct EBS snapshot: %+v %v", unencrypted, err)
	}
	a := contractAdapter(model.ProviderTencent, "test", base)
	if _, err := a.NativeRead(context.Background(), provider.NativeRequest{Operation: provider.TencentSnapshotPostureOperation, Region: "ap-guangzhou", Params: map[string]any{"snapshot_id": "snap-test"}}); !shared.HasProviderErrorCode(err, "invalid_provider_response") {
		t.Fatalf("different snapshot was accepted: %v", err)
	}
}

func TestStorageRejectsForeignScope(t *testing.T) {
	a := contractAdapter(model.ProviderAzure, "test", config.Profile{Scopes: config.Scopes{Subscriptions: []string{"allowed"}}})
	_, err := a.NativeRead(context.Background(), provider.NativeRequest{Operation: "azure.storage.blob_containers.get", Params: map[string]any{"subscription_id": "foreign", "resource_group": "rg", "account": "account", "container": "test"}})
	if err == nil {
		t.Fatal("foreign subscription accepted")
	}
	g := contractAdapter(model.ProviderGCP, "test", config.Profile{Scopes: config.Scopes{Projects: []string{"allowed"}}})
	_, err = g.NativeRead(context.Background(), provider.NativeRequest{Operation: "gcp.storage.buckets.get", Params: map[string]any{"project_id": "foreign", "bucket": "test"}})
	if err == nil {
		t.Fatal("foreign project accepted")
	}
}

func TestObjectScopeDeniedBeforeCredentials(t *testing.T) {
	a := contractAdapter(model.ProviderAzure, "test", config.Profile{Scopes: config.Scopes{Subscriptions: []string{"allowed"}}})
	_, err := a.NativeRead(context.Background(), provider.NativeRequest{Operation: "azure.storage.blobs.list", Params: map[string]any{"subscription_id": "foreign", "resource_group": "rg", "account": "account", "container": "validation"}})
	if !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("foreign subscription: %v", err)
	}
	g := contractAdapter(model.ProviderGCP, "test", config.Profile{Scopes: config.Scopes{Projects: []string{"allowed"}}})
	_, err = g.NativeRead(context.Background(), provider.NativeRequest{Operation: "gcp.storage.objects.list", Params: map[string]any{"project_id": "foreign", "bucket": "bucket"}})
	if !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("foreign project: %v", err)
	}
}
