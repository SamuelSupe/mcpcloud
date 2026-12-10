package azure

import (
	"context"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

type r2AzureRT func(*http.Request) (*http.Response, error)

func (f r2AzureRT) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type r2StaticTokenCred struct{}

func (r2StaticTokenCred) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "fake-token"}, nil
}

func TestAzureRejectsDotDotTraversalAndEnforcesServiceAllowlist(t *testing.T) {
	const sub = "11111111-1111-1111-1111-111111111111"
	a := newAzureAdapter("az-sec", config.Profile{
		Provider:   model.ProviderAzure,
		Credential: config.Credential{Source: "env"},
		Scopes:     config.Scopes{Subscriptions: []string{sub}},
		Regions:    []string{"eastus"},
		Services:   []string{"compute"},
	})

	traversalCases := []provider.NativeRequest{
		{Operation: "azure.compute.virtual_machines.get", Region: "eastus", Params: map[string]any{"subscription_id": sub, "resource_group": "..", "name": "vm1"}},
		{Operation: "azure.compute.virtual_machines.get", Region: "eastus", Params: map[string]any{"subscription_id": sub, "resource_group": "rg1", "name": ".."}},
		{Operation: "azure.dbforpostgresql.flexible_servers.get", Region: "eastus", Params: map[string]any{"subscription_id": sub, "resource_group": "..", "name": "pg1"}},
		{Operation: "azure.containerservice.managed_clusters.get", Region: "eastus", Params: map[string]any{"subscription_id": sub, "resource_group": "rg1", "name": "."}},
		{Operation: "azure.containerservice.agent_pools.list", Region: "eastus", Params: map[string]any{"subscription_id": sub, "resource_group": "rg1", "cluster": ".."}},
	}
	for _, req := range traversalCases {
		if _, err := a.NativeRead(context.Background(), req); !shared.HasProviderErrorCode(err, "invalid_parameter") {
			t.Fatalf("%s dot-dot traversal err = %v, want invalid_parameter", req.Operation, err)
		}
	}

	serviceCases := []provider.NativeRequest{
		{Operation: azureRoleDefinitionEvidence, Params: map[string]any{"resource_id": "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleDefinitions/22222222-2222-2222-2222-222222222222"}},
		{Operation: azureRoleAssignmentEvidence, Params: map[string]any{"resource_id": "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleAssignments/22222222-2222-2222-2222-222222222222"}},
		{Operation: shared.AzureAuditOperation, Params: map[string]any{"resource_id": "/subscriptions/" + sub}},
	}
	for _, req := range serviceCases {
		if _, err := a.NativeRead(context.Background(), req); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
			t.Fatalf("%s disallowed service err = %v, want scope_not_allowed", req.Operation, err)
		}
	}
}

func TestAzureNodePoolsEnforcesRequestBudgetAndContinuationVersion(t *testing.T) {
	t.Setenv("AZURE_TENANT_ID", "t")
	t.Setenv("AZURE_CLIENT_ID", "c")
	t.Setenv("AZURE_CLIENT_SECRET", "s")
	prevCred := newAzureClientSecretCredential
	t.Cleanup(func() { newAzureClientSecretCredential = prevCred })
	newAzureClientSecretCredential = func(string, string, string, *azidentity.ClientSecretCredentialOptions) (*azidentity.ClientSecretCredential, error) {
		return nil, nil
	}

	const sub = "11111111-1111-1111-1111-111111111111"
	orig := http.DefaultClient.Transport
	t.Cleanup(func() { http.DefaultClient.Transport = orig })

	var calls atomic.Int32
	http.DefaultClient.Transport = r2AzureRT(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		if strings.HasSuffix(req.URL.Path, "/managedClusters/aks1") {
			return &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"id":"/subscriptions/` + sub + `/resourceGroups/rg1/providers/Microsoft.ContainerService/managedClusters/aks1","location":"eastus"}`)),
			}, nil
		}
		// Page 1 returns a NextLink with a bad api-version or another page.
		next := "https://management.azure.com" + req.URL.Path + "?api-version=2025-10-01&$skiptoken=p2"
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"value":[],"nextLink":"` + next + `"}`)),
		}, nil
	})

	a := newAzureAdapter("az-budget", config.Profile{
		Provider:   model.ProviderAzure,
		Credential: config.Credential{Source: "env"},
		Scopes:     config.Scopes{Subscriptions: []string{sub}},
		Regions:    []string{"eastus"},
	})
	// Prime credential cache with static token cred.
	key := azureCredCacheKey{
		source:     "env",
		tenant:     "t",
		clientID:   "c",
		secret:     "s",
		factoryPtr: reflect.ValueOf(newAzureClientSecretCredential).Pointer(),
	}
	_, _ = a.credCache.GetOrLoad(key, func() (azcore.TokenCredential, error) {
		return r2StaticTokenCred{}, nil
	})

	_, err := a.NativeRead(context.Background(), provider.NativeRequest{
		Operation:     "azure.containerservice.agent_pools.list",
		Region:        "eastus",
		RequestBudget: 2,
		Params:        map[string]any{"subscription_id": sub, "resource_group": "rg1", "cluster": "aks1"},
	})
	if !shared.HasProviderErrorCode(err, "query_budget_exceeded") {
		t.Fatalf("agent_pools budget err = %v, want query_budget_exceeded", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("agent_pools issued %d HTTP calls under RequestBudget=2, want 2", calls.Load())
	}

	// Verify AKS audit still succeeds with Services: ["kubernetes"] even though direct list_diagnostic_settings requires logging/monitor.
	aksAdapter := newAzureAdapter("az-aks", config.Profile{
		Provider:   model.ProviderAzure,
		Credential: config.Credential{Source: "env"},
		Scopes:     config.Scopes{Subscriptions: []string{sub}},
		Regions:    []string{"eastus"},
		Services:   []string{"kubernetes"},
	})
	_, _ = aksAdapter.credCache.GetOrLoad(key, func() (azcore.TokenCredential, error) {
		return r2StaticTokenCred{}, nil
	})
	http.DefaultClient.Transport = r2AzureRT(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"value":[]}`)),
		}, nil
	})
	page, err := aksAdapter.NativeRead(context.Background(), provider.NativeRequest{
		Operation: azureAKSAuditOperation,
		Params:    map[string]any{"resource_id": "/subscriptions/" + sub + "/resourceGroups/rg1/providers/Microsoft.ContainerService/managedClusters/aks1"},
	})
	if err != nil || page.Requests != 1 {
		t.Fatalf("AKS audit with Services=[kubernetes] failed: page=%+v err=%v", page, err)
	}
}
