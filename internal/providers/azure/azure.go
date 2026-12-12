package azure

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"io"
	"net/http"
	"reflect"
	"strings"
	"time"
)

const (
	azureResourcesOperation = "azure.resourcegraph.resources"
	azureMetricsOperation   = "azure.monitor.metrics.list_subscription_scope"
	azureCostsOperation     = "azure.costmanagement.query"
)

type azureCredCacheKey struct {
	source, tenant, clientID, secret string
	factoryPtr                       uintptr
}

type azureAdapter struct {
	name      string
	profile   config.Profile
	router    *providerkit.NativeRouter
	credCache *providerkit.KeyedCache[azureCredCacheKey, azcore.TokenCredential]
}

var newAzureClientSecretCredential = azidentity.NewClientSecretCredential

func newAzureAdapter(name string, p config.Profile) *azureAdapter {
	a := &azureAdapter{
		name:      name,
		profile:   p,
		credCache: &providerkit.KeyedCache[azureCredCacheKey, azcore.TokenCredential]{},
	}
	a.router = a.buildRouter()
	return a
}

func init() {
	provider.RegisterFactory(model.ProviderAzure, func(name string, p config.Profile) (provider.Adapter, error) {
		return newAzureAdapter(name, p), nil
	})
}

func (a *azureAdapter) Provider() model.Provider { return model.ProviderAzure }

func (a *azureAdapter) Profile() string { return a.name }

func (a *azureAdapter) Capabilities() []provider.Capability {
	c := shared.Capabilities(model.ProviderAzure, azureResourcesOperation, azureMetricsOperation, azureCostsOperation, a.profile)
	for i := range c {
		if c[i].Source == model.SourceStorageAccess && (len(a.profile.Scopes.Subscriptions) == 0 || !shared.StorageAccessAllowed(a.profile, "microsoft.storage")) {
			c[i].Status = "not_configured"
		}
		if c[i].Source == model.SourceDatabasePosture && (len(a.profile.Scopes.Subscriptions) == 0 || !shared.DatabasePostureAllowed(a.profile, "dbforpostgresql")) {
			c[i].Status = "not_configured"
		}
		if c[i].Source == model.SourceIAM {
			c[i].Status = "available"
			c[i].Operations = append(c[i].Operations, azureCallerPermissionsOperation, azureRoleAssignmentsAtScope, azureDenyAssignmentsAtScope, provider.AzureProviderOperationsCatalog)
		}
		if c[i].Source == model.SourceMetrics && !shared.HasExactRegion(a.profile.Regions) {
			c[i].Status = "not_configured"
			c[i].Notes = "requires at least one exact profile region for the subscription-scope metrics API"
		}
		if c[i].Source == model.SourceNetworkRules && (len(a.profile.Scopes.Subscriptions) == 0 || !a.allowsNetworkRules()) {
			c[i].Status = "not_configured"
		}
	}
	return c
}

func (a *azureAdapter) ensureRouter() *providerkit.NativeRouter {
	if a.router != nil {
		return a.router
	}
	return a.buildRouter()
}

func (a *azureAdapter) buildRouter() *providerkit.NativeRouter {
	r := providerkit.NewNativeRouter(48)
	r.Register(shared.Operation(azureResourcesOperation, model.ProviderAzure, "resourcegraph", "List Azure resources using exact typed filters", map[string]any{
		"subscriptions":  map[string]any{"type": "array", "items": "string"},
		"resource_type":  map[string]any{"type": "string"},
		"resource_group": map[string]any{"type": "string"},
		"name":           map[string]any{"type": "string"},
		"location":       map[string]any{"type": "string"},
	}), func(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
		return a.readResourceGraph(ctx, req, shared.NativeProductSpec{}, false)
	})
	for _, op := range shared.NativeProductOperations(model.ProviderAzure, "resourcegraph") {
		spec, _ := shared.NativeProductFor(model.ProviderAzure, op.Name)
		r.Register(op, func(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
			return a.readResourceGraph(ctx, req, spec, true)
		})
	}
	shared.RegisterInstanceDetailOperations(r, model.ProviderAzure, a.getVirtualMachineDetail)
	r.Register(shared.AzureDiagnosticSettingsOperation(), a.readDiagnosticSettings)
	r.Register(azureAKSAuditSpec(), a.readAKSAudit)
	r.Register(azureActivityDeliverySpec(), a.readActivityDelivery)
	r.Register(azureActivityArchiveSpec(), a.readActivityArchive)
	r.Register(azureEventHubSpec(), a.readActivityEventHub)
	r.Register(azureAncestorActivitySpec(), a.readAncestorActivitySettings)
	r.Register(azurePostgreSQLSessionsSpec(), func(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
		return a.readPostgreSQLSessions(ctx, req, azurePostgreSQLSessionsSpec())
	})
	r.RegisterMany(shared.AzurePostgreSQLSecurityOperations(), a.readPostgreSQLSecurity)
	r.RegisterMany(azureIAMEvidenceOperations(), a.readAuthorizationEvidence)
	r.RegisterMany(shared.DiskPostureOperations(a.Provider()), a.readDiskPosture)
	r.Register(shared.ObjectACLOperation(a.Provider()), a.readAzurePathACL)
	shared.RegisterDeepDetailOperations(r, model.ProviderAzure, a.readDeepDetail)
	return r
}

func (a *azureAdapter) Operations() []provider.Operation {
	return a.ensureRouter().Operations()
}

func (a *azureAdapter) Readiness(context.Context) model.ProfileStatus {
	return shared.Readiness(a.name, model.ProviderAzure, a.profile, []string{"AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET"})
}

func (a *azureAdapter) Query(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	if req.Source == model.SourceAuditPosture {
		return a.queryAuditPosture(ctx, req)
	}
	if req.Source == model.SourceDatabasePosture {
		return a.listPostgreSQLPosture(ctx, req)
	}
	if req.Source == model.SourceStorageAccess {
		return a.listStorageAccess(ctx, req)
	}
	if req.Source == model.SourceNetworkRules {
		if len(req.Accounts) != 1 {
			return provider.Page{}, &provider.Error{Code: "invalid_scope", Operation: provider.AzureSecurityGroupRulesOperation, Message: "Azure network rules require one subscription per target"}
		}
		return a.listSecurityGroupRules(ctx, req.Accounts[0], req.PageToken)
	}
	if req.Source == model.SourceMetrics {
		return a.queryMetrics(ctx, req)
	}
	if req.Source == model.SourceCosts {
		return a.queryCosts(ctx, req)
	}
	var query string
	switch req.Source {
	case model.SourceResources:
		query = "Resources"
	case model.SourceIAM:
		query = "AuthorizationResources"
	default:
		return provider.Page{}, shared.UnsupportedSource(req.Source, azureResourcesOperation)
	}
	if req.Source != model.SourceIAM && req.Region != "" && req.Region != "*" {
		query += fmt.Sprintf(" | where location =~ '%s'", escapeKQL(req.Region))
	}
	query += " | project id, name, type, location, subscriptionId, resourceGroup, tags, properties"
	subscriptions, err := shared.RestrictValues(a.profile.Scopes.Subscriptions, req.Accounts, azureResourcesOperation, "subscription")
	if err != nil {
		return provider.Page{}, err
	}
	return a.graph(ctx, query, subscriptions, req.PageToken, req.Limit)
}

func (a *azureAdapter) NativeRead(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	return shared.DispatchNative(ctx, a.ensureRouter(), req)
}

func (a *azureAdapter) readResourceGraph(ctx context.Context, req provider.NativeRequest, product shared.NativeProductSpec, productRead bool) (provider.Page, error) {
	if productRead {
		if err := shared.ValidateNativeProductRequest(model.ProviderAzure, req.Operation, req.Params); err != nil {
			return provider.Page{}, err
		}
	}
	subscriptions := a.profile.Scopes.Subscriptions
	if raw, ok := req.Params["subscriptions"]; ok {
		_ = raw
		requested, err := shared.NativeStrings(req.Params, "subscriptions")
		if err != nil {
			if productRead {
				err = shared.AttributeNativeProductError(err, req.Operation)
			}
			return provider.Page{}, err
		}
		subscriptions, err = shared.RestrictValues(a.profile.Scopes.Subscriptions, requested, azureResourcesOperation, "subscription")
		if err != nil {
			if productRead {
				err = shared.AttributeNativeProductError(err, req.Operation)
			}
			return provider.Page{}, err
		}
	}
	query := "Resources"
	if productRead && product.Source == model.SourceIAM {
		query = "AuthorizationResources"
	}
	for param, field := range map[string]string{
		"resource_type": "type",
		"location":      "location",
	} {
		var value string
		var err error
		if param == "location" && product.Source != model.SourceIAM {
			value, err = shared.NativeInventoryRegion(req, param)
			if err == nil && value != "" {
				_, err = shared.ValidateNativeIdentifier(param, value)
			}
		} else {
			value, err = shared.NativeIdentifier(req.Params, param)
		}
		if err != nil {
			if productRead {
				err = shared.AttributeNativeProductError(err, req.Operation)
			}
			return provider.Page{}, err
		}
		if value != "" {
			if param == "location" && len(a.profile.Regions) > 0 && !shared.StringIn(a.profile.Regions, "*") && !shared.StringIn(a.profile.Regions, value) {
				err := &provider.Error{Code: "scope_not_allowed", Operation: azureResourcesOperation, Message: "location is outside the profile allowlist"}
				if productRead {
					return provider.Page{}, shared.AttributeNativeProductError(err, req.Operation)
				}
				return provider.Page{}, err
			}
			query += fmt.Sprintf(" | where %s =~ '%s'", field, escapeKQL(value))
		}
	}
	for param, field := range map[string]string{"resource_group": "resourceGroup", "name": "name"} {
		value, err := shared.NativeLiteral(req.Params, param)
		if err != nil {
			if productRead {
				err = shared.AttributeNativeProductError(err, req.Operation)
			}
			return provider.Page{}, err
		}
		if value != "" {
			query += fmt.Sprintf(" | where %s =~ '%s'", field, escapeKQL(value))
		}
	}
	query += " | project id, name, type, location, subscriptionId, resourceGroup, tags, properties"
	page, err := a.graph(ctx, query, subscriptions, req.PageToken, req.Limit)
	if productRead {
		return shared.CompleteNativeProduct(page, err, product, req.Operation)
	}
	return page, err
}

func (a *azureAdapter) tokenCredential() (azcore.TokenCredential, error) {
	key := azureCredCacheKey{
		source:     a.profile.Credential.Source,
		factoryPtr: reflect.ValueOf(newAzureClientSecretCredential).Pointer(),
	}
	if a.profile.Credential.Source == "env" {
		key.tenant = shared.EnvValue(a.profile, "AZURE_TENANT_ID", "AZURE_TENANT_ID")
		key.clientID = shared.EnvValue(a.profile, "AZURE_CLIENT_ID", "AZURE_CLIENT_ID")
		key.secret = shared.EnvValue(a.profile, "AZURE_CLIENT_SECRET", "AZURE_CLIENT_SECRET")
		if key.tenant == "" || key.clientID == "" || key.secret == "" {
			return nil, &provider.Error{Code: "missing_credentials", Operation: azureResourcesOperation, Message: "Azure credential environment variables are not set"}
		}
	}
	load := func() (azcore.TokenCredential, error) {
		if a.profile.Credential.Source == "env" {
			return newAzureClientSecretCredential(key.tenant, key.clientID, key.secret, nil)
		}
		return azidentity.NewDefaultAzureCredential(nil)
	}
	if a.credCache == nil {
		return load()
	}
	return a.credCache.GetOrLoad(key, load)
}

func (a *azureAdapter) graph(ctx context.Context, query string, subscriptions []string, pageToken string, limit int) (provider.Page, error) {
	token, err := a.accessToken(ctx, azureResourcesOperation)
	if err != nil {
		return provider.Page{}, err
	}
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	body := map[string]any{"query": query, "options": map[string]any{"$top": limit, "resultFormat": "objectArray"}}
	if len(subscriptions) > 0 {
		body["subscriptions"] = subscriptions
	}
	if pageToken != "" {
		body["options"].(map[string]any)["$skipToken"] = pageToken
	}
	encoded, _ := json.Marshal(body)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01", bytes.NewReader(encoded))
	if err != nil {
		return provider.Page{}, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := providerkit.SafeHTTPClient().Do(request)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "azure_api_error", Operation: azureResourcesOperation, Message: err.Error(), Retryable: true}
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		data, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		return provider.Page{}, &provider.Error{Code: "azure_api_error", Operation: azureResourcesOperation, Message: fmt.Sprintf("HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(data))), Retryable: response.StatusCode == 429 || response.StatusCode >= 500}
	}
	var result struct {
		Data            []map[string]any `json:"data"`
		SkipToken       string           `json:"$skipToken"`
		TotalRecords    int              `json:"totalRecords"`
		ResultTruncated any              `json:"resultTruncated"`
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 16<<20))
	decoder.UseNumber()
	if err := decoder.Decode(&result); err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: azureResourcesOperation, Message: err.Error()}
	}
	if result.Data == nil {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: azureResourcesOperation, Message: "Resource Graph omitted the result array"}
	}
	rows := make([]map[string]any, 0, len(result.Data))
	now := time.Now().UTC()
	for _, item := range result.Data {
		rows = append(rows, a.azureRow(item, now))
	}
	page := provider.Page{Rows: rows, NextToken: result.SkipToken, Scanned: len(rows), Requests: 1}
	// totalRecords covers the whole query, so only compare it to the first page.
	truncated := strings.EqualFold(shared.StringValue(result.ResultTruncated), "true")
	if page.NextToken == "" && (truncated || pageToken == "" && result.TotalRecords > len(rows)) {
		page.Incomplete = &provider.Error{Code: "upstream_result_limit", Operation: azureResourcesOperation, Message: "Resource Graph truncated the result without a continuation"}
	}
	return page, nil
}

func (a *azureAdapter) accessToken(ctx context.Context, operation string) (string, error) {
	return a.tokenForScope(ctx, operation, "https://management.azure.com/.default")
}

func (a *azureAdapter) tokenForScope(ctx context.Context, operation, scope string) (string, error) {
	cred, err := a.tokenCredential()
	if err != nil {
		return "", &provider.Error{Code: "authentication_error", Operation: operation, Message: err.Error()}
	}
	access, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{scope}})
	if err != nil {
		return "", &provider.Error{Code: "authentication_error", Operation: operation, Message: err.Error()}
	}
	return access.Token, nil
}

func (a *azureAdapter) azureRow(item map[string]any, observed time.Time) map[string]any {
	id := shared.StringValue(item["id"])
	nativeType := shared.StringValue(item["type"])
	name := shared.StringValue(item["name"])
	location := shared.StringValue(item["location"])
	subscription := shared.StringValue(item["subscriptionId"])
	service := strings.Split(nativeType, "/")[0]
	row := shared.BaseRow(model.ProviderAzure, a.name, id, name, service, nativeType, location, subscription, observed)
	scope := row["scope"].(map[string]any)
	scope["subscription_id"] = subscription
	scope["resource_group_id"] = shared.StringValue(item["resourceGroup"])
	if tags, ok := item["tags"].(map[string]any); ok {
		row["tags"] = tags
	}
	if properties, ok := item["properties"].(map[string]any); ok {
		row["state"] = firstString(properties, "provisioningState", "status", "state")
		if strings.Contains(strings.ToLower(nativeType), "roleassignments") {
			row["domain"] = "iam"
			row["kind"] = "binding"
			row["principal"] = shared.StringValue(properties["principalId"])
			row["principal_type"] = shared.StringValue(properties["principalType"])
			row["roles"] = []string{shared.StringValue(properties["roleDefinitionId"])}
			row["resource_id"] = shared.StringValue(properties["scope"])
		}
	}
	native := row["native"].(map[string]any)
	native["type"] = nativeType
	native["resource_group"] = shared.StringValue(item["resourceGroup"])
	return row
}

func escapeKQL(value string) string {
	return strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(value)
}

func firstString(values map[string]any, keys ...string) string {
	for _, key := range keys {
		if value := shared.StringValue(values[key]); value != "" {
			return value
		}
	}
	return ""
}
