package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	gcpResourcesOperation = "gcp.cloudasset.search_all_resources"
	gcpIAMOperation       = "gcp.cloudasset.search_all_iam_policies"
	gcpMetricsOperation   = "gcp.monitoring.time_series.list"
	gcpCostsOperation     = "gcp.bigquery.billing_export.query"
)

var gcpScopePattern = regexp.MustCompile(`^(projects|folders|organizations)/[A-Za-z0-9][A-Za-z0-9._:-]*$`)

var gcpIdentifierPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*$`)

func validGCPIdentifier(value string) bool {
	return len(value) <= 1024 && gcpIdentifierPattern.MatchString(value)
}

type gcpClientKey struct {
	source   string
	credPath string
}

type gcpAdapter struct {
	name        string
	profile     config.Profile
	router      *providerkit.NativeRouter
	clientCache *providerkit.KeyedCache[gcpClientKey, *http.Client]
}

func newGCPAdapter(name string, p config.Profile) *gcpAdapter {
	a := &gcpAdapter{
		name:        name,
		profile:     p,
		clientCache: &providerkit.KeyedCache[gcpClientKey, *http.Client]{},
	}
	a.router = a.buildRouter()
	return a
}

func init() {
	provider.RegisterFactory(model.ProviderGCP, func(name string, p config.Profile) (provider.Adapter, error) {
		if configured := p.Options["asset_scope"]; configured != "" && !gcpScopePattern.MatchString(configured) {
			return nil, fmt.Errorf("options.asset_scope is invalid")
		}
		for _, folder := range gcpAuditFolderIDs(p.Options["audit_folder_ids"]) {
			if !gcpAuditNumericID(folder) {
				return nil, fmt.Errorf("options.audit_folder_ids requires comma-separated numeric folder IDs")
			}
		}
		if p.Options["asset_scope"] == "" && len(p.Scopes.Organizations) == 0 && len(p.Scopes.Projects) == 0 {
			return nil, fmt.Errorf("an asset_scope, organization, or project is required")
		}
		if table := p.Options["billing_table"]; table != "" {
			parts := strings.Split(table, ".")
			if len(parts) != 3 || !validGCPIdentifier(parts[0]) || !validGCPIdentifier(parts[1]) || !validGCPIdentifier(parts[2]) {
				return nil, fmt.Errorf("options.billing_table must be project.dataset.table using valid identifiers")
			}
		}
		for _, key := range []string{"billing_project", "billing_location"} {
			if value := p.Options[key]; value != "" && !validGCPIdentifier(value) {
				return nil, fmt.Errorf("options.%s is invalid", key)
			}
		}
		return newGCPAdapter(name, p), nil
	})
}

func (a *gcpAdapter) Provider() model.Provider { return model.ProviderGCP }

func (a *gcpAdapter) Profile() string { return a.name }

func (a *gcpAdapter) Capabilities() []provider.Capability {
	c := shared.Capabilities(model.ProviderGCP, gcpResourcesOperation, gcpMetricsOperation, gcpCostsOperation, a.profile)
	for i := range c {
		if c[i].Source == model.SourceIAM {
			c[i].Operations = append([]string{gcpIAMOperation, gcpCustomRoleOperation, provider.GCPPredefinedRoleOperation, gcpProjectPermissionOperation, gcpResourcePermissionOperation, gcpPermissionCatalogOperation}, shared.NativeProductOperationNames(model.ProviderGCP, model.SourceIAM)...)
			c[i].Status = "available"
		}
		if c[i].Source == model.SourceMetrics && !a.hasProjectScope() {
			c[i].Status = "not_configured"
			c[i].Notes = "requires a project in scopes.projects or a project-level options.asset_scope"
		}
		if c[i].Source == model.SourceNetworkRules && (!a.hasProjectScope() || !a.allowsNetworkRules()) {
			c[i].Status = "not_configured"
		}
		if c[i].Source == model.SourceStorageAccess && (!a.hasProjectScope() || !shared.StorageAccessAllowed(a.profile, "storage")) {
			c[i].Status = "not_configured"
			c[i].Notes = "requires an explicit project and a profile that allows storage"
		}
		if c[i].Source == model.SourceDatabasePosture && (!a.hasProjectScope() || !shared.DatabasePostureAllowed(a.profile, "sqladmin")) {
			c[i].Status = "not_configured"
		}
		if c[i].Source == model.SourceCosts && a.profile.Options["billing_table"] == "" {
			c[i].Status = "not_configured"
			c[i].Notes = "requires options.billing_table pointing to a preconfigured standard Billing Export table"
		} else if c[i].Source == model.SourceCosts && !a.hasProjectScope() {
			c[i].Status = "not_configured"
			c[i].Notes = "requires scopes.projects or a project-level options.asset_scope to filter Billing Export rows"
		}
	}
	return c
}

func (a *gcpAdapter) ensureRouter() *providerkit.NativeRouter {
	if a.router != nil {
		return a.router
	}
	return a.buildRouter()
}

func (a *gcpAdapter) buildRouter() *providerkit.NativeRouter {
	r := providerkit.NewNativeRouter(48)
	r.Register(shared.Operation(gcpResourcesOperation, model.ProviderGCP, "cloudasset", "List resources in an allowed project, folder, or organization", map[string]any{"scope": map[string]any{"type": "string"}}), a.readCloudAsset)
	r.Register(shared.Operation(gcpIAMOperation, model.ProviderGCP, "cloudasset", "List IAM policies in an allowed project, folder, or organization", map[string]any{"scope": map[string]any{"type": "string"}}), a.readCloudAsset)
	shared.RegisterProductOperations(r, model.ProviderGCP, "cloudasset", func(ctx context.Context, req provider.NativeRequest, product shared.NativeProductSpec) (provider.Page, error) {
		if product.Source == model.SourceIAM {
			req.Operation = gcpIAMOperation
		} else {
			req.Operation = gcpResourcesOperation
		}
		return a.readCloudAsset(ctx, req)
	})
	shared.RegisterInstanceDetailOperations(r, model.ProviderGCP, func(ctx context.Context, req provider.NativeRequest, detail shared.InstanceDetailSpec) (provider.Page, error) {
		if err := shared.ValidateInstanceDetailRequest(detail, req); err != nil {
			return provider.Page{}, err
		}
		return a.readScopedDetail(ctx, req, func(scoped *gcpAdapter, req provider.NativeRequest) (provider.Page, error) {
			return scoped.getInstanceDetail(ctx, req, detail)
		})
	})
	r.Register(shared.GcpProjectAuditOperation(), a.readProjectAuditConfig)
	r.Register(shared.GcpParentAuditOperation(), a.readProjectAuditConfig)
	r.Register(a.gcpEffectiveProjectAuditOperation(), a.readEffectiveProjectAudit)
	r.Register(shared.GcpSQLBackupPlansSpec(), a.readSQLBackupPlans)
	r.Register(gcpCustomRoleEvidenceOperation(), a.readRoleDefinition)
	r.Register(gcpPredefinedRoleEvidenceOperation(), a.readRoleDefinition)
	r.Register(gcpProjectPermissionSpec(), a.troubleshootIAMPermission)
	r.Register(gcpResourcePermissionSpec(), a.troubleshootIAMPermission)
	r.Register(gcpPermissionCatalogSpec(), a.queryTestablePermissions)
	r.Register(gcpConnectivityEvidenceSpec(), a.readConnectivityEvidence)
	r.RegisterMany(gcpVaultOperations(), a.readBackupVaultEvidence)
	r.Register(shared.ObjectACLOperation(model.ProviderGCP), a.readObjectACL)
	r.RegisterMany(shared.DiskPostureOperations(a.Provider()), a.readDiskPosture)
	shared.RegisterDeepDetailOperations(r, model.ProviderGCP, func(ctx context.Context, req provider.NativeRequest, detail shared.DeepDetailSpec) (provider.Page, error) {
		if err := shared.ValidateDeepDetailRequest(detail, req); err != nil {
			return provider.Page{}, err
		}
		if req.Operation == provider.GCPBucketAccessOperation {
			return a.readGCPBucketAccess(ctx, req)
		}
		return a.readScopedDetail(ctx, req, func(scoped *gcpAdapter, req provider.NativeRequest) (provider.Page, error) {
			return scoped.readDeepDetail(ctx, req, detail)
		})
	})
	return r
}

func (a *gcpAdapter) Operations() []provider.Operation {
	return a.ensureRouter().Operations()
}

func (a *gcpAdapter) Readiness(context.Context) model.ProfileStatus {
	return shared.Readiness(a.name, model.ProviderGCP, a.profile, []string{"GOOGLE_APPLICATION_CREDENTIALS"})
}

func (a *gcpAdapter) Query(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	if req.Source == model.SourceAuditPosture {
		return a.queryAuditPosture(ctx, req)
	}
	if req.Region != "" && req.Region != "*" && !shared.CloudRegionPattern.MatchString(req.Region) {
		return provider.Page{}, &provider.Error{Code: "invalid_scope", Operation: gcpResourcesOperation, Message: "GCP region is not a valid region identifier"}
	}
	scopeOverride := ""
	if len(req.Accounts) > 1 {
		return provider.Page{}, &provider.Error{Code: "invalid_scope", Operation: gcpResourcesOperation, Message: "GCP queries accept one project, folder, or organization scope per target"}
	}
	if len(req.Accounts) == 1 {
		scopeOverride = req.Accounts[0]
		if !strings.Contains(scopeOverride, "/") {
			scopeOverride = "projects/" + scopeOverride
		}
	}
	scope, err := a.scope(scopeOverride)
	if err != nil {
		return provider.Page{}, err
	}
	switch req.Source {
	case model.SourceDatabasePosture:
		return a.listCloudSQLPosture(ctx, scope, req)
	case model.SourceResources:
		return a.searchResources(ctx, scope, req.Region, req.PageToken, req.Limit)
	case model.SourceIAM:
		return a.searchIAM(ctx, scope, req.PageToken, req.Limit)
	case model.SourceNetworkRules:
		if !strings.HasPrefix(scope, "projects/") {
			return provider.Page{}, &provider.Error{Code: "capability_unavailable", Operation: provider.GCPFirewallRulesOperation, Message: "GCP network rules require an explicit configured project"}
		}
		return a.listFirewallRules(ctx, scope, req.PageToken, req.Limit)
	case model.SourceStorageAccess:
		if !strings.HasPrefix(scope, "projects/") {
			return provider.Page{}, &provider.Error{Code: "capability_unavailable", Operation: provider.GCPStorageAccessOperation, Message: "GCP storage access requires an explicit configured project"}
		}
		return a.listGCPStorageAccess(ctx, scope, req)
	case model.SourceMetrics:
		if !strings.HasPrefix(scope, "projects/") {
			return provider.Page{}, &provider.Error{Code: "capability_unavailable", Operation: gcpMetricsOperation, Message: "GCP Monitoring requires a project scope"}
		}
		return a.queryMetrics(ctx, scope, req)
	case model.SourceCosts:
		if !strings.HasPrefix(scope, "projects/") {
			return provider.Page{}, &provider.Error{Code: "invalid_scope", Operation: gcpCostsOperation, Message: "GCP cost account scopes must identify projects"}
		}
		return a.queryCosts(ctx, scope, req)
	default:
		return provider.Page{}, shared.UnsupportedSource(req.Source, gcpResourcesOperation)
	}
}

func (a *gcpAdapter) NativeRead(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	return shared.DispatchNative(ctx, a.ensureRouter(), req)
}

func (a *gcpAdapter) readCloudAsset(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	scopeParam, err := shared.NativeString(req.Params, "scope")
	if err != nil {
		return provider.Page{}, err
	}
	scope, err := a.scope(scopeParam)
	if err != nil {
		return provider.Page{}, err
	}
	switch req.Operation {
	case gcpResourcesOperation:
		return a.searchResources(ctx, scope, req.Region, req.PageToken, req.Limit)
	case gcpIAMOperation:
		return a.searchIAM(ctx, scope, req.PageToken, req.Limit)
	default:
		return provider.Page{}, &provider.Error{Code: "operation_not_allowed", Operation: req.Operation, Message: "operation is not registered"}
	}
}

func (a *gcpAdapter) hasProjectScope() bool {
	if strings.HasPrefix(a.profile.Options["asset_scope"], "projects/") {
		return true
	}
	return len(a.profile.Scopes.Projects) > 0
}

func (a *gcpAdapter) scope(override string) (string, error) {
	allowed := a.configuredScopes()
	if override != "" {
		if !gcpScopePattern.MatchString(override) {
			return "", fmt.Errorf("invalid GCP asset scope")
		}
		for _, candidate := range allowed {
			if override == candidate {
				return override, nil
			}
		}
		return "", &provider.Error{Code: "scope_not_allowed", Operation: gcpResourcesOperation, Message: "GCP asset scope is outside the profile allowlist"}
	}
	if len(allowed) > 0 {
		return allowed[0], nil
	}
	return "", &provider.Error{Code: "missing_scope", Operation: gcpResourcesOperation, Message: "GCP profile requires options.asset_scope, an organization, or a project"}
}

func (a *gcpAdapter) configuredScopes() []string {
	var scopes []string
	if configured := a.profile.Options["asset_scope"]; configured != "" && gcpScopePattern.MatchString(configured) {
		scopes = append(scopes, configured)
	}
	for _, organization := range a.profile.Scopes.Organizations {
		scopes = append(scopes, "organizations/"+organization)
	}
	for _, project := range a.profile.Scopes.Projects {
		scopes = append(scopes, "projects/"+project)
	}
	return scopes
}

func (a *gcpAdapter) httpClient(ctx context.Context) (*http.Client, error) {
	// Cloud Asset requires cloud-platform; IAM still restricts the account to reads.
	key := gcpClientKey{source: a.profile.Credential.Source}
	if a.profile.Credential.Source == "env" {
		key.credPath = shared.EnvValue(a.profile, "GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_APPLICATION_CREDENTIALS")
		if key.credPath == "" {
			return nil, &provider.Error{Code: "missing_credentials", Operation: gcpResourcesOperation, Message: "GOOGLE_APPLICATION_CREDENTIALS is not set"}
		}
	}
	load := func(_ context.Context) (*http.Client, error) {
		scopes := []string{"https://www.googleapis.com/auth/cloud-platform"}
		var credentials *google.Credentials
		var err error
		if a.profile.Credential.Source == "env" {
			data, readErr := os.ReadFile(key.credPath)
			if readErr != nil {
				return nil, &provider.Error{Code: "authentication_error", Operation: gcpResourcesOperation, Message: "credential file referenced by the environment could not be read"}
			}
			credentials, err = google.CredentialsFromJSON(context.Background(), data, scopes...)
		} else {
			credentials, err = google.FindDefaultCredentialsWithParams(context.Background(), google.CredentialsParams{Scopes: scopes})
		}
		if err != nil {
			return nil, &provider.Error{Code: "authentication_error", Operation: gcpResourcesOperation, Message: err.Error()}
		}
		return &http.Client{
			Transport:     &oauth2.Transport{Source: credentials.TokenSource, Base: providerkit.SafeHTTPClient().Transport},
			CheckRedirect: providerkit.NoRedirect,
		}, nil
	}
	if a.clientCache == nil {
		return load(ctx)
	}
	client, _, err := a.clientCache.GetOrLoadContext(ctx, key, load)
	return client, err
}

func gcpRegionForLocation(location string) string {
	index := strings.LastIndex(location, "-")
	if index > 0 && len(location)-index == 2 && location[index+1] >= 'a' && location[index+1] <= 'z' && location[index-1] >= '0' && location[index-1] <= '9' {
		return location[:index]
	}
	return location
}

func gcpProjectForScope(scope, reportedProject string) string {
	// Project-scoped Cloud Asset responses use a numeric project number.
	// The request is already restricted to the configured project ID.
	if strings.HasPrefix(scope, "projects/") {
		return strings.TrimPrefix(scope, "projects/")
	}
	return strings.TrimPrefix(reportedProject, "projects/")
}

type gcpResourceResponse struct {
	Results []struct {
		Name         string            `json:"name"`
		AssetType    string            `json:"assetType"`
		Project      string            `json:"project"`
		Folders      []string          `json:"folders"`
		Organization string            `json:"organization"`
		DisplayName  string            `json:"displayName"`
		Description  string            `json:"description"`
		Location     string            `json:"location"`
		Labels       map[string]string `json:"labels"`
		CreateTime   string            `json:"createTime"`
		UpdateTime   string            `json:"updateTime"`
		State        string            `json:"state"`
	} `json:"results"`
	NextPageToken string `json:"nextPageToken"`
}

type gcpIAMResponse struct {
	Results []struct {
		Resource     string   `json:"resource"`
		AssetType    string   `json:"assetType"`
		Project      string   `json:"project"`
		Folders      []string `json:"folders"`
		Organization string   `json:"organization"`
		Policy       struct {
			Bindings []struct {
				Role      string         `json:"role"`
				Members   []string       `json:"members"`
				Condition map[string]any `json:"condition"`
			} `json:"bindings"`
		} `json:"policy"`
	} `json:"results"`
	NextPageToken string `json:"nextPageToken"`
}

func (a *gcpAdapter) searchResources(ctx context.Context, scope, region, pageToken string, limit int) (provider.Page, error) {
	var response gcpResourceResponse
	query := ""
	if region != "" && region != "*" {
		query = "location:" + region
	}
	if err := a.get(ctx, scope, "searchAllResources", query, pageToken, limit, &response); err != nil {
		return provider.Page{}, err
	}
	rows := make([]map[string]any, 0, len(response.Results))
	now := time.Now().UTC()
	for _, resource := range response.Results {
		name := resource.DisplayName
		if name == "" {
			name = shared.LastName(resource.Name)
		}
		service := gcpService(resource.AssetType)
		project := gcpProjectForScope(scope, resource.Project)
		row := shared.BaseRow(model.ProviderGCP, a.name, resource.Name, name, service, resource.AssetType, gcpRegionForLocation(resource.Location), project, now)
		if row["region"] != resource.Location {
			row["zone"] = resource.Location
		}
		row["state"] = resource.State
		tags := map[string]any{}
		for k, v := range resource.Labels {
			tags[k] = v
		}
		row["tags"] = tags
		scopeMap := row["scope"].(map[string]any)
		scopeMap["project_id"] = project
		scopeMap["organization_id"] = strings.TrimPrefix(resource.Organization, "organizations/")
		scopeMap["folder_ids"] = resource.Folders
		if parsed, err := time.Parse(time.RFC3339, resource.CreateTime); err == nil {
			row["created_at"] = parsed.UTC().Format(time.RFC3339Nano)
		}
		if parsed, err := time.Parse(time.RFC3339, resource.UpdateTime); err == nil {
			row["updated_at"] = parsed.UTC().Format(time.RFC3339Nano)
		}
		native := row["native"].(map[string]any)
		native["asset_type"] = resource.AssetType
		native["reported_project"] = resource.Project
		native["description"] = resource.Description
		native["folders"] = resource.Folders
		rows = append(rows, row)
	}
	return provider.Page{Rows: rows, NextToken: response.NextPageToken, Scanned: len(rows), Requests: 1}, nil
}

func (a *gcpAdapter) searchIAM(ctx context.Context, scope, pageToken string, limit int) (provider.Page, error) {
	var response gcpIAMResponse
	if err := a.get(ctx, scope, "searchAllIamPolicies", "", pageToken, limit, &response); err != nil {
		return provider.Page{}, err
	}
	now := time.Now().UTC()
	var rows []map[string]any
	for _, result := range response.Results {
		for _, binding := range result.Policy.Bindings {
			for _, member := range binding.Members {
				project := gcpProjectForScope(scope, result.Project)
				row := shared.BaseRow(model.ProviderGCP, a.name, result.Resource, shared.LastName(result.Resource), "iam", result.AssetType, "", project, now)
				row["domain"] = "iam"
				row["kind"] = "binding"
				row["id"] = result.Resource + "#" + binding.Role + "#" + member
				row["resource_id"] = result.Resource
				row["principal"] = member
				row["principal_type"] = strings.SplitN(member, ":", 2)[0]
				row["roles"] = []string{binding.Role}
				row["condition"] = binding.Condition
				scopeMap := row["scope"].(map[string]any)
				scopeMap["project_id"] = project
				scopeMap["organization_id"] = strings.TrimPrefix(result.Organization, "organizations/")
				scopeMap["folder_ids"] = result.Folders
				native := row["native"].(map[string]any)
				native["asset_type"] = result.AssetType
				native["folders"] = result.Folders
				rows = append(rows, row)
			}
		}
	}
	return provider.Page{Rows: rows, NextToken: response.NextPageToken, Scanned: len(rows), Requests: 1}, nil
}

func (a *gcpAdapter) get(ctx context.Context, scope, method, query, pageToken string, limit int, target any) error {
	client, err := a.httpClient(ctx)
	if err != nil {
		return err
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	endpoint := "https://cloudasset.googleapis.com/v1/" + scope + ":" + method
	values := url.Values{"pageSize": []string{fmt.Sprint(limit)}}
	if query != "" {
		values.Set("query", query)
	}
	if pageToken != "" {
		values.Set("pageToken", pageToken)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+values.Encode(), nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return &provider.Error{Code: "gcp_api_error", Operation: "gcp.cloudasset." + method, Message: err.Error(), Retryable: true}
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		return &provider.Error{Code: "gcp_api_error", Operation: "gcp.cloudasset." + method, Message: fmt.Sprintf("HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(body))), Retryable: response.StatusCode == 429 || response.StatusCode >= 500}
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 16<<20)).Decode(target); err != nil {
		return &provider.Error{Code: "invalid_provider_response", Operation: "gcp.cloudasset." + method, Message: err.Error()}
	}
	return nil
}

func gcpService(assetType string) string {
	parts := strings.Split(assetType, "/")
	if len(parts) > 0 {
		return strings.TrimSuffix(parts[0], ".googleapis.com")
	}
	return "cloudasset"
}
