package provider

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/lazyregexp"
	"github.com/SamuelSupe/cloudinquire/internal/model"
)

const (
	HuaweiIAMPolicyVersionOperation       = "huawei.iam.get_policy_version_evidence"
	HuaweiIAMAuthorizationSchemaOperation = "huawei.iam.get_authorization_schema"
)

var regionPattern = lazyregexp.New(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

type scopedAdapter struct {
	Adapter
	profile         config.Profile
	regionWildcard  bool
	regionSet       map[string]struct{}
	serviceWildcard bool
	serviceSet      map[string]struct{}
}

func newScopedAdapter(adapter Adapter, profile config.Profile) Adapter {
	sa := &scopedAdapter{
		Adapter:         adapter,
		profile:         profile,
		regionWildcard:  len(profile.Regions) == 0 || contains(profile.Regions, "*"),
		serviceWildcard: len(profile.Services) == 0 || contains(profile.Services, "*"),
	}
	if !sa.regionWildcard {
		sa.regionSet = make(map[string]struct{}, len(profile.Regions))
		for _, r := range profile.Regions {
			sa.regionSet[r] = struct{}{}
		}
	}
	if !sa.serviceWildcard {
		sa.serviceSet = make(map[string]struct{}, len(profile.Services))
		for _, s := range profile.Services {
			sa.serviceSet[s] = struct{}{}
		}
	}
	return sa
}

func (a *scopedAdapter) ConfiguredRegions() []string {
	if contains(a.profile.Regions, "*") {
		return nil
	}
	return append([]string(nil), a.profile.Regions...)
}

// TargetRegions returns the regions that require separate provider calls. Cost
// APIs, global IAM endpoints, and GCP Monitoring are queried once; the engine
// applies an explicit DSL region scope to their normalized rows afterward.
func (a *scopedAdapter) TargetRegions(source model.Source, requested []string) ([]string, error) {
	for _, region := range requested {
		if err := a.validateRegion(region); err != nil {
			return nil, err
		}
	}
	if source == model.SourceNetworkRules && a.Provider() == model.ProviderAzure {
		return []string{""}, nil
	}
	if source == model.SourceAuditPosture {
		if a.Provider() == model.ProviderAzure || a.Provider() == model.ProviderGCP {
			return []string{""}, nil
		}
		regions := exactRegions(requested)
		if len(regions) == 0 && len(requested) == 0 {
			regions = exactRegions(a.profile.Regions)
		}
		if len(regions) == 0 {
			return nil, &Error{Code: "capability_unavailable", Message: "audit posture requires an exact region for this provider"}
		}
		return regions, nil
	}
	if source == model.SourceDatabasePosture {
		if a.Provider() != model.ProviderAWS && a.Provider() != model.ProviderHuawei {
			return []string{""}, nil
		}
		regions := exactRegions(requested)
		if len(regions) == 0 {
			regions = exactRegions(a.profile.Regions)
		}
		if len(regions) == 0 {
			return nil, &Error{Code: "capability_unavailable", Message: "database posture requires exact regions in the query or profile"}
		}
		return regions, nil
	}
	if source == model.SourceStorageAccess {
		switch a.Provider() {
		case model.ProviderAWS, model.ProviderTencent:
			regions := exactRegions(requested)
			if len(regions) == 0 {
				regions = exactRegions(a.profile.Regions)
			}
			if len(regions) == 0 {
				return nil, &Error{Code: "capability_unavailable", Message: fmt.Sprintf("%s storage access requires exact regions in the query or profile", a.Provider())}
			}
			return regions, nil
		default:
			return []string{""}, nil
		}
	}
	if source == model.SourceNetworkRules && a.Provider() == model.ProviderGCP {
		if len(requested) > 0 && !contains(requested, "global") && !contains(requested, "*") {
			return nil, &Error{Code: "invalid_scope", Message: "GCP VPC firewall rules are global; omit region or select global"}
		}
		return []string{""}, nil
	}
	if source == model.SourceCosts || ((a.Provider() == model.ProviderAWS || a.Provider() == model.ProviderAzure || a.Provider() == model.ProviderGCP) && source == model.SourceIAM) || (a.Provider() == model.ProviderGCP && source == model.SourceMetrics) {
		return []string{""}, nil
	}

	regions := append([]string(nil), requested...)
	if len(regions) == 0 {
		if source == model.SourceMetrics && (a.Provider() == model.ProviderAzure || a.Provider() == model.ProviderTencent) {
			regions = exactRegions(a.profile.Regions)
		} else {
			regions = a.ConfiguredRegions()
		}
	}
	if source == model.SourceResources && len(requested) == 0 && len(a.profile.Regions) > 0 && !contains(a.profile.Regions, "*") && (a.Provider() == model.ProviderAzure || a.Provider() == model.ProviderGCP) {
		if !contains(regions, "global") {
			regions = append(regions, "global")
		}
	}
	if source == model.SourceMetrics && (a.Provider() == model.ProviderAzure || a.Provider() == model.ProviderTencent) {
		regions = exactRegions(regions)
		if len(regions) == 0 {
			return nil, &Error{Code: "capability_unavailable", Message: fmt.Sprintf("%s metrics require at least one exact profile region", a.Provider())}
		}
	}
	if len(regions) == 0 {
		return []string{""}, nil
	}
	return regions, nil
}

func (a *scopedAdapter) ConfiguredScopes() []string {
	return a.ConfiguredScopesFor(model.SourceResources)
}

func (a *scopedAdapter) ConfiguredScopesFor(source model.Source) []string {
	var values []string
	switch a.Provider() {
	case model.ProviderGCP:
		if source == model.SourceMetrics || source == model.SourceCosts || source == model.SourceNetworkRules || source == model.SourceStorageAccess || source == model.SourceDatabasePosture {
			if scope := a.profile.Options["asset_scope"]; strings.HasPrefix(scope, "projects/") {
				values = append(values, scope)
			}
			for _, project := range a.profile.Scopes.Projects {
				values = append(values, "projects/"+project)
			}
			break
		}
		if scope := a.profile.Options["asset_scope"]; scope != "" {
			values = append(values, scope)
		}
		for _, organization := range a.profile.Scopes.Organizations {
			values = append(values, "organizations/"+organization)
		}
		for _, project := range a.profile.Scopes.Projects {
			values = append(values, "projects/"+project)
		}
	case model.ProviderAzure:
		values = append(values, a.profile.Scopes.Subscriptions...)
	case model.ProviderHuawei:
		if source == model.SourceCosts || source == model.SourceStorageAccess {
			values = append(values, a.profile.Scopes.Accounts...)
		} else if source == model.SourceMetrics || source == model.SourceNetworkRules || source == model.SourceDatabasePosture || source == model.SourceAuditPosture {
			values = append(values, a.profile.Scopes.Projects...)
		} else {
			values = append(values, a.profile.Scopes.Projects...)
			if len(values) == 0 {
				values = append(values, a.profile.Scopes.Accounts...)
			}
		}
	default:
		values = append(values, a.profile.Scopes.Accounts...)
	}
	return unique(values)
}

func (a *scopedAdapter) Query(ctx context.Context, request QueryRequest) (Page, error) {
	if err := a.validateRegion(request.Region); err != nil {
		return Page{}, err
	}
	scopeIDs, err := a.scopeIDs(request.Source, request.Accounts)
	if err != nil {
		return Page{}, err
	}
	page, err := a.Adapter.Query(ctx, request)
	page.Scanned = max(page.Scanned, len(page.Rows))
	page.Rows = a.filterRows(page.Rows, request.Source, scopeIDs)
	if request.Source == model.SourceStorageAccess {
		for _, row := range page.Rows {
			annotateStorageSharing(row)
		}
	}
	return page, err
}

func (a *scopedAdapter) NativeRead(ctx context.Context, request NativeRequest) (Page, error) {
	if err := a.validateRegion(request.Region); err != nil {
		return Page{}, err
	}
	if region, ok := request.Params["region"].(string); ok {
		if err := a.validateRegion(region); err != nil {
			return Page{}, err
		}
	}
	page, err := a.Adapter.NativeRead(ctx, request)
	source := model.SourceResources
	if request.Operation == HuaweiBucketAccessOperation || request.Operation == HuaweiObjectACLOperation ||
		request.Operation == HuaweiIAMPolicyVersionOperation || request.Operation == HuaweiIAMAuthorizationSchemaOperation {
		source = model.SourceStorageAccess
	}
	scopeIDs := a.ConfiguredScopesFor(source)
	if (a.Provider() == model.ProviderGCP && request.Operation == GCPPredefinedRoleOperation) ||
		(a.Provider() == model.ProviderAzure && request.Operation == AzureProviderOperationsCatalog) {
		// These operations return provider-owned catalog entries with no tenant resource scope.
		scopeIDs = nil
	}
	page.Rows = a.filterRows(page.Rows, source, scopeIDs)
	for _, row := range page.Rows {
		annotateStorageSharing(row)
	}
	return page, err
}

func (a *scopedAdapter) ReadDatabaseBackupPage(ctx context.Context, req DatabaseBackupRequest) (DatabaseBackupPage, error) {
	reader, ok := a.Adapter.(DatabaseBackupReader)
	if !ok {
		return DatabaseBackupPage{}, &Error{Code: "capability_unavailable", Message: "database backup history is unavailable for this provider"}
	}
	if err := a.validateRegion(req.Region); err != nil {
		return DatabaseBackupPage{}, err
	}
	if _, err := a.scopeIDs(model.SourceDatabasePosture, []string{req.Scope}); err != nil {
		return DatabaseBackupPage{}, err
	}
	return reader.ReadDatabaseBackupPage(ctx, req)
}

func (a *scopedAdapter) validateRegion(region string) error {
	if region == "" {
		return nil
	}
	if region != "*" && !regionPattern.MatchString(region) {
		return &Error{Code: "invalid_scope", Message: fmt.Sprintf("region %q is not a valid region identifier", region)}
	}
	if a.regionWildcard || strings.EqualFold(region, "global") {
		return nil
	}
	if _, ok := a.regionSet[region]; !ok {
		return &Error{Code: "scope_not_allowed", Message: fmt.Sprintf("region %q is outside the profile allowlist", region)}
	}
	return nil
}

func (a *scopedAdapter) scopeIDs(source model.Source, requested []string) ([]string, error) {
	configured := a.ConfiguredScopesFor(source)
	if len(configured) == 0 {
		return append([]string(nil), requested...), nil
	}
	if len(requested) == 0 {
		return configured, nil
	}
	for _, value := range requested {
		if !contains(configured, value) {
			return nil, &Error{Code: "scope_not_allowed", Message: fmt.Sprintf("scope %q is outside the profile allowlist", value)}
		}
	}
	return append([]string(nil), requested...), nil
}

func (a *scopedAdapter) filterRows(rows []map[string]any, source model.Source, scopeIDs []string) []map[string]any {
	filtered := rows[:0]
	for _, row := range rows {
		if !a.serviceAllowed(row) || !a.rowRegionAllowed(row) || !a.rowScopeAllowed(row, source, scopeIDs) {
			continue
		}
		filtered = append(filtered, row)
	}
	clear(rows[len(filtered):])
	return filtered
}

func (a *scopedAdapter) serviceAllowed(row map[string]any) bool {
	if a.serviceWildcard {
		return true
	}
	domain, _ := row["domain"].(string)
	service, _ := row["service"].(string)
	if a.Provider() == model.ProviderAzure && domain == "storage" && service == "storage" {
		if _, ok := a.serviceSet["microsoft.storage"]; ok {
			return true
		}
	}
	if _, ok := a.serviceSet[domain]; ok {
		return true
	}
	_, ok := a.serviceSet[service]
	return ok
}

func (a *scopedAdapter) rowRegionAllowed(row map[string]any) bool {
	if a.regionWildcard {
		return true
	}
	region, _ := row["region"].(string)
	if region == "" || strings.EqualFold(region, "global") {
		return true
	}
	_, ok := a.regionSet[region]
	return ok
}

func exactRegions(regions []string) []string {
	result := make([]string, 0, len(regions))
	for _, region := range regions {
		if region != "" && region != "*" {
			result = append(result, region)
		}
	}
	return unique(result)
}

func (a *scopedAdapter) rowScopeAllowed(row map[string]any, source model.Source, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	scope, ok := row["scope"].(map[string]any)
	if !ok {
		return false
	}
	for _, candidate := range allowed {
		key := a.scopeKey(source, candidate)
		if key == "" {
			continue
		}
		id := trimScopePrefix(candidate)
		matches := func(value string) bool {
			if a.Provider() == model.ProviderGCP {
				return value != "" && (value == candidate || value == id)
			}
			return value != "" && trimScopePrefix(value) == id
		}
		switch value := scope[key].(type) {
		case string:
			if matches(value) {
				return true
			}
		case []string:
			if slices.ContainsFunc(value, matches) {
				return true
			}
		case []any:
			for _, item := range value {
				if text, ok := item.(string); ok && matches(text) {
					return true
				}
			}
		}
	}
	return false
}

func (a *scopedAdapter) scopeKey(source model.Source, candidate string) string {
	switch a.Provider() {
	case model.ProviderGCP:
		kind, _, qualified := strings.Cut(candidate, "/")
		if !qualified {
			return "project_id"
		}
		switch kind {
		case "organizations":
			return "organization_id"
		case "projects":
			return "project_id"
		case "folders":
			return "folder_ids"
		default:
			return ""
		}
	case model.ProviderAzure:
		return "subscription_id"
	case model.ProviderHuawei:
		if source == model.SourceCosts || source == model.SourceStorageAccess || len(a.profile.Scopes.Projects) == 0 {
			return "account_id"
		}
		return "project_id"
	default:
		return "account_id"
	}
}

func trimScopePrefix(value string) string {
	if index := strings.LastIndex(value, "/"); index >= 0 && index+1 < len(value) {
		return value[index+1:]
	}
	return value
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func unique(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	return result
}
