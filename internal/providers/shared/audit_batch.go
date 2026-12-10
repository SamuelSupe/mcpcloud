package shared

import (
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"strings"
)

func ConfiguredAuditPostureCapability(cloud model.Provider, profile config.Profile) provider.Capability {
	capability := provider.AuditPostureCapability(cloud)
	hasScope := len(profile.Scopes.Accounts) > 0
	_, operation, _ := strings.Cut(capability.QueryOperation, ".")
	service, _, _ := strings.Cut(operation, ".")
	switch cloud {
	case model.ProviderGCP:
		hasScope = len(profile.Scopes.Projects) > 0 || len(profile.Scopes.Organizations) > 0 || GCPScopePattern.MatchString(profile.Options["asset_scope"])
		service = "cloudresourcemanager"
	case model.ProviderAzure:
		hasScope = len(profile.Scopes.Subscriptions) > 0
	case model.ProviderHuawei:
		hasScope = len(profile.Scopes.Projects) > 0
	}
	if !hasScope || !AuditServiceAllowed(profile, service) {
		capability.Status = "not_configured"
		capability.Notes = "requires an explicit scope and a profile permitting logging or the audit service"
	}
	return capability
}

func AuditServiceAllowed(profile config.Profile, service string) bool {
	return len(profile.Services) == 0 || StringIn(profile.Services, "*") || StringIn(profile.Services, "logging") || StringIn(profile.Services, service)
}

func AuditBatchScope(req provider.QueryRequest, profile config.Profile, op, service string) (string, error) {
	if !AuditServiceAllowed(profile, service) {
		return "", &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "profile services must allow logging or the audit service"}
	}
	if len(req.Accounts) != 1 || req.Accounts[0] == "" {
		return "", &provider.Error{Code: "invalid_scope", Operation: op, Message: "audit posture requires one explicit scope per target"}
	}
	return req.Accounts[0], nil
}

func AuditBatchAccount(req provider.QueryRequest, profile config.Profile, query, service string) (account, region string, err error) {
	account, err = AuditBatchScope(req, profile, query, service)
	if err != nil {
		return "", "", err
	}
	if len(profile.Scopes.Accounts) == 0 {
		return "", "", &provider.Error{Code: "scope_not_allowed", Operation: query, Message: "audit posture requires a configured account allowlist"}
	}
	if _, err := RestrictValues(profile.Scopes.Accounts, []string{account}, query, "account"); err != nil {
		return "", "", err
	}
	region, err = ExactDetailRegion(req.Region, profile.Regions, query)
	return account, region, err
}

func AuditBatchEvidence(row map[string]any) map[string]any {
	state := map[string]any{"delivery_status": "not_collected", "inherited_configuration": "not_collected"}
	row["attributes"].(map[string]any)["evidence"] = state
	return state
}

func AuditBatchIssue(page *provider.Page, state map[string]any, op, id string, err error) {
	issue := AuditReadIssue(op, id, "audit delivery observation could not be collected", err)
	state["delivery_status"] = StorageEvidenceState(issue)
	if page.Incomplete == nil {
		page.Incomplete = issue
	}
}

func AuditBatchListError(op, cursor string) *provider.Error {
	if cursor != "" {
		return &provider.Error{Code: "invalid_cursor", Operation: op, Message: "this audit list returns one provider response"}
	}
	return &provider.Error{Code: "query_budget_exceeded", Operation: op, Message: "audit inventory requires account verification and a product read"}
}
