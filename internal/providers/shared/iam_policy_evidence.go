package shared

import (
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"slices"
	"strings"
)

const IamPolicyStatementFields = "attributes.statements attributes.evidence"

func IamEvidenceAccount(req provider.NativeRequest, profile config.Profile, op provider.Operation) (string, error) {
	if err := op.ValidateParams(req.Params); err != nil {
		return "", DeepParameterError(op.Name, err)
	}
	if req.RequestBudget > 0 && req.RequestBudget < op.RequestsPerRead {
		return "", &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "insufficient request budget for IAM evidence"}
	}
	if len(profile.Services) > 0 && !StringIn(profile.Services, "*") && !StringIn(profile.Services, "iam") && !StringIn(profile.Services, op.Service) {
		return "", &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow IAM or the selected identity service"}
	}
	account, err := SingleDetailAccount(profile, op.Name)
	if err != nil {
		return "", err
	}
	if !CloudRegionPattern.MatchString(account) {
		return "", &provider.Error{Code: "invalid_scope", Operation: op.Name, Message: "IAM evidence requires one exact account ID"}
	}
	return account, nil
}

func ValidateGlobalIAMRegion(req provider.NativeRequest, operation string) error {
	if req.Region != "" && req.Region != "global" {
		return &provider.Error{Code: "invalid_region", Operation: operation, Message: "IAM evidence is global; omit region or use global"}
	}
	return nil
}

func IamStatementEvidence(row map[string]any, raw string, resourceOptional bool, op string) error {
	statements, ok := IamPolicyStatements(raw, resourceOptional)
	if !ok {
		return InvalidDatabaseResponse(op, "IAM returned a missing or unsupported policy document")
	}
	attrs := row["attributes"].(map[string]any)
	attrs["statements"] = statements
	attrs["evidence"] = map[string]any{"statements": "collected", "effective_access": "not_collected"}
	return nil
}

func IamPolicyStatements(raw string, resourceOptional bool) ([]map[string]any, bool) {
	var doc struct{ Statement []StoragePolicyStatement }
	if len(raw) > 64<<10 || json.Unmarshal([]byte(raw), &doc) != nil || doc.Statement == nil {
		return nil, false
	}
	result := make([]map[string]any, 0, len(doc.Statement))
	for _, statement := range doc.Statement {
		effect := strings.ToLower(statement.Effect)
		if effect != "allow" && effect != "deny" {
			return nil, false
		}
		entry := map[string]any{"effect": effect}
		for _, selectors := range []struct {
			field   string
			include StoragePolicyValues
			exclude StoragePolicyValues
		}{
			{"actions", statement.Action, statement.NotAction},
			{"resources", statement.Resource, statement.NotResource},
		} {
			if selectors.field == "resources" && resourceOptional && selectors.include == nil && selectors.exclude == nil {
				continue
			}
			if (len(selectors.include) == 0) == (len(selectors.exclude) == 0) {
				return nil, false
			}
			values := selectors.include
			if len(selectors.exclude) > 0 {
				values = selectors.exclude
			}
			entry[selectors.field], entry[selectors.field+"_excluded"] = values, len(selectors.exclude) > 0
		}
		conditions := map[string][]string{}
		for operator, clauses := range statement.Condition {
			keys := make([]string, 0, len(clauses))
			for key := range clauses {
				keys = append(keys, key)
			}
			slices.Sort(keys)
			conditions[operator] = keys
		}
		entry["condition_keys"] = conditions
		result = append(result, entry)
	}
	return result, true
}
