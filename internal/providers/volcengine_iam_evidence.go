package providers

import (
	"context"
	"net/http"
	"strings"

	"github.com/volcengine/volcengine-go-sdk/service/iam"
	"github.com/volcengine/volcengine-go-sdk/service/sts"
	"github.com/volcengine/volcengine-go-sdk/volcengine/response"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

const volcengineIAMRolePoliciesOperation = "volcengine.iam.list_role_policy_attachments"
const volcengineIAMPolicyOperation = "volcengine.iam.get_policy_evidence"

func volcengineIAMOperations() []provider.Operation {
	role := operation(volcengineIAMRolePoliciesOperation, model.ProviderVolcengine, "iam", "List role policy attachments and their assigned scopes", detailParameters("role_name"))
	policy := operation(volcengineIAMPolicyOperation, model.ProviderVolcengine, "iam", "Read normalized IAM policy statements for an exact policy name and type", detailParameters("policy_name", "policy_type"))
	role.RequestsPerRead, policy.RequestsPerRead = 2, 2
	return []provider.Operation{
		operationEvidence(role, "sts:GetCallerIdentity iam:ListAttachedRolePolicies", "attributes.attached_policies attributes.evidence"),
		operationEvidence(policy, "sts:GetCallerIdentity iam:GetPolicy", "attributes.policy_type "+iamPolicyStatementFields),
	}
}

func (a *volcengineAdapter) readIAMEvidence(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
	account, err := iamEvidenceAccount(req, a.profile, op)
	if err != nil {
		return provider.Page{}, err
	}
	if err := validateGlobalIAMRegion(req, op.Name); err != nil {
		return provider.Page{}, err
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "Volcengine IAM returns one response"}
	}
	role, _ := nativeLiteral(req.Params, "role_name")
	name, _ := nativeLiteral(req.Params, "policy_name")
	typ, _ := nativeLiteral(req.Params, "policy_type")
	if (op.Name == volcengineIAMRolePoliciesOperation && !cloudRegionPattern.MatchString(role)) ||
		(op.Name == volcengineIAMPolicyOperation && (!cloudRegionPattern.MatchString(name) || (typ != "System" && typ != "Custom"))) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected an exact role or an exact policy name and type"}
	}
	const signingRegion = "cn-beijing"
	target := groupRuleTarget{op: op.Name, cloud: a.Provider(), profile: a.name, region: signingRegion, account: account}
	sess, err := a.session(signingRegion, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	sess.Config.HTTPClient = &http.Client{
		Transport:     setupContextTransport{ctx, http.DefaultTransport},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	signed := volcengineGroupRuleClient{target: target, sts: sts.New(sess)}
	page := provider.Page{Requests: 1}
	caller, err := signed.identity(ctx)
	if err != nil {
		return page, err
	}
	if caller != account {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "caller account does not match the configured account"}
	}
	client := iam.New(sess)
	page.Requests++
	if op.Name == volcengineIAMRolePoliciesOperation {
		return a.readVolcengineRolePolicies(ctx, page, signed, client, role)
	}

	// Provider examples sometimes encode unused attachment metadata as strings.
	request, _ := client.GetPolicyRequest(&iam.GetPolicyInput{PolicyName: &name, PolicyType: &typ})
	var result struct {
		Metadata *response.ResponseMetadata
		Policy   *struct{ PolicyName, PolicyType, PolicyTrn, PolicyDocument string }
	}
	request.Data = &result
	request.SetContext(ctx)
	if err := request.Send(); err != nil {
		return page, signed.apiError(ctx, err)
	}
	value := result.Policy
	if value == nil || value.PolicyName != name || value.PolicyType != typ || !validVolcenginePolicyTRN(value.PolicyTrn, name, typ, account) {
		return page, target.invalidResponse("Volcengine returned a different policy identity, type or account")
	}
	row := newDeepDetailRow(a.Provider(), a.name, value.PolicyTrn, name, "iam", "Volcengine::IAM::Policy", "iam", "policy", "global", account)
	row["attributes"].(map[string]any)["policy_type"] = typ
	if err := iamStatementEvidence(row, value.PolicyDocument, false, op.Name); err != nil {
		return page, err
	}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	return page, nil
}

func (a *volcengineAdapter) readVolcengineRolePolicies(ctx context.Context, page provider.Page, signed volcengineGroupRuleClient, client *iam.IAM, role string) (provider.Page, error) {
	result, err := client.ListAttachedRolePoliciesWithContext(ctx, &iam.ListAttachedRolePoliciesInput{RoleName: &role})
	if err != nil {
		return page, signed.apiError(ctx, err)
	}
	if result == nil || result.AttachedPolicyMetadata == nil {
		return page, signed.target.invalidResponse("Volcengine omitted the policy attachment list")
	}
	account := signed.target.account
	attached := make([]map[string]any, 0, len(result.AttachedPolicyMetadata))
	for _, item := range result.AttachedPolicyMetadata {
		if item == nil {
			return page, signed.target.invalidResponse("Volcengine returned an invalid role attachment")
		}
		name, typ, trn := deref(item.PolicyName), deref(item.PolicyType), deref(item.PolicyTrn)
		if !validVolcenginePolicyTRN(trn, name, typ, account) {
			return page, signed.target.invalidResponse("Volcengine returned an out-of-scope policy attachment")
		}
		entry := map[string]any{"policy_name": name, "policy_type": typ, "policy_trn": trn}
		if item.PolicyScope != nil {
			scopes := make([]map[string]string, 0, len(item.PolicyScope))
			for _, scope := range item.PolicyScope {
				if scope == nil || !cloudRegionPattern.MatchString(deref(scope.PolicyScopeType)) {
					return page, signed.target.invalidResponse("Volcengine omitted a role attachment scope type")
				}
				value := map[string]string{"scope_type": *scope.PolicyScopeType}
				if project := deref(scope.ProjectName); project != "" {
					value["project_name"] = project
				}
				scopes = append(scopes, value)
			}
			entry["assignment_scopes"] = scopes
		}
		attached = append(attached, entry)
	}
	id := "trn:iam::" + account + ":role/" + role
	row := newDeepDetailRow(a.Provider(), a.name, id, role, "iam", "Volcengine::IAM::Role", "iam", "role", "global", account)
	attrs := row["attributes"].(map[string]any)
	attrs["attached_policies"] = attached
	attrs["evidence"] = map[string]any{"role_policy_attachments": "collected", "effective_access": "not_collected"}
	page.Rows, page.Scanned = []map[string]any{row}, len(attached)
	return page, nil
}

func validVolcenginePolicyTRN(trn, name, typ, account string) bool {
	if !cloudRegionPattern.MatchString(name) {
		return false
	}
	value, ok := strings.CutPrefix(trn, "trn:iam::")
	owner, suffix, split := strings.Cut(value, ":policy/")
	return ok && split && suffix == name && ((typ == "Custom" && owner == account) || (typ == "System" && storagePolicyAccountID.MatchString(owner)))
}
