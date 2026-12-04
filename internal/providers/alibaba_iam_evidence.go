package providers

import (
	"context"
	"regexp"

	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/responses"
	aliram "github.com/aliyun/alibaba-cloud-sdk-go/services/ram"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

const alibabaRolePoliciesOperation = "alibaba.ram.list_role_policy_attachments"
const alibabaPolicyVersionOperation = "alibaba.ram.get_policy_version_evidence"

var alibabaRAMName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$`)
var alibabaRAMVersion = regexp.MustCompile(`^v[1-9][0-9]{0,9}$`)

func alibabaRAMOperations() []provider.Operation {
	attachments := operation(alibabaRolePoliciesOperation, model.ProviderAlibaba, "ram", "Read the policies and default versions attached to one role in the verified account", detailParameters("role_name"))
	version := operation(alibabaPolicyVersionOperation, model.ProviderAlibaba, "ram", "Read normalized statements for an exact RAM policy version", detailParameters("policy_name", "policy_type", "version_id"))
	attachments.RequestsPerRead, version.RequestsPerRead = 2, 2
	return []provider.Operation{
		operationEvidence(attachments, "ram:ListPoliciesForRole", "attributes.attached_policies attributes.evidence"),
		operationEvidence(version, "ram:GetPolicyVersion", "attributes.policy_type attributes.version_id attributes.is_default_version attributes.statements attributes.evidence"),
	}
}

func (a *alibabaAdapter) readRAMEvidence(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, deepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "RAM evidence returns one row"}
	}
	if req.RequestBudget == 1 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "RAM evidence requires identity verification and one product request"}
	}
	if len(a.profile.Services) > 0 && !stringIn(a.profile.Services, "*") && !stringIn(a.profile.Services, "iam") && !stringIn(a.profile.Services, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow iam or ram"}
	}
	role, _ := nativeLiteral(req.Params, "role_name")
	policy, _ := nativeLiteral(req.Params, "policy_name")
	policyType, _ := nativeLiteral(req.Params, "policy_type")
	version, _ := nativeLiteral(req.Params, "version_id")
	if op.Name == alibabaRolePoliciesOperation && !alibabaRAMName.MatchString(role) ||
		op.Name == alibabaPolicyVersionOperation && (!alibabaRAMName.MatchString(policy) || !validAlibabaPolicyType(policyType) || !alibabaRAMVersion.MatchString(version)) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected exact RAM role name or policy name, type and version"}
	}
	account, err := singleDetailAccount(a.profile, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	target := groupRuleTarget{cloud: a.Provider(), profile: a.name, op: op.Name, account: account, region: "cn-hangzhou"}
	page := provider.Page{Requests: 1}
	client, err := openVerifiedRegionalClient(ctx, a.openGroupRules, target)
	if err != nil {
		return page, err
	}
	signed := client.(alibabaGroupRuleClient)
	page.Requests++
	var row map[string]any
	if op.Name == alibabaRolePoliciesOperation {
		request := aliram.CreateListPoliciesForRoleRequest()
		request.Scheme, request.Domain, request.RoleName = "https", "ram.aliyuncs.com", role
		setAlibabaTimeout(ctx, request.RpcRequest)
		response := aliram.CreateListPoliciesForRoleResponse()
		if err := signed.client.DoAction(request, response); err != nil {
			return page, signed.apiError(ctx, err)
		}
		if response.Policies.Policy == nil {
			return page, target.invalidResponse("RAM omitted the attached policies array")
		}
		row = newDeepDetailRow(a.Provider(), a.name, "acs:ram::"+account+":role/"+role, role, "ram", "ACS::RAM::Role", "iam", "role", "global", account)
		attached := make([]map[string]string, 0, len(response.Policies.Policy))
		for _, item := range response.Policies.Policy {
			if !alibabaRAMName.MatchString(item.PolicyName) || !validAlibabaPolicyType(item.PolicyType) || !alibabaRAMVersion.MatchString(item.DefaultVersion) {
				return page, target.invalidResponse("RAM returned an invalid attachment identity or default version")
			}
			attached = append(attached, map[string]string{"policy_name": item.PolicyName, "policy_type": item.PolicyType, "version_id": item.DefaultVersion})
		}
		attrs := row["attributes"].(map[string]any)
		attrs["attached_policies"] = attached
		attrs["evidence"] = map[string]any{"role_policy_attachments": "collected", "effective_access": "not_collected"}
	} else {
		request := aliram.CreateGetPolicyVersionRequest()
		request.Scheme, request.Domain = "https", "ram.aliyuncs.com"
		request.PolicyName, request.PolicyType, request.VersionId = policy, policyType, version
		setAlibabaTimeout(ctx, request.RpcRequest)
		response := struct {
			*responses.BaseResponse
			PolicyVersion struct {
				VersionId, PolicyDocument string
				IsDefaultVersion          *bool
			}
		}{BaseResponse: &responses.BaseResponse{}}
		if err := signed.client.DoAction(request, &response); err != nil {
			return page, signed.apiError(ctx, err)
		}
		value := response.PolicyVersion
		if value.VersionId != version {
			return page, target.invalidResponse("RAM returned a different policy version")
		}
		statements, ok := iamPolicyStatements(value.PolicyDocument, false)
		if !ok {
			return page, target.invalidResponse("RAM returned a missing or unsupported policy document")
		}
		owner := account
		if policyType == "System" {
			owner = "system"
		}
		row = newDeepDetailRow(a.Provider(), a.name, "acs:ram::"+owner+":policy/"+policy, policy, "ram", "ACS::RAM::Policy", "iam", "policy", "global", account)
		attrs := row["attributes"].(map[string]any)
		attrs["policy_type"], attrs["version_id"] = policyType, version
		if value.IsDefaultVersion != nil {
			attrs["is_default_version"] = *value.IsDefaultVersion
		}
		attrs["statements"] = statements
		attrs["evidence"] = map[string]any{"statements": "collected", "effective_access": "not_collected"}
	}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	return page, ctx.Err()
}

func validAlibabaPolicyType(value string) bool {
	return value == "Custom" || value == "System"
}
