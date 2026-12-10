package huawei

import (
	"context"
	iam "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/iam/v5"
	iammodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/iam/v5/model"
	sts "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/sts/v1"
	stsmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/sts/v1/model"
	stsregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/sts/v1/region"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"regexp"
	"strings"
)

const huaweiIAMPolicyOperation = "huawei.iam.get_policy_version_evidence"

const huaweiIAMAuthorizationSchemaOperation = "huawei.iam.get_authorization_schema"

var huaweiPolicyID = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

var huaweiPolicyVersionID = regexp.MustCompile(`^v[0-9]{1,20}$`)

var huaweiPolicyName = regexp.MustCompile(`^[A-Za-z0-9_+=.@-]{1,128}$`)

var huaweiAuthorizationService = regexp.MustCompile(`^[A-Za-z0-9-]{1,56}$`)

func huaweiIAMOperations() []provider.Operation {
	version := shared.Operation(huaweiIAMPolicyOperation, model.ProviderHuawei, "iam", "Read normalized IAM V5 statements for one identity policy version and verify its owner", shared.DetailParameters("policy_id"))
	version.Parameters["version_id"] = map[string]any{"type": "string", "description": "Defaults to the policy's reported default version"}
	catalog := shared.Operation(huaweiIAMAuthorizationSchemaOperation, model.ProviderHuawei, "iam", "Read the action and condition catalog for one Huawei Cloud service", shared.DetailParameters("service_code"))
	version.RequestsPerRead, catalog.RequestsPerRead = 3, 2
	return []provider.Operation{
		shared.OperationEvidence(version, "iam:policies:getV5 iam:policies:getVersionV5", "attributes.policy_id attributes.policy_type attributes.default_version_id attributes.version_id attributes.is_default_version "+shared.IamPolicyStatementFields),
		shared.OperationEvidence(catalog, "", "attributes.actions attributes.resource_types attributes.condition_keys attributes.operations attributes.version_id attributes.evidence"),
	}
}

func (a *huaweiAdapter) readIAMEvidence(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
	account, err := shared.IamEvidenceAccount(req, a.profile, op)
	if err != nil {
		return provider.Page{}, err
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "Huawei IAM evidence returns one response"}
	}
	id, _ := shared.NativeLiteral(req.Params, "policy_id")
	version, _ := shared.NativeLiteral(req.Params, "version_id")
	code, _ := shared.NativeLiteral(req.Params, "service_code")
	_, hasVersion := req.Params["version_id"]
	if (op.Name == huaweiIAMPolicyOperation && (!huaweiPolicyID.MatchString(id) || (hasVersion && !huaweiPolicyVersionID.MatchString(version)))) ||
		(op.Name == huaweiIAMAuthorizationSchemaOperation && !huaweiAuthorizationService.MatchString(code)) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected an exact policy ID, version or service code"}
	}
	stsRegion, err := shared.ExactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	reg, err := stsregion.SafeValueOf(stsRegion)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_region", Operation: op.Name, Message: "Huawei STS SDK does not recognize this region"}
	}
	credential, err := a.huaweiGlobalCredential(op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	if credential.DomainId != "" && credential.DomainId != account {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "credential domain does not match the configured account"}
	}
	credential.DomainId = account
	cfg := huaweiHTTPConfig(ctx)
	cfg.WithHttpRoundTripper(huaweiRDSRequestTransport{ctx})
	stsClient, err := sts.StsClientBuilder().WithRegion(reg).WithCredentialsType("global.Credentials").WithCredential(credential).WithHttpConfig(cfg).SafeBuild()
	if err != nil {
		return provider.Page{}, huaweiScopedReadError(ctx, op.Name, "STS caller identity", err)
	}
	page := provider.Page{Requests: 1}
	caller, err := sts.NewStsClient(stsClient).GetCallerIdentity(&stsmodel.GetCallerIdentityRequest{})
	if err != nil {
		return page, huaweiScopedReadError(ctx, op.Name, "STS caller identity", err)
	}
	if caller == nil || shared.Deref(caller.AccountId) != account {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "caller account does not match the configured account"}
	}
	iamClient, err := iam.IamClientBuilder().WithEndpoint("https://iam.myhuaweicloud.com").WithCredential(credential).WithHttpConfig(cfg).SafeBuild()
	if err != nil {
		return page, huaweiScopedReadError(ctx, op.Name, "IAM V5", err)
	}
	client := iam.NewIamClient(iamClient)
	if op.Name == huaweiIAMAuthorizationSchemaOperation {
		return a.readHuaweiAuthorizationSchema(page, ctx, client, account, code, op.Name)
	}

	page.Requests++
	meta, err := client.GetPolicyV5(&iammodel.GetPolicyV5Request{PolicyId: id})
	if err != nil {
		return page, huaweiScopedReadError(ctx, op.Name, "IAM identity policy", err)
	}
	if meta == nil || meta.Policy == nil || meta.Policy.PolicyId != id || !validHuaweiIAMPolicy(meta.Policy, account) {
		return page, shared.InvalidDatabaseResponse(op.Name, "Huawei IAM returned a different or out-of-scope policy")
	}
	policy := meta.Policy
	if !hasVersion {
		version = policy.DefaultVersionId
	}
	if !huaweiPolicyVersionID.MatchString(version) {
		return page, shared.InvalidDatabaseResponse(op.Name, "Huawei IAM omitted the default policy version")
	}

	row := shared.NewDeepDetailRow(a.Provider(), a.name, policy.Urn, policy.PolicyName, "iam", "IAM::IdentityPolicy", "iam", "policy", "global", "")
	row["scope"] = map[string]any{"account_id": account}
	attributes := row["attributes"].(map[string]any)
	attributes["policy_id"], attributes["policy_type"], attributes["version_id"] = id, policy.PolicyType.Value(), version
	if huaweiPolicyVersionID.MatchString(policy.DefaultVersionId) {
		attributes["default_version_id"] = policy.DefaultVersionId
	}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	failure := func(cause error) (provider.Page, error) {
		page.Incomplete = shared.AuditReadIssue(op.Name, id, "could not collect IAM identity policy statements", cause)
		attributes["evidence"] = map[string]any{"statements": shared.StorageEvidenceState(page.Incomplete), "effective_access": "not_collected"}
		return page, nil
	}
	// The SDK's boolean cannot distinguish an omitted flag from an explicitly non-default version.
	type policyVersionResponse struct {
		PolicyVersion *struct {
			VersionId string `json:"version_id"`
			Document  string
			IsDefault *bool `json:"is_default"`
		} `json:"policy_version"`
		HttpStatusCode int `json:"-"`
	}
	def := iam.GenReqDefForGetPolicyVersionV5()
	def.Response = new(policyVersionResponse)
	page.Requests++
	raw, err := client.HcClient.Sync(&iammodel.GetPolicyVersionV5Request{PolicyId: id, VersionId: version}, def)
	if err != nil {
		return failure(huaweiScopedReadError(ctx, op.Name, "IAM policy version", err))
	}
	result := raw.(*policyVersionResponse).PolicyVersion
	if result == nil || result.VersionId != version {
		return failure(shared.InvalidDatabaseResponse(op.Name, "Huawei IAM returned a different or missing policy version"))
	}
	if result.IsDefault != nil {
		attributes["is_default_version"] = *result.IsDefault
	}
	if err := shared.IamStatementEvidence(row, result.Document, true, op.Name); err != nil {
		return failure(err)
	}
	return page, nil
}

func validHuaweiIAMPolicy(policy *iammodel.Policy, account string) bool {
	if !huaweiPolicyName.MatchString(policy.PolicyName) || policy.PolicyType == nil {
		return false
	}
	owner := account
	switch policy.PolicyType.Value() {
	case "system":
		owner = "system"
	case "custom":
	default:
		return false
	}
	urn := strings.SplitN(policy.Urn, ":", 5)
	return len(urn) == 5 && urn[0] == "iam" && (urn[1] == "" || urn[1] == "*") && urn[2] == owner && urn[3] == "policy" &&
		(urn[4] == policy.PolicyName || urn[4] == policy.Path+policy.PolicyName)
}

func (a *huaweiAdapter) readHuaweiAuthorizationSchema(page provider.Page, ctx context.Context, client *iam.IamClient, account, code, op string) (provider.Page, error) {
	page.Requests++
	result, err := client.GetAuthorizationSchemaV5(&iammodel.GetAuthorizationSchemaV5Request{ServiceCode: code})
	if err != nil {
		return page, huaweiScopedReadError(ctx, op, "IAM authorization schema", err)
	}
	if result == nil || result.Actions == nil {
		return page, shared.InvalidDatabaseResponse(op, "Huawei IAM omitted the service action catalog")
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, code, code, "iam", "IAM::AuthorizationSchema", "iam", "policy", "global", "")
	row["scope"] = map[string]any{"account_id": account}
	attrs := row["attributes"].(map[string]any)
	actions := make([]map[string]any, 0, len(*result.Actions))
	for _, action := range *result.Actions {
		service, _, hasSeparator := strings.Cut(action.Name, ":")
		if !hasSeparator || !strings.EqualFold(service, code) {
			return page, shared.InvalidDatabaseResponse(op, "Huawei IAM returned an action outside the selected service")
		}
		entry := map[string]any{"name": action.Name, "access_level": action.AccessLevel.Value(), "permission_only": action.PermissionOnly}
		if action.Aliases != nil {
			entry["aliases"] = *action.Aliases
		}
		if action.Resources != nil {
			entry["resources"] = *action.Resources
		}
		if action.ConditionKeys != nil {
			entry["condition_keys"] = *action.ConditionKeys
		}
		actions = append(actions, entry)
	}
	attrs["actions"] = actions
	if result.Resources != nil {
		attrs["resource_types"] = *result.Resources
	}
	if result.Conditions != nil {
		conditions := make([]map[string]any, 0, len(*result.Conditions))
		for _, item := range *result.Conditions {
			conditions = append(conditions, map[string]any{"key": item.Key, "value_type": item.ValueType.Value(), "multi_valued": item.MultiValued})
		}
		attrs["condition_keys"] = conditions
	}
	if result.Operations != nil {
		attrs["operations"] = *result.Operations
	}
	if result.Version != nil {
		attrs["version_id"] = *result.Version
	}
	attrs["evidence"] = map[string]any{"authorization_schema": "collected", "effective_access": "not_collected"}
	page.Rows, page.Scanned = []map[string]any{row}, len(actions)
	return page, nil
}
