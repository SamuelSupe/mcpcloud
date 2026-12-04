package providers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"

	tencent "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tcprofile "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/profile"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

const tencentCAMRolePoliciesOperation = "tencent.cam.list_role_policy_attachments"
const tencentCAMPolicyOperation = "tencent.cam.get_policy_evidence"

func tencentCAMOperations() []provider.Operation {
	role := operation(tencentCAMRolePoliciesOperation, model.ProviderTencent, "cam", "List policy attachments for one role in the verified account", detailParameters("role_id"))
	policy := operation(tencentCAMPolicyOperation, model.ProviderTencent, "cam", "Read normalized CAM policy statements for the current policy or an exact version", detailParameters("policy_id"))
	policy.Parameters["version_id"] = map[string]any{"type": "string", "description": "Optional positive numeric policy version ID"}
	role.RequestsPerRead, policy.RequestsPerRead = 2, 2
	return []provider.Operation{
		operationEvidence(role, "sts:GetCallerIdentity cam:ListAttachedRolePolicies", "attributes.attached_policies attributes.total_policy_attachments attributes.evidence"),
		operationEvidence(policy, "sts:GetCallerIdentity cam:GetPolicy cam:GetPolicyVersion", "attributes.policy_type attributes.version_id attributes.is_default_version "+iamPolicyStatementFields),
	}
}

type tencentRolePolicyCursor struct {
	Profile, Account, Role string
	Page, Size, Total      int
}

func (a *tencentAdapter) readCAMEvidence(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
	account, err := iamEvidenceAccount(req, a.profile, op)
	if err != nil {
		return provider.Page{}, err
	}
	if err := validateGlobalIAMRegion(req, op.Name); err != nil {
		return provider.Page{}, err
	}
	key := "policy_id"
	if op.Name == tencentCAMRolePoliciesOperation {
		key = "role_id"
	}
	id, _ := nativeLiteral(req.Params, key)
	numericID, err := strconv.ParseInt(id, 10, 64)
	if err != nil || numericID <= 0 || strconv.FormatInt(numericID, 10) != id {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: key + " must be a positive decimal identifier"}
	}
	versionID, _ := nativeLiteral(req.Params, "version_id")
	var version int64
	if _, supplied := req.Params["version_id"]; supplied {
		version, err = strconv.ParseInt(versionID, 10, 64)
		if err != nil || version <= 0 || strconv.FormatInt(version, 10) != versionID {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "version_id must be a positive decimal identifier"}
		}
	}
	size := req.Limit
	if size <= 0 {
		size = 100
	}
	if op.Name == tencentCAMRolePoliciesOperation && size > 200 {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "CAM attachment pages support at most 200 results"}
	}
	cursor := tencentRolePolicyCursor{Profile: a.name, Account: account, Role: id, Page: 1, Size: size}
	if req.PageToken != "" {
		encoded, ok := strings.CutPrefix(req.PageToken, "cam-role-v1.")
		if op.Name != tencentCAMRolePoliciesOperation || !ok || len(encoded) > 2048 {
			return provider.Page{}, invalidCAMRoleCursor(op.Name)
		}
		raw, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil || json.Unmarshal(raw, &cursor) != nil || cursor.Profile != a.name || cursor.Account != account || cursor.Role != id ||
			cursor.Size != size || cursor.Page < 2 || cursor.Page > 1_000_000 || cursor.Total <= (cursor.Page-1)*size {
			return provider.Page{}, invalidCAMRoleCursor(op.Name)
		}
	}
	target := groupRuleTarget{op: op.Name, cloud: a.Provider(), profile: a.name, account: account}
	credentials, err := a.credential()
	if err != nil {
		return provider.Page{}, attributeInstanceDetailError(err, op.Name)
	}
	newClient := func(endpoint string) *tencent.Client {
		settings := tcprofile.NewClientProfile()
		settings.HttpProfile.Endpoint = endpoint
		settings.NetworkFailureMaxRetries, settings.RateLimitExceededMaxRetries = 0, 0
		return tencent.NewCommonClient(credentials, "", settings)
	}
	page := provider.Page{Requests: 1}
	signed := tencentGroupRuleClient{target: target, sts: newClient("sts.tencentcloudapi.com")}
	caller, err := signed.identity(ctx)
	if err != nil {
		return page, err
	}
	if caller != account {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "caller account does not match the configured account"}
	}
	cam := newClient("cam.tencentcloudapi.com")
	page.Requests++
	if op.Name == tencentCAMRolePoliciesOperation {
		return a.readCAMRolePolicyPage(ctx, page, signed, cam, cursor)
	}
	var raw, name string
	attributes := map[string]any{"policy_id": id}
	if version > 0 {
		var result struct {
			PolicyVersion *struct {
				VersionId, IsDefaultVersion *int64
				Document                    string
			}
		}
		if err := signed.send(ctx, cam, "cam", "2019-01-16", "GetPolicyVersion", map[string]any{"PolicyId": numericID, "VersionId": version}, &result); err != nil {
			return page, err
		}
		if result.PolicyVersion == nil || result.PolicyVersion.VersionId == nil || *result.PolicyVersion.VersionId != version {
			return page, target.invalidResponse("CAM returned a different or missing policy version")
		}
		raw = result.PolicyVersion.Document
		attributes["version_id"] = versionID
		if v := result.PolicyVersion.IsDefaultVersion; v != nil && (*v == 0 || *v == 1) {
			attributes["is_default_version"] = *v == 1
		}
	} else {
		var result struct {
			PolicyName, PolicyDocument string
			Type                       *int
		}
		if err := signed.send(ctx, cam, "cam", "2019-01-16", "GetPolicy", map[string]any{"PolicyId": numericID}, &result); err != nil {
			return page, err
		}
		if result.Type != nil {
			switch *result.Type {
			case 1:
				attributes["policy_type"] = "User"
			case 2:
				attributes["policy_type"] = "QCS"
			}
		}
		name, raw = result.PolicyName, result.PolicyDocument
	}
	if name == "" {
		name = id
	}
	row := newDeepDetailRow(a.Provider(), a.name, id, name, "cam", "QCS::CAM::Policy", "iam", "policy", "global", account)
	row["attributes"] = attributes
	if err := iamStatementEvidence(row, raw, false, op.Name); err != nil {
		return page, err
	}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	return page, nil
}

func (a *tencentAdapter) readCAMRolePolicyPage(ctx context.Context, page provider.Page, signed tencentGroupRuleClient, cam *tencent.Client, cursor tencentRolePolicyCursor) (provider.Page, error) {
	var result struct {
		TotalNum *int
		List     *[]struct {
			PolicyId               int64
			PolicyName, PolicyType string
			CreateMode, Deactived  *int
		}
	}
	params := map[string]any{"RoleId": cursor.Role, "Page": cursor.Page, "Rp": cursor.Size}
	if err := signed.send(ctx, cam, "cam", "2019-01-16", "ListAttachedRolePolicies", params, &result); err != nil {
		return page, err
	}
	if result.TotalNum == nil || result.List == nil || *result.TotalNum < 0 {
		return page, signed.target.invalidResponse("CAM omitted the role attachment list or total")
	}
	if cursor.Page > 1 && *result.TotalNum != cursor.Total {
		return page, &provider.Error{Code: "inventory_changed", Operation: signed.target.op, ResourceID: cursor.Role, Message: "CAM attachment count changed; restart at the first page"}
	}
	cursor.Total = *result.TotalNum
	offset := (cursor.Page - 1) * cursor.Size
	if len(*result.List) != min(cursor.Size, cursor.Total-offset) {
		return page, signed.target.invalidResponse("CAM returned an inconsistent role attachment page")
	}
	attached := make([]map[string]any, 0, len(*result.List))
	seen := map[int64]bool{}
	for _, item := range *result.List {
		if item.PolicyId <= 0 || item.PolicyName == "" || (item.PolicyType != "QCS" && item.PolicyType != "User") || seen[item.PolicyId] {
			return page, signed.target.invalidResponse("CAM returned an invalid or duplicate policy attachment")
		}
		seen[item.PolicyId] = true
		value := map[string]any{"policy_id": strconv.FormatInt(item.PolicyId, 10), "policy_name": item.PolicyName, "policy_type": item.PolicyType}
		if flag := item.Deactived; flag != nil && (*flag == 0 || *flag == 1) {
			value["deactivated"] = *flag == 1
		}
		if item.CreateMode != nil && *item.CreateMode >= 0 {
			value["create_mode"] = *item.CreateMode
		}
		attached = append(attached, value)
	}
	row := newDeepDetailRow(a.Provider(), a.name, cursor.Role, cursor.Role, "cam", "QCS::CAM::Role", "iam", "role", "global", cursor.Account)
	attrs := row["attributes"].(map[string]any)
	attrs["attached_policies"], attrs["total_policy_attachments"] = attached, cursor.Total
	attrs["evidence"] = map[string]any{"role_policy_attachments": "collected", "effective_access": "not_collected"}
	page.Rows, page.Scanned = []map[string]any{row}, len(attached)
	if offset+len(attached) < cursor.Total {
		cursor.Page++
		raw, _ := json.Marshal(cursor)
		page.NextToken = "cam-role-v1." + base64.RawURLEncoding.EncodeToString(raw)
	}
	return page, nil
}

func invalidCAMRoleCursor(operation string) error {
	return &provider.Error{Code: "invalid_cursor", Operation: operation, Message: "CAM policy cursor must match the original role, account, profile and page size"}
}
