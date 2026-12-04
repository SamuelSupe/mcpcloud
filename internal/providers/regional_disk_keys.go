package providers

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	alikms "github.com/aliyun/alibaba-cloud-sdk-go/services/kms"
	hwbasic "github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/basic"
	hwkms "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/kms/v2"
	hwkmsmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/kms/v2/model"
	hwkmsregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/kms/v2/region"
	tencent "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tcprofile "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/profile"

	"mcpcloud/internal/provider"
)

var cloudKMSUUID = regexp.MustCompile(`^[0-9a-z]{8}(-[0-9a-z]{4}){3}-[0-9a-z]{12}$`)

func (r regionalDiskRead) collectKeyManager(req provider.NativeRequest, page *provider.Page, row map[string]any, key string, cost int, resolve func() (string, int, error)) {
	attrs := row["attributes"].(map[string]any)
	if key == "" || attrs["encrypted"] == false {
		return
	}
	evidence := attrs["evidence"].(map[string]any)
	if req.RequestBudget > 0 && req.RequestBudget-page.Requests < cost {
		evidence["encryption_key_manager"] = "unavailable"
		page.Incomplete = &provider.Error{Code: "query_budget_exceeded", Operation: r.operation.Name, ResourceID: r.id, Message: "request budget prevented key ownership verification"}
		return
	}
	manager, calls, err := resolve()
	page.Requests += calls
	if err != nil {
		page.Incomplete = auditReadIssue(r.operation.Name, r.id, "could not verify the encryption key manager", err)
		evidence["encryption_key_manager"] = storageEvidenceState(page.Incomplete)
	} else if manager != "" {
		attrs["encryption_key_manager"], evidence["encryption_key_manager"] = manager, "collected"
	}
}

func (client alibabaGroupRuleClient) keyManager(ctx context.Context, key string) (string, int, error) {
	const serviceAlias = "alias/acs/ecs"
	if key == serviceAlias {
		return "platform", 0, nil
	}
	if !cloudKMSUUID.MatchString(key) && !(strings.HasPrefix(key, "key-") && cloudRegionPattern.MatchString(key)) {
		return "", 0, nil
	}
	request := alikms.CreateDescribeKeyRequest()
	request.Scheme, request.Domain, request.KeyId = "https", "kms."+client.target.region+".aliyuncs.com", key
	setAlibabaTimeout(ctx, request.RpcRequest)
	result := alikms.CreateDescribeKeyResponse()
	if err := client.client.DoAction(request, result); err != nil {
		return "", 1, client.apiError(ctx, err)
	}
	prefix := "acs:kms:" + client.target.region + ":" + client.target.account + ":"
	if result.KeyMetadata.KeyId != key || result.KeyMetadata.Arn != prefix+"key/"+key {
		return "", 1, client.target.invalidResponse("Alibaba KMS did not confirm the bound key account and region")
	}
	aliases := alikms.CreateListAliasesByKeyIdRequest()
	aliases.Scheme, aliases.Domain, aliases.KeyId = "https", request.Domain, key
	aliases.PageNumber, aliases.PageSize = requests.NewInteger(1), requests.NewInteger(100)
	setAlibabaTimeout(ctx, aliases.RpcRequest)
	aliasResult := alikms.CreateListAliasesByKeyIdResponse()
	if err := client.client.DoAction(aliases, aliasResult); err != nil {
		return "", 2, client.apiError(ctx, err)
	}
	var response struct {
		TotalCount *int
		Aliases    struct{ Alias []alikms.Alias }
	}
	if json.Unmarshal(aliasResult.GetHttpContentBytes(), &response) != nil || response.TotalCount == nil ||
		*response.TotalCount != len(response.Aliases.Alias) || aliasResult.PageNumber != 1 {
		return "", 2, client.target.invalidResponse("Alibaba KMS did not return the complete key alias set")
	}
	for _, alias := range response.Aliases.Alias {
		if alias.KeyId != key || !strings.HasPrefix(alias.AliasName, "alias/") || alias.AliasArn != prefix+alias.AliasName {
			return "", 2, client.target.invalidResponse("Alibaba KMS returned an alias for a different scope or key")
		}
	}
	for _, alias := range response.Aliases.Alias {
		if strings.HasPrefix(alias.AliasName, "alias/acs/") {
			return "platform", 2, nil
		}
	}
	return "customer", 2, nil
}

func (target groupRuleTarget) huaweiKeyManager(ctx context.Context, credentials *hwbasic.Credentials, key string) (string, int, error) {
	if !cloudKMSUUID.MatchString(key) {
		return "", 0, nil
	}
	region, err := hwkmsregion.SafeValueOf(target.region)
	if err != nil {
		return "", 0, &provider.Error{Code: "capability_unavailable", Operation: target.op, Message: "Huawei KMS is unavailable in the selected region"}
	}
	cfg := huaweiHTTPConfig(ctx)
	cfg.WithHttpRoundTripper(huaweiRDSRequestTransport{ctx})
	client, err := hwkms.KmsClientBuilder().WithRegion(region).WithCredential(credentials).WithHttpConfig(cfg).SafeBuild()
	if err != nil {
		return "", 0, huaweiScopedReadError(ctx, target.op, "KMS key", err)
	}
	out, err := hwkms.NewKmsClient(client).ListKeyDetail(&hwkmsmodel.ListKeyDetailRequest{Body: &hwkmsmodel.OperateKeyRequestBody{KeyId: key}})
	if err != nil {
		return "", 1, huaweiScopedReadError(ctx, target.op, "KMS key", err)
	}
	if out.KeyInfo == nil || deref(out.KeyInfo.KeyId) != key {
		return "", 1, target.invalidResponse("Huawei KMS did not confirm the bound key")
	}
	switch deref(out.KeyInfo.DefaultKeyFlag) {
	case "0":
		return "customer", 1, nil
	case "1":
		return "platform", 1, nil
	default:
		return "", 1, target.invalidResponse("Huawei KMS omitted the default-key flag")
	}
}

func (signed tencentGroupRuleClient) keyManager(ctx context.Context, credentials tencent.CredentialIface, region, key string) (string, int, error) {
	if !cloudKMSUUID.MatchString(key) {
		return "", 0, nil
	}
	cfg := tcprofile.NewClientProfile()
	cfg.HttpProfile.Endpoint = "kms.tencentcloudapi.com"
	cfg.NetworkFailureMaxRetries, cfg.RateLimitExceededMaxRetries = 0, 0
	client := tencent.NewCommonClient(credentials, region, cfg)
	var out struct {
		KeyMetadata *struct{ KeyId, Owner string }
	}
	if err := signed.send(ctx, client, "kms", "2019-01-18", "DescribeKey", map[string]any{"KeyId": key}, &out); err != nil {
		return "", 1, err
	}
	if out.KeyMetadata == nil || out.KeyMetadata.KeyId != key || out.KeyMetadata.Owner == "" {
		return "", 1, signed.target.invalidResponse("Tencent KMS did not confirm the bound key and its creator type")
	}
	if out.KeyMetadata.Owner == "user" {
		return "customer", 1, nil
	}
	return "platform", 1, nil
}
