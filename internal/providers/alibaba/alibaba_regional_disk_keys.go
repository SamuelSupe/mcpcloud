package alibaba

import (
	"context"
	"encoding/json"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	alikms "github.com/aliyun/alibaba-cloud-sdk-go/services/kms"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
)

func (client alibabaGroupRuleClient) keyManager(ctx context.Context, key string) (string, int, error) {
	const serviceAlias = "alias/acs/ecs"
	if key == serviceAlias {
		return "platform", 0, nil
	}
	if !shared.CloudKMSUUID.MatchString(key) && !(strings.HasPrefix(key, "key-") && shared.CloudRegionPattern.MatchString(key)) {
		return "", 0, nil
	}
	request := alikms.CreateDescribeKeyRequest()
	request.Scheme, request.Domain, request.KeyId = "https", "kms."+client.target.Region+".aliyuncs.com", key
	setAlibabaTimeout(ctx, request.RpcRequest)
	result := alikms.CreateDescribeKeyResponse()
	if err := client.client.DoAction(request, result); err != nil {
		return "", 1, client.apiError(ctx, err)
	}
	prefix := "acs:kms:" + client.target.Region + ":" + client.target.Account + ":"
	if result.KeyMetadata.KeyId != key || result.KeyMetadata.Arn != prefix+"key/"+key {
		return "", 1, client.target.InvalidResponse("Alibaba KMS did not confirm the bound key account and region")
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
		return "", 2, client.target.InvalidResponse("Alibaba KMS did not return the complete key alias set")
	}
	for _, alias := range response.Aliases.Alias {
		if alias.KeyId != key || !strings.HasPrefix(alias.AliasName, "alias/") || alias.AliasArn != prefix+alias.AliasName {
			return "", 2, client.target.InvalidResponse("Alibaba KMS returned an alias for a different scope or key")
		}
	}
	for _, alias := range response.Aliases.Alias {
		if strings.HasPrefix(alias.AliasName, "alias/acs/") {
			return "platform", 2, nil
		}
	}
	return "customer", 2, nil
}
