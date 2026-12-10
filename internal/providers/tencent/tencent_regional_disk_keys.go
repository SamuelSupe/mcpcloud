package tencent

import (
	"context"
	tencent "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func (signed tencentGroupRuleClient) keyManager(ctx context.Context, credentials tencent.CredentialIface, region, key string) (string, int, error) {
	if !shared.CloudKMSUUID.MatchString(key) {
		return "", 0, nil
	}
	client := newTencentCommonClient(credentials, region, "kms.tencentcloudapi.com")
	var out struct {
		KeyMetadata *struct{ KeyId, Owner string }
	}
	if err := signed.send(ctx, client, "kms", "2019-01-18", "DescribeKey", map[string]any{"KeyId": key}, &out); err != nil {
		return "", 1, err
	}
	if out.KeyMetadata == nil || out.KeyMetadata.KeyId != key || out.KeyMetadata.Owner == "" {
		return "", 1, signed.target.InvalidResponse("Tencent KMS did not confirm the bound key and its creator type")
	}
	if out.KeyMetadata.Owner == "user" {
		return "customer", 1, nil
	}
	return "platform", 1, nil
}
