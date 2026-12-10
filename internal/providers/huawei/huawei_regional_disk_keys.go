package huawei

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	hwbasic "github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/basic"
	hwkms "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/kms/v2"
	hwkmsmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/kms/v2/model"
	hwkmsregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/kms/v2/region"
)

func huaweiKeyManager(ctx context.Context, target shared.GroupRuleTarget, credentials *hwbasic.Credentials, key string) (string, int, error) {
	if !shared.CloudKMSUUID.MatchString(key) {
		return "", 0, nil
	}
	region, err := hwkmsregion.SafeValueOf(target.Region)
	if err != nil {
		return "", 0, &provider.Error{Code: "capability_unavailable", Operation: target.Op, Message: "Huawei KMS is unavailable in the selected region"}
	}
	cfg := huaweiHTTPConfig(ctx)
	cfg.WithHttpRoundTripper(huaweiRDSRequestTransport{ctx})
	client, err := hwkms.KmsClientBuilder().WithRegion(region).WithCredential(credentials).WithHttpConfig(cfg).SafeBuild()
	if err != nil {
		return "", 0, huaweiScopedReadError(ctx, target.Op, "KMS key", err)
	}
	out, err := hwkms.NewKmsClient(client).ListKeyDetail(&hwkmsmodel.ListKeyDetailRequest{Body: &hwkmsmodel.OperateKeyRequestBody{KeyId: key}})
	if err != nil {
		return "", 1, huaweiScopedReadError(ctx, target.Op, "KMS key", err)
	}
	if out.KeyInfo == nil || shared.Deref(out.KeyInfo.KeyId) != key {
		return "", 1, target.InvalidResponse("Huawei KMS did not confirm the bound key")
	}
	switch shared.Deref(out.KeyInfo.DefaultKeyFlag) {
	case "0":
		return "customer", 1, nil
	case "1":
		return "platform", 1, nil
	default:
		return "", 1, target.InvalidResponse("Huawei KMS omitted the default-key flag")
	}
}
