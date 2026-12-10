package alibaba

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/auth"
	alicred "github.com/aliyun/alibaba-cloud-sdk-go/sdk/auth/credentials"
	"net/http"
)

func alibabaSDKConfig() *sdk.Config {
	return sdk.NewConfig().WithScheme("HTTPS")
}

func alibabaSDKCredential(profile config.Profile, operation string) (auth.Credential, error) {
	if profile.Credential.Source != "env" {
		return nil, nil
	}
	access := shared.EnvValue(profile, "ALIBABA_CLOUD_ACCESS_KEY_ID", "ALIBABA_CLOUD_ACCESS_KEY_ID")
	secret := shared.EnvValue(profile, "ALIBABA_CLOUD_ACCESS_KEY_SECRET", "ALIBABA_CLOUD_ACCESS_KEY_SECRET")
	token := shared.EnvValue(profile, "ALIBABA_CLOUD_SECURITY_TOKEN", "ALIBABA_CLOUD_SECURITY_TOKEN")
	if access == "" || secret == "" {
		return nil, &provider.Error{Code: "missing_credentials", Operation: operation, Message: "Alibaba Cloud credential environment variables are not set"}
	}
	if token != "" {
		return alicred.NewStsTokenCredential(access, secret, token), nil
	}
	return alicred.NewAccessKeyCredential(access, secret), nil
}

func alibabaSafeTransport(ctx context.Context) http.RoundTripper {
	return shared.SetupContextTransport{
		Ctx:  ctx,
		Next: providerkit.NoRedirectTransport(providerkit.SafeTransport(), true),
	}
}

func attachAlibabaTransport(ctx context.Context, client any) {
	if setter, ok := client.(interface{ SetTransport(http.RoundTripper) }); ok {
		setter.SetTransport(alibabaSafeTransport(ctx))
	}
}
