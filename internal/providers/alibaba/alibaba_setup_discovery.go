package alibaba

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	alists "github.com/aliyun/alibaba-cloud-sdk-go/services/sts"
)

func init() {
	shared.RegisterSetupDiscoverer(model.ProviderAlibaba, discoverAlibabaSetup)
}

func discoverAlibabaSetup(ctx context.Context, p config.Profile) (shared.SetupDiscovery, error) {
	client, err := (&alibabaAdapter{profile: p}).client()
	if err != nil {
		return shared.SetupDiscovery{}, err
	}
	client.SetTransport(alibabaSafeTransport(ctx))
	request := alists.CreateGetCallerIdentityRequest()
	request.Scheme = "https"
	request.Domain = "sts.cn-hangzhou.aliyuncs.com"
	setAlibabaTimeout(ctx, request.RpcRequest)
	response := alists.CreateGetCallerIdentityResponse()
	if err := client.DoAction(request, response); err != nil {
		return shared.SetupDiscovery{}, err
	}
	return shared.SetupDiscovery{Scopes: []string{response.AccountId}}, nil
}
