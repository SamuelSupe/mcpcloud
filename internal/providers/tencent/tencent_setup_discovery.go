package tencent

import (
	"context"
	"encoding/json"
	"fmt"
	tchttp "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/http"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func init() {
	shared.RegisterSetupDiscoverer(model.ProviderTencent, discoverTencentSetup)
}

func discoverTencentSetup(ctx context.Context, p config.Profile) (shared.SetupDiscovery, error) {
	const operation = "setup.discover_scopes"
	client, err := (&tencentAdapter{profile: p}).tencentClient("sts.tencentcloudapi.com", "ap-guangzhou", operation)
	if err != nil {
		return shared.SetupDiscovery{}, err
	}
	request := tchttp.NewCommonRequest("sts", "2018-08-13", "GetCallerIdentity")
	request.SetContext(ctx)
	response := tchttp.NewCommonResponse()
	if err := client.Send(request, response); err != nil {
		return shared.SetupDiscovery{}, err
	}
	var envelope struct {
		Response struct {
			AccountID string `json:"AccountId"`
			Error     *struct {
				Code string `json:"Code"`
			} `json:"Error"`
		} `json:"Response"`
	}
	if err := json.Unmarshal(response.GetBody(), &envelope); err != nil {
		return shared.SetupDiscovery{}, err
	}
	if envelope.Response.Error != nil {
		return shared.SetupDiscovery{}, fmt.Errorf("identity request failed")
	}
	return shared.SetupDiscovery{Scopes: []string{envelope.Response.AccountID}}, nil
}
