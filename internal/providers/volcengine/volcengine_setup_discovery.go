package volcengine

import (
	"context"
	volcsts "github.com/volcengine/volcengine-go-sdk/service/sts"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strconv"
)

func init() {
	shared.RegisterSetupDiscoverer(model.ProviderVolcengine, discoverVolcengineSetup)
}

func discoverVolcengineSetup(ctx context.Context, p config.Profile) (shared.SetupDiscovery, error) {
	const operation = "setup.discover_scopes"
	session, err := (&volcengineAdapter{profile: p}).session("cn-beijing", operation)
	if err != nil {
		return shared.SetupDiscovery{}, err
	}
	response, err := volcsts.New(session).GetCallerIdentityWithContext(ctx, &volcsts.GetCallerIdentityInput{})
	if err != nil {
		return shared.SetupDiscovery{}, err
	}
	result := shared.SetupDiscovery{}
	if response.AccountId != nil && *response.AccountId > 0 {
		result.Scopes = []string{strconv.FormatInt(*response.AccountId, 10)}
	}
	return result, nil
}
