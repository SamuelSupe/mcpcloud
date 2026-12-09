package huawei

import (
	"context"
	"mcpcloud/internal/config"
	"mcpcloud/internal/model"
	"mcpcloud/internal/providers/shared"
)

func init() {
	shared.RegisterSetupDiscoverer(model.ProviderHuawei, func(context.Context, config.Profile) (shared.SetupDiscovery, error) {
		return shared.SetupDiscovery{}, nil
	})
}
