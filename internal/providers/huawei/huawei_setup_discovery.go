package huawei

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func init() {
	shared.RegisterSetupDiscoverer(model.ProviderHuawei, func(context.Context, config.Profile) (shared.SetupDiscovery, error) {
		return shared.SetupDiscovery{}, nil
	})
}
