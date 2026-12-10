// Package providers aggregates compiled cloud provider adapters.
// All seven clouds are enabled by default; exclude individual clouds at build
// time with build tags: no_aws, no_gcp, no_azure, no_alibaba, no_huawei,
// no_tencent, no_volcengine.
package providers

import (
	"context"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

// SetupDiscovery contains candidate scopes discovered from provider identity APIs.
type SetupDiscovery = shared.SetupDiscovery

// DiscoverSetup reuses compiled provider credentials for fixed read-only identity APIs.
func DiscoverSetup(ctx context.Context, p config.Profile) (SetupDiscovery, error) {
	return shared.DiscoverSetup(ctx, p)
}
