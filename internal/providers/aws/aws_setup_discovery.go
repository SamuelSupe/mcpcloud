package aws

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	awssts "github.com/aws/aws-sdk-go-v2/service/sts"
)

func init() {
	shared.RegisterSetupDiscoverer(model.ProviderAWS, discoverAWSSetup)
}

func discoverAWSSetup(ctx context.Context, p config.Profile) (shared.SetupDiscovery, error) {
	const operation = "setup.discover_scopes"
	a := &awsAdapter{profile: p}
	cfg, err := a.sdkConfig(ctx, "", operation)
	if err != nil {
		return shared.SetupDiscovery{}, err
	}
	hint := cfg.Region
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	identity, err := awssts.NewFromConfig(cfg).GetCallerIdentity(ctx, &awssts.GetCallerIdentityInput{})
	if err != nil {
		return shared.SetupDiscovery{}, err
	}
	result := shared.SetupDiscovery{Region: hint}
	if identity.Account != nil {
		result.Scopes = []string{*identity.Account}
	}
	return result, nil
}
