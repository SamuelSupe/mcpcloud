package aws

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"testing"
)

func BenchmarkAWSSDKConfigRepeated(b *testing.B) {
	b.Setenv("BENCH_AWS_AK", "AKIAIOSFODNN7EXAMPLE")
	b.Setenv("BENCH_AWS_SK", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	a := newAWSAdapter("aws-prod", config.Profile{
		Provider: model.ProviderAWS,
		Credential: config.Credential{
			Source: "env",
			Env: map[string]string{
				"AWS_ACCESS_KEY_ID":     "BENCH_AWS_AK",
				"AWS_SECRET_ACCESS_KEY": "BENCH_AWS_SK",
			},
		},
		Regions: []string{"us-east-1"},
	})
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := a.sdkConfig(ctx, "us-east-1", awsInventoryOperation); err != nil {
			b.Fatal(err)
		}
	}
}
