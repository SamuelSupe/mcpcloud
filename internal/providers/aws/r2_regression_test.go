package aws

import (
	"context"
	"testing"

	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func TestAWSReturnRoutesMatchesCanonicalIPv6(t *testing.T) {
	route := types.Route{DestinationIpv6CidrBlock: awsbase.String("2001:0DB8:0000:0000::/32")}
	if !awsRouteMatchesDestination(route, "2001:db8::/32") {
		t.Fatal("expected canonical IPv6 prefix 2001:db8::/32 to match uncondensed EC2 route 2001:0DB8:0000:0000::/32")
	}
	if awsRouteMatchesDestination(route, "2001:db9::/32") {
		t.Fatal("unexpected match for unrelated IPv6 CIDR")
	}
}

func TestAWSPreCallServiceAllowlist(t *testing.T) {
	a := newAWSAdapter("aws-s3-only", config.Profile{
		Provider:   model.ProviderAWS,
		Credential: config.Credential{Source: "env"},
		Scopes:     config.Scopes{Accounts: []string{"123456789012"}},
		Regions:    []string{"us-east-1"},
		Services:   []string{"s3"},
	})
	cases := []provider.NativeRequest{
		{Operation: awsCredentialReportOperation, Region: "us-east-1"},
		{Operation: awsRoleTrustOperation, Region: "us-east-1", Params: map[string]any{"role_name": "admin"}},
		{Operation: provider.AWSInterfaceRoutingOperation, Region: "us-east-1", Params: map[string]any{"network_interface_id": "eni-12345678"}},
		{Operation: provider.AWSRDSInstanceTLSOperation, Region: "us-east-1", Params: map[string]any{"db_instance_identifier": "db-prod"}},
		{Operation: shared.AwsRDSBackupEventsSpec().Name, Region: "us-east-1", Params: map[string]any{"db_instance_identifier": "db-prod"}},
		{Operation: shared.AwsRDSTLSOperationSpec().Name, Region: "us-east-1", Params: map[string]any{"db_parameter_group_name": "default.postgres16"}},
		{Operation: shared.AwsTrailEvidenceOperation().Name, Region: "us-east-1", Params: map[string]any{"trail_arn": "arn:aws:cloudtrail:us-east-1:123456789012:trail/main"}},
	}
	for _, req := range cases {
		page, err := a.NativeRead(context.Background(), req)
		if !shared.HasProviderErrorCode(err, "scope_not_allowed") || page.Requests != 0 {
			t.Fatalf("%s with Services=[s3] got (reqs=%d, err=%v), want (0, scope_not_allowed)", req.Operation, page.Requests, err)
		}
	}
}
