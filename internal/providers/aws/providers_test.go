package aws

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAWSNativeReadRejectsUnregisteredOperationsBeforeCredentialUse(t *testing.T) {
	adapter := &awsAdapter{name: "aws-prod", profile: config.Profile{Provider: model.ProviderAWS}}
	for _, operation := range []string{"aws.ec2.delete_instances", "https://169.254.169.254/latest/meta-data", "ListResources"} {
		_, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: operation})
		if err == nil || !strings.Contains(err.Error(), "operation is not registered") {
			t.Errorf("NativeRead(%q) error = %v, want operation allowlist rejection", operation, err)
		}
	}
}

func TestAWSNativeReadAllowsOnlyRegisteredOperationAndStopsAtCredentialBoundary(t *testing.T) {
	t.Setenv("CLOUDINQUIRE_TEST_AWS_ACCESS", "")
	t.Setenv("CLOUDINQUIRE_TEST_AWS_SECRET", "")
	adapter := &awsAdapter{
		name: "aws-prod",
		profile: config.Profile{
			Provider: model.ProviderAWS,
			Credential: config.Credential{
				Source: "env",
				Env: map[string]string{
					"AWS_ACCESS_KEY_ID":     "CLOUDINQUIRE_TEST_AWS_ACCESS",
					"AWS_SECRET_ACCESS_KEY": "CLOUDINQUIRE_TEST_AWS_SECRET",
				},
			},
		},
	}
	_, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: awsInventoryOperation})
	if err == nil || !strings.Contains(err.Error(), "AWS credential environment variables are not set") {
		t.Fatalf("registered NativeRead() error = %v, want credential readiness error before API access", err)
	}
	var providerErr *provider.Error
	if !shared.AsProviderError(err, &providerErr) || providerErr.Code != "missing_credentials" {
		t.Fatalf("registered NativeRead() error = %#v, want provider.Error{Code: missing_credentials}", err)
	}
}

func TestAWSMetadataExposesOnlyReadOnlyInventoryOperation(t *testing.T) {
	adapter := &awsAdapter{name: "aws-prod", profile: config.Profile{Provider: model.ProviderAWS}}
	operations := adapter.Operations()
	if len(operations) != len(shared.NativeProductCatalog)+12+len(awsDirectOperations())+len(awsStorageOperations())+len(awsAssetPostureOperations())+len(awsIAMEvidenceOperations()) || operations[0].Name != awsInventoryOperation {
		t.Fatalf("Operations() = %d entries, want the AWS read operations", len(operations))
	}
	shared.AssertNativeProductNames(t, adapter, operations)
	for _, capability := range adapter.Capabilities() {
		for _, operation := range capability.Operations {
			if strings.Contains(strings.ToLower(operation), "delete") || strings.Contains(strings.ToLower(operation), "write") {
				t.Fatalf("capability exposes a write-like operation %q", operation)
			}
		}
	}
}

func TestNativeProductErrorsAreAttributedToProductOperation(t *testing.T) {
	spec := shared.NativeProductCatalog[0]
	operation := shared.NativeProductOperationName(model.ProviderAWS, spec)
	upstream := &provider.Error{Code: "permission_denied", Message: "inventory denied", Operation: awsInventoryOperation}
	_, err := shared.CompleteNativeProduct(provider.Page{}, upstream, spec, operation)
	var providerErr *provider.Error
	if !shared.AsProviderError(err, &providerErr) || providerErr.Operation != operation || providerErr.Code != upstream.Code {
		t.Fatalf("completeNativeProduct() error = %#v, want operation attribution to %q", err, operation)
	}
}

func testAWSSTSServer(t *testing.T, account *string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		acc := *account
		fmt.Fprintf(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Account>%s</Account><Arn>arn:aws:iam::%s:role/test</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`, acc, acc)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AWS_ENDPOINT_URL_STS", srv.URL)
	return srv
}

func TestAWSDeepDetailsUseFixedSDKCallsAndScope(t *testing.T) {
	t.Setenv("MCP_TEST_AWS_ACCESS", "access")
	t.Setenv("MCP_TEST_AWS_SECRET", "secret")
	stsAccount := "123456789012"
	testAWSSTSServer(t, &stsAccount)
	var rdsInput *rds.DescribeDBInstancesInput
	var eksInput *eks.DescribeClusterInput
	previousRDS, previousEKS := newAWSRDSDetailClient, newAWSEKSDetailClient
	t.Cleanup(func() { newAWSRDSDetailClient, newAWSEKSDetailClient = previousRDS, previousEKS })
	newAWSRDSDetailClient = func(cfg awsbase.Config) awsRDSDetailAPI {
		if cfg.Region != "us-east-1" {
			t.Errorf("AWS RDS region = %q, want us-east-1", cfg.Region)
		}
		return awsRDSDeepStub{capture: &rdsInput}
	}
	newAWSEKSDetailClient = func(cfg awsbase.Config) awsEKSDetailAPI {
		if cfg.Region != "us-east-1" {
			t.Errorf("AWS EKS region = %q, want us-east-1", cfg.Region)
		}
		return awsEKSDeepStub{capture: &eksInput}
	}
	adapter := &awsAdapter{name: "aws-prod", profile: config.Profile{
		Credential: config.Credential{Source: "env", Env: map[string]string{"AWS_ACCESS_KEY_ID": "MCP_TEST_AWS_ACCESS", "AWS_SECRET_ACCESS_KEY": "MCP_TEST_AWS_SECRET"}},
		Scopes:     config.Scopes{Accounts: []string{"123456789012"}}, Regions: []string{"us-east-1"},
	}}
	for _, tt := range []struct {
		operation string
		params    map[string]any
	}{
		{operation: "aws.rds.describe_db_instance", params: map[string]any{"db_instance_identifier": "db-1"}},
		{operation: "aws.eks.describe_cluster", params: map[string]any{"name": "cluster-a"}},
	} {
		_, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: tt.operation, Region: "us-east-1", Params: tt.params})
		if err != nil {
			t.Fatalf("%s NativeRead() error = %v, want stubbed success", tt.operation, err)
		}
	}
	if rdsInput == nil || awsbase.ToString(rdsInput.DBInstanceIdentifier) != "db-1" {
		t.Fatalf("AWS RDS input = %#v, want only DB instance identifier db-1", rdsInput)
	}
	if eksInput == nil || awsbase.ToString(eksInput.Name) != "cluster-a" {
		t.Fatalf("AWS EKS input = %#v, want only cluster name cluster-a", eksInput)
	}
	if _, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: "aws.rds.describe_db_instance", Region: "us-west-2", Params: map[string]any{"db_instance_identifier": "db-1"}}); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("AWS deep detail out-of-allowlist region error = %#v, want scope_not_allowed", err)
	}
	stsAccount = "210987654321"
	if _, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: "aws.rds.describe_db_instance", Region: "us-east-1", Params: map[string]any{"db_instance_identifier": "db-1"}}); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("AWS deep detail wrong caller account error = %#v, want scope_not_allowed", err)
	}
}

func TestAWSInstanceDetailUsesFixedDescribeInstancesRequest(t *testing.T) {
	t.Setenv("MCP_TEST_AWS_ACCESS", "access")
	t.Setenv("MCP_TEST_AWS_SECRET", "secret")
	stsAccount := "123456789012"
	testAWSSTSServer(t, &stsAccount)
	owner := "123456789012"
	var captured *ec2.DescribeInstancesInput
	previous := newAWSEC2DescribeClient
	t.Cleanup(func() { newAWSEC2DescribeClient = previous })
	newAWSEC2DescribeClient = func(cfg awsbase.Config) awsEC2DescribeAPI {
		if cfg.Region != "ap-southeast-1" {
			t.Errorf("AWS detail SDK region = %q, want ap-southeast-1", cfg.Region)
		}
		return awsInstanceDetailStub{capture: &captured, output: &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{OwnerId: &owner, Instances: []ec2types.Instance{{InstanceId: awsbase.String("i-1"), State: &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning}, Tags: []ec2types.Tag{{Key: awsbase.String("Name"), Value: awsbase.String("web-1")}}}}}}}}
	}
	adapter := &awsAdapter{
		name: "aws-prod",
		profile: config.Profile{
			Credential: config.Credential{Source: "env", Env: map[string]string{"AWS_ACCESS_KEY_ID": "MCP_TEST_AWS_ACCESS", "AWS_SECRET_ACCESS_KEY": "MCP_TEST_AWS_SECRET"}},
			Scopes:     config.Scopes{Accounts: []string{"123456789012"}},
			Regions:    []string{"ap-southeast-1"},
		},
	}
	page, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: "aws.ec2.describe_instance", Region: "ap-southeast-1", Params: map[string]any{"instance_id": "i-1"}})
	if err != nil {
		t.Fatalf("AWS detail NativeRead() error = %v", err)
	}
	if captured == nil || len(captured.InstanceIds) != 1 || captured.InstanceIds[0] != "i-1" {
		t.Fatalf("AWS DescribeInstances input = %#v, want exactly the requested instance ID", captured)
	}
	if len(page.Rows) != 1 || page.Rows[0]["id"] != "i-1" || page.Rows[0]["name"] != "web-1" || page.Scanned != 1 || page.Requests != 2 {
		t.Fatalf("AWS detail page = %#v, want one normalized row and STS+EC2 request accounting", page)
	}
	owner = "210987654321"
	page, err = adapter.NativeRead(t.Context(), provider.NativeRequest{Operation: "aws.ec2.describe_instance", Region: "ap-southeast-1", Params: map[string]any{"instance_id": "i-1"}})
	if !shared.HasProviderErrorCode(err, "scope_not_allowed") || len(page.Rows) != 0 {
		t.Fatalf("different EC2 reservation owner: %+v %v", page, err)
	}
	owner = "123456789012"
	stsAccount = "210987654321"
	page, err = adapter.NativeRead(t.Context(), provider.NativeRequest{Operation: "aws.ec2.describe_instance", Region: "ap-southeast-1", Params: map[string]any{"instance_id": "i-1"}})
	if !shared.HasProviderErrorCode(err, "scope_not_allowed") || len(page.Rows) != 0 {
		t.Fatalf("different STS caller account: %+v %v", page, err)
	}
}
