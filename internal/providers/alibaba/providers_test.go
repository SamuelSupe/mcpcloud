package alibaba

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	alics "github.com/aliyun/alibaba-cloud-sdk-go/services/cs"
	aliecs "github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
	alirds "github.com/aliyun/alibaba-cloud-sdk-go/services/rds"
	"testing"
)

func TestAlibabaDeepDetailsUseFixedSDKCallsAndAccountRegion(t *testing.T) {
	var rdsRequest *alirds.DescribeDBInstanceAttributeRequest
	var csRequest *alics.DescribeClusterDetailRequest
	previousRDS, previousCS := newAlibabaRDSDetailClient, newAlibabaCSDetailClient
	t.Cleanup(func() { newAlibabaRDSDetailClient, newAlibabaCSDetailClient = previousRDS, previousCS })
	newAlibabaRDSDetailClient = func(_ config.Profile, region string) (alibabaRDSDetailAPI, error) {
		if region != "cn-shanghai" {
			t.Errorf("Alibaba RDS region = %q, want cn-shanghai", region)
		}
		return alibabaRDSDeepStub{capture: &rdsRequest}, nil
	}
	newAlibabaCSDetailClient = func(_ config.Profile, region string) (alibabaCSDetailAPI, error) {
		if region != "cn-shanghai" {
			t.Errorf("Alibaba CS region = %q, want cn-shanghai", region)
		}
		return alibabaCSDeepStub{capture: &csRequest}, nil
	}
	adapter := &alibabaAdapter{name: "alibaba-prod", profile: config.Profile{Scopes: config.Scopes{Accounts: []string{"123456789012"}}, Regions: []string{"cn-shanghai"}}}
	for _, tt := range []struct {
		operation string
		params    map[string]any
	}{
		{operation: "alibaba.rds.describe_db_instance_attribute", params: map[string]any{"db_instance_id": "db-1"}},
		{operation: "alibaba.cs.describe_cluster_detail", params: map[string]any{"cluster_id": "cluster-a"}},
	} {
		_, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: tt.operation, Region: "cn-shanghai", Params: tt.params})
		shared.RequireDeepProviderError(t, err, tt.operation, "alibaba_api_error")
	}
	if rdsRequest == nil || rdsRequest.DBInstanceId != "db-1" {
		t.Fatalf("Alibaba RDS request = %#v, want DBInstanceId db-1", rdsRequest)
	}
	if csRequest == nil || csRequest.ClusterId != "cluster-a" {
		t.Fatalf("Alibaba CS request = %#v, want ClusterId cluster-a", csRequest)
	}
}

func TestAlibabaInstanceDetailUsesFixedDescribeInstanceAttributeRequest(t *testing.T) {
	var captured *aliecs.DescribeInstanceAttributeRequest
	previous := newAlibabaECSDetailClient
	t.Cleanup(func() { newAlibabaECSDetailClient = previous })
	newAlibabaECSDetailClient = func(_ config.Profile, region string) (alibabaECSDetailAPI, error) {
		if region != "cn-shanghai" {
			t.Errorf("Alibaba detail region = %q, want cn-shanghai", region)
		}
		return alibabaInstanceDetailStub{capture: &captured, response: &aliecs.DescribeInstanceAttributeResponse{InstanceId: "i-1", InstanceName: "web-1", RegionId: "cn-shanghai"}}, nil
	}
	adapter := &alibabaAdapter{name: "alibaba-prod", profile: config.Profile{Scopes: config.Scopes{Accounts: []string{"123456789012"}}, Regions: []string{"cn-shanghai"}}}
	page, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: "alibaba.ecs.describe_instance_attribute", Region: "cn-shanghai", Params: map[string]any{"instance_id": "i-1"}})
	if err != nil {
		t.Fatalf("Alibaba detail NativeRead() error = %v", err)
	}
	if captured == nil || captured.InstanceId != "i-1" {
		t.Fatalf("Alibaba request = %#v, want exactly the requested instance ID", captured)
	}
	if len(page.Rows) != 1 || page.Rows[0]["id"] != "i-1" || page.Rows[0]["name"] != "web-1" {
		t.Fatalf("Alibaba detail page = %#v, want one normalized row", page)
	}
}
