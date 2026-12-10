package tencent

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	tencent "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tchttp "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/http"
	"strings"
	"testing"
)

func TestTencentDeepDetailsUseFixedActionsAndAccountRegion(t *testing.T) {
	t.Setenv("MCP_TEST_TENCENT_DEEP_ID", "secret-id")
	t.Setenv("MCP_TEST_TENCENT_DEEP_KEY", "secret-key")
	var cdbRequest, tkeRequest tencentDetailRequest
	previousCDB, previousTKE := newTencentCDBDetailClient, newTencentTKEDetailClient
	t.Cleanup(func() { newTencentCDBDetailClient, newTencentTKEDetailClient = previousCDB, previousTKE })
	newTencentCDBDetailClient = func(_ tencent.CredentialIface, region string) tencentDetailSender {
		if region != "ap-singapore" {
			t.Errorf("Tencent CDB region = %q, want ap-singapore", region)
		}
		return tencentInstanceDetailStub{capture: &cdbRequest, err: fmt.Errorf("stub CDB")}
	}
	newTencentTKEDetailClient = func(_ tencent.CredentialIface, region string) tencentDetailSender {
		if region != "ap-singapore" {
			t.Errorf("Tencent TKE region = %q, want ap-singapore", region)
		}
		return tencentInstanceDetailStub{capture: &tkeRequest, err: fmt.Errorf("stub TKE")}
	}
	adapter := &tencentAdapter{name: "tencent-prod", profile: config.Profile{
		Credential: config.Credential{Source: "env", Env: map[string]string{"TENCENTCLOUD_SECRET_ID": "MCP_TEST_TENCENT_DEEP_ID", "TENCENTCLOUD_SECRET_KEY": "MCP_TEST_TENCENT_DEEP_KEY"}},
		Scopes:     config.Scopes{Accounts: []string{"1000000001"}}, Regions: []string{"ap-singapore"},
	}}
	for _, tt := range []struct {
		operation string
		params    map[string]any
	}{
		{operation: "tencent.cdb.describe_db_instances", params: map[string]any{"instance_id": "db-1"}},
		{operation: "tencent.tke.describe_cluster", params: map[string]any{"cluster_id": "cluster-a"}},
	} {
		_, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: tt.operation, Region: "ap-singapore", Params: tt.params})
		shared.RequireDeepProviderError(t, err, tt.operation, "tencent_api_error")
	}
	assertTencentDeepRequest(t, cdbRequest.request, "cdb", "2017-03-20", "DescribeDBInstances", `"InstanceIds":["db-1"]`)
	assertTencentDeepRequest(t, tkeRequest.request, "tke", "2018-05-25", "DescribeClusters", `"ClusterIds":["cluster-a"]`)
}

func TestTencentInstanceDetailUsesFixedDescribeInstancesRequest(t *testing.T) {
	t.Setenv("MCP_TEST_TENCENT_ID", "secret-id")
	t.Setenv("MCP_TEST_TENCENT_KEY", "secret-key")
	var captured tencentDetailRequest
	previous := newTencentCVMDetailClient
	t.Cleanup(func() { newTencentCVMDetailClient = previous })
	newTencentCVMDetailClient = func(_ tencent.CredentialIface, region string) tencentDetailSender {
		if region != "ap-singapore" {
			t.Errorf("Tencent detail region = %q, want ap-singapore", region)
		}
		return tencentInstanceDetailStub{capture: &captured, body: []byte(`{"Response":{"InstanceSet":[{"InstanceId":"i-1","InstanceName":"web-1","InstanceState":"RUNNING","Placement":{"Zone":"ap-singapore-1"},"InstanceType":"S5.MEDIUM4","CPU":2,"Memory":4}]}}`)}
	}
	adapter := &tencentAdapter{
		name: "tencent-prod",
		profile: config.Profile{
			Credential: config.Credential{Source: "env", Env: map[string]string{
				"TENCENTCLOUD_SECRET_ID":  "MCP_TEST_TENCENT_ID",
				"TENCENTCLOUD_SECRET_KEY": "MCP_TEST_TENCENT_KEY",
			}},
			Scopes:  config.Scopes{Accounts: []string{"1000000001"}},
			Regions: []string{"ap-singapore"},
		},
	}
	page, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: "tencent.cvm.describe_instances", Region: "ap-singapore", Params: map[string]any{"instance_id": "i-1"}})
	if err != nil {
		t.Fatalf("Tencent detail NativeRead() error = %v", err)
	}
	if captured.request == nil || captured.request.GetService() != "cvm" || captured.request.GetVersion() != "2017-03-12" || captured.request.GetAction() != "DescribeInstances" {
		t.Fatalf("Tencent detail request metadata = %#v, want cvm/2017-03-12/DescribeInstances", captured.request)
	}
	commonRequest, ok := captured.request.(*tchttp.CommonRequest)
	if !ok {
		t.Fatalf("Tencent detail request type = %T, want *http.CommonRequest", captured.request)
	}
	encodedBody, err := commonRequest.MarshalJSON()
	if err != nil {
		t.Fatalf("Tencent detail request body encoding error = %v", err)
	}
	body := string(encodedBody)
	if !strings.Contains(body, `"InstanceIds":["i-1"]`) || !strings.Contains(body, `"Limit":1`) {
		t.Fatalf("Tencent detail request body = %s, want one requested ID and Limit=1", body)
	}
	if len(page.Rows) != 1 || page.Rows[0]["id"] != "i-1" || page.Rows[0]["name"] != "web-1" || page.Rows[0]["scope"].(map[string]any)["account_id"] != "1000000001" {
		t.Fatalf("Tencent detail page = %#v, want normalized instance row", page)
	}
}
