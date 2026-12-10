package volcengine

import (
	"context"
	"fmt"
	volctos "github.com/volcengine/ve-tos-golang-sdk/v2/tos"
	volctosenum "github.com/volcengine/ve-tos-golang-sdk/v2/tos/enum"
	volcecs "github.com/volcengine/volcengine-go-sdk/service/ecs"
	volcrds "github.com/volcengine/volcengine-go-sdk/service/rdsmysqlv2"
	volcredis "github.com/volcengine/volcengine-go-sdk/service/redis"
	volcresourcecenter "github.com/volcengine/volcengine-go-sdk/service/resourcecenter"
	volcvke "github.com/volcengine/volcengine-go-sdk/service/vke"
	volc "github.com/volcengine/volcengine-go-sdk/volcengine"
	volcsession "github.com/volcengine/volcengine-go-sdk/volcengine/session"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
	"testing"
)

func TestVolcengineDeepDetailsUseFixedSDKInputsAndAccountRegion(t *testing.T) {
	t.Setenv("MCP_TEST_VOLC_DEEP_ACCESS", "access")
	t.Setenv("MCP_TEST_VOLC_DEEP_SECRET", "secret")
	var rdsInput *volcrds.DescribeDBInstanceDetailInput
	var redisInput *volcredis.DescribeDBInstanceDetailInput
	var vkeInput *volcvke.ListClustersInput
	var tosInput *volctos.GetBucketInfoInput
	previousRDS, previousRedis, previousVKE, previousTOS := newVolcengineRDSDetailClient, newVolcengineRedisDetailClient, newVolcengineVKEDetailClient, newVolcengineTOSDetailClient
	t.Cleanup(func() {
		newVolcengineRDSDetailClient, newVolcengineRedisDetailClient, newVolcengineVKEDetailClient = previousRDS, previousRedis, previousVKE
		newVolcengineTOSDetailClient = previousTOS
	})
	newVolcengineRDSDetailClient = func(_ *volcsession.Session) volcengineRDSDetailAPI {
		return volcengineRDSDeepStub{capture: &rdsInput, err: fmt.Errorf("stub RDS")}
	}
	newVolcengineRedisDetailClient = func(_ *volcsession.Session) volcengineRedisDetailAPI {
		return volcengineRedisDeepStub{capture: &redisInput, err: fmt.Errorf("stub Redis")}
	}
	newVolcengineVKEDetailClient = func(_ *volcsession.Session) volcengineVKEDetailAPI {
		return volcengineVKEDetailDeepStub{capture: &vkeInput, err: fmt.Errorf("stub VKE")}
	}
	newVolcengineTOSDetailClient = func(_ config.Profile, region, _ string) (volcengineTOSDetailAPI, error) {
		if region != "cn-beijing" {
			t.Errorf("Volcengine TOS region = %q, want cn-beijing", region)
		}
		return &volcengineTOSDetailDeepStub{capture: &tosInput, err: fmt.Errorf("stub TOS")}, nil
	}
	adapter := &volcengineAdapter{name: "volcengine-prod", profile: config.Profile{
		Credential: config.Credential{Source: "env", Env: map[string]string{
			"VOLCENGINE_ACCESS_KEY_ID":     "MCP_TEST_VOLC_DEEP_ACCESS",
			"VOLCENGINE_SECRET_ACCESS_KEY": "MCP_TEST_VOLC_DEEP_SECRET",
		}},
		Scopes: config.Scopes{Accounts: []string{"2000000001"}}, Regions: []string{"cn-beijing"},
	}}
	for _, tt := range []struct {
		operation string
		params    map[string]any
	}{
		{operation: "volcengine.rdsmysql.describe_db_instance_detail", params: map[string]any{"instance_id": "db-1"}},
		{operation: "volcengine.redis.describe_db_instance_detail", params: map[string]any{"instance_id": "redis-1"}},
		{operation: "volcengine.vke.list_clusters", params: map[string]any{"cluster_id": "cluster-a"}},
		{operation: "volcengine.tos.get_bucket_info", params: map[string]any{"bucket_name": "bucket-a"}},
	} {
		_, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: tt.operation, Region: "cn-beijing", Params: tt.params})
		shared.RequireDeepProviderError(t, err, tt.operation, "volcengine_api_error")
	}
	if rdsInput == nil || volc.StringValue(rdsInput.InstanceId) != "db-1" {
		t.Fatalf("Volcengine RDS input = %#v, want only InstanceId=db-1", rdsInput)
	}
	if redisInput == nil || volc.StringValue(redisInput.InstanceId) != "redis-1" {
		t.Fatalf("Volcengine Redis input = %#v, want only InstanceId=redis-1", redisInput)
	}
	if vkeInput == nil || vkeInput.Filter == nil || len(vkeInput.Filter.Ids) != 1 || volc.StringValue(vkeInput.Filter.Ids[0]) != "cluster-a" || volc.Int32Value(vkeInput.PageNumber) != 1 || volc.Int32Value(vkeInput.PageSize) != 1 {
		t.Fatalf("Volcengine VKE input = %#v, want one ID and page 1/1", vkeInput)
	}
	if tosInput == nil || tosInput.Bucket != "bucket-a" {
		t.Fatalf("Volcengine TOS input = %#v, want only Bucket=bucket-a", tosInput)
	}
	if _, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: "volcengine.vke.list_clusters", Region: "cn-shanghai", Params: map[string]any{"cluster_id": "cluster-a"}}); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("Volcengine out-of-allowlist region error = %#v, want scope_not_allowed", err)
	}
	detail := &volcvke.ItemForListClustersOutput{
		Id: volc.String("cluster-a"),
		ClusterConfig: &volcvke.ClusterConfigForListClustersOutput{
			ApiServerPublicAccessEnabled: volc.Bool(true),
			ApiServerPublicAccessConfig: &volcvke.ApiServerPublicAccessConfigForListClustersOutput{
				AccessSourceIpsv4: []*string{volc.String("192.0.2.4"), volc.String("198.51.100.0/24")},
			},
		},
		LoggingConfig: &volcvke.LoggingConfigForListClustersOutput{
			LogProjectId: volc.String("project-audit"),
			LogSetups: []*volcvke.LogSetupForListClustersOutput{
				{LogType: volc.String("Audit"), Enabled: volc.Bool(true), LogTopicId: volc.String("audit-topic")},
				{LogType: volc.String("KubeApiServer"), Enabled: volc.Bool(false), LogTopicId: volc.String("disabled-topic")},
			},
		},
	}
	newVolcengineVKEDetailClient = func(_ *volcsession.Session) volcengineVKEDetailAPI {
		return volcengineVKEDetailDeepStub{clusterOutput: &volcvke.ListClustersOutput{Items: []*volcvke.ItemForListClustersOutput{detail}}}
	}
	request := provider.NativeRequest{Operation: "volcengine.vke.list_clusters", Region: "cn-beijing", Params: map[string]any{"cluster_id": "cluster-a"}}
	page, err := adapter.NativeRead(context.Background(), request)
	if err != nil || len(page.Rows) != 1 {
		t.Fatalf("unexpected VKE cluster audit evidence: %+v %v", page, err)
	}
	attributes := page.Rows[0]["attributes"].(map[string]any)
	posture, related := attributes["posture"].(map[string]any), attributes["related"].(map[string]any)
	if posture["secrets_encryption_key_manager"] != nil || attributes["evidence"].(map[string]any)["secrets_encryption_key_manager"] != "unavailable" {
		t.Fatalf("VKE reported key ownership without a cluster binding: %+v", attributes)
	}
	if posture["audit_enabled"] != true || fmt.Sprint(posture["authorized_source_cidrs"]) != "[192.0.2.4/32 198.51.100.0/24]" || posture["private_endpoint_enabled"] != nil ||
		fmt.Sprint(related["audit_log_topic_ids"]) != "[audit-topic]" || strings.Contains(fmt.Sprint(attributes), "disabled-topic") {
		t.Fatalf("incorrect VKE endpoint or audit evidence: %+v", attributes)
	}
	for _, tc := range []struct {
		enabled bool
		list    []*string
		want    string
		state   string
	}{
		{true, []*string{}, "[0.0.0.0/0]", "collected"}, {true, nil, "<nil>", "unavailable"}, {false, []*string{}, "<nil>", "not_applicable"}, {true, []*string{volc.String("::/0")}, "<nil>", "unavailable"},
	} {
		detail.ClusterConfig.ApiServerPublicAccessEnabled = volc.Bool(tc.enabled)
		detail.ClusterConfig.ApiServerPublicAccessConfig.AccessSourceIpsv4 = tc.list
		page, err := adapter.NativeRead(context.Background(), request)
		if err != nil || len(page.Rows) != 1 {
			t.Fatalf("VKE endpoint read: %+v %v", page, err)
		}
		attrs := page.Rows[0]["attributes"].(map[string]any)
		if fmt.Sprint(attrs["posture"].(map[string]any)["authorized_source_cidrs"]) != tc.want || attrs["evidence"].(map[string]any)["authorized_source_cidrs"] != tc.state {
			t.Fatalf("VKE published the wrong IPv4 sources: %+v", attrs)
		}
	}
	detail.LoggingConfig = nil
	page, err = adapter.NativeRead(context.Background(), request)
	if err != nil || len(page.Rows) != 1 || page.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)["audit_enabled"] != nil {
		t.Fatalf("missing VKE logging settings were reported as a definite status: %+v %v", page, err)
	}
}

func TestVolcengineVKEInventoryUsesClusterFilterPaginationAndSafeRows(t *testing.T) {
	t.Setenv("MCP_TEST_VOLC_VKE_ACCESS", "access")
	t.Setenv("MCP_TEST_VOLC_VKE_SECRET", "secret")
	var nodePoolInput *volcvke.ListNodePoolsInput
	var nodeInput *volcvke.ListNodesInput
	previous := newVolcengineVKEDetailClient
	t.Cleanup(func() { newVolcengineVKEDetailClient = previous })
	newVolcengineVKEDetailClient = func(_ *volcsession.Session) volcengineVKEDetailAPI {
		return volcengineVKEDetailDeepStub{
			nodePoolCapture: &nodePoolInput,
			nodeCapture:     &nodeInput,
			nodePoolOutput: &volcvke.ListNodePoolsOutput{
				Items: []*volcvke.ItemForListNodePoolsOutput{{
					Id:        volc.String("pool-a"),
					Name:      volc.String("workers"),
					ClusterId: volc.String("cluster-a"),
					Status:    &volcvke.StatusForListNodePoolsOutput{Phase: volc.String("Running")},
					NodeStatistics: &volcvke.NodeStatisticsForListNodePoolsOutput{
						TotalCount: volc.Int32(6), RunningCount: volc.Int32(6), FailedCount: volc.Int32(0),
					},
					AutoScaling: &volcvke.AutoScalingForListNodePoolsOutput{Enabled: volc.Bool(false), DesiredReplicas: volc.Int32(6)},
					NodeConfig: &volcvke.NodeConfigForListNodePoolsOutput{
						InstanceTypeIds:  []*string{volc.String("ecs.g3il.2xlarge")},
						SubnetIds:        []*string{volc.String("subnet-a")},
						InitializeScript: volc.String("must-not-leak"),
					},
				}, {Id: volc.String("pool-b"), Name: volc.String("workers-b"), ClusterId: volc.String("cluster-a")},
					{Id: volc.String("pool-c"), Name: volc.String("workers-c"), ClusterId: volc.String("cluster-a")}},
				TotalCount: volc.Int32(3),
			},
			nodeOutput: &volcvke.ListNodesOutput{
				Items: []*volcvke.ItemForListNodesOutput{{
					Id:               volc.String("node-a"),
					MetadataName:     volc.String("worker-a"),
					ClusterId:        volc.String("cluster-a"),
					NodePoolId:       volc.String("pool-a"),
					InstanceId:       volc.String("i-a"),
					ZoneId:           volc.String("cn-beijing-a"),
					Status:           &volcvke.StatusForListNodesOutput{Phase: volc.String("Running")},
					InitializeScript: volc.String("must-not-leak"),
					KubernetesConfig: &volcvke.KubernetesConfigForListNodesOutput{Cordon: volc.Bool(false)},
				}},
				TotalCount: volc.Int32(101),
			},
		}
	}
	adapter := &volcengineAdapter{name: "volcengine-prod", profile: config.Profile{
		Credential: config.Credential{Source: "env", Env: map[string]string{
			"VOLCENGINE_ACCESS_KEY_ID":     "MCP_TEST_VOLC_VKE_ACCESS",
			"VOLCENGINE_SECRET_ACCESS_KEY": "MCP_TEST_VOLC_VKE_SECRET",
		}},
		Scopes: config.Scopes{Accounts: []string{"2000000001"}}, Regions: []string{"cn-beijing"},
	}}
	for _, name := range volcengineVKEInventoryOperationNames() {
		operation := shared.RequireOperation(t, adapter.Operations(), name)
		if operation.Service != "vke" || operation.ValidateParams(map[string]any{"cluster_id": "cluster-a"}) != nil {
			t.Fatalf("VKE operation = %#v, want closed cluster_id schema", operation)
		}
		if operation.ValidateParams(map[string]any{"cluster_id": "cluster-a", "url": "blocked"}) == nil {
			t.Fatalf("VKE operation %q accepted undeclared URL", name)
		}
		if !shared.StringIn(shared.CapabilityForSource(adapter.Capabilities(), model.SourceResources).Operations, name) {
			t.Fatalf("VKE operation %q missing from resource capability", name)
		}
	}
	poolPage, err := adapter.NativeRead(context.Background(), provider.NativeRequest{
		Operation: volcengineVKEListNodePoolsOperation, Region: "cn-beijing", Params: map[string]any{"cluster_id": "cluster-a"}, Limit: 1,
	})
	if err != nil || len(poolPage.Rows) != 1 || poolPage.NextToken == "" {
		t.Fatalf("VKE node pool page = %#v, err=%v, want one row and a continuation cursor", poolPage, err)
	}
	pageNumber, offset, err := decodeVolcenginePageCursor(poolPage.NextToken, volcengineVKEListNodePoolsOperation, "cluster-a", "cn-beijing")
	if err != nil || pageNumber != 1 || offset != 1 {
		t.Fatalf("VKE node pool cursor = %d/%d, err=%v", pageNumber, offset, err)
	}
	if nodePoolInput == nil || nodePoolInput.Filter == nil || len(nodePoolInput.Filter.ClusterIds) != 1 || volc.StringValue(nodePoolInput.Filter.ClusterIds[0]) != "cluster-a" || volc.Int32Value(nodePoolInput.PageNumber) != 1 || volc.Int32Value(nodePoolInput.PageSize) != 100 {
		t.Fatalf("VKE node pool input = %#v, want fixed cluster filter and page 1/100", nodePoolInput)
	}
	poolAttributes := poolPage.Rows[0]["attributes"].(map[string]any)
	if poolPage.Rows[0]["kind"] != "node_pool" || poolPage.Rows[0]["state"] != "running" || poolAttributes["cluster_id"] != "cluster-a" || poolAttributes["node_count"] != 6 {
		t.Fatalf("VKE node pool row = %#v, want normalized cluster linkage and counts", poolPage.Rows[0])
	}
	if strings.Contains(fmt.Sprint(poolPage.Rows[0]), "must-not-leak") {
		t.Fatalf("VKE node pool row leaked initialization script: %#v", poolPage.Rows[0])
	}
	poolPage, err = adapter.NativeRead(context.Background(), provider.NativeRequest{
		Operation: volcengineVKEListNodePoolsOperation, Region: "cn-beijing", Params: map[string]any{"cluster_id": "cluster-a"}, PageToken: poolPage.NextToken, Limit: 2,
	})
	if err != nil || len(poolPage.Rows) != 2 || poolPage.Rows[0]["id"] != "pool-b" || poolPage.Rows[1]["id"] != "pool-c" || poolPage.NextToken != "" {
		t.Fatalf("VKE node pool continuation = %#v, err=%v, want remaining rows exactly once", poolPage, err)
	}
	if volc.Int32Value(nodePoolInput.PageNumber) != 1 || volc.Int32Value(nodePoolInput.PageSize) != 100 {
		t.Fatalf("VKE node pool continuation request = %#v, want same provider page 1/100", nodePoolInput)
	}
	nodeCursor := encodeVolcenginePageCursor(volcenginePageCursor{Operation: volcengineVKEListNodesOperation, ID: "cluster-a", Region: "cn-beijing", Page: 2})
	nodePage, err := adapter.NativeRead(context.Background(), provider.NativeRequest{
		Operation: volcengineVKEListNodesOperation, Region: "cn-beijing", Params: map[string]any{"cluster_id": "cluster-a"}, PageToken: nodeCursor, Limit: 100,
	})
	if err != nil || len(nodePage.Rows) != 1 || nodePage.NextToken != "" {
		t.Fatalf("VKE node page = %#v, err=%v, want one final row", nodePage, err)
	}
	if nodeInput == nil || nodeInput.Filter == nil || len(nodeInput.Filter.ClusterIds) != 1 || volc.StringValue(nodeInput.Filter.ClusterIds[0]) != "cluster-a" || volc.Int32Value(nodeInput.PageNumber) != 2 || volc.Int32Value(nodeInput.PageSize) != 100 {
		t.Fatalf("VKE node input = %#v, want fixed cluster filter and page 2/100", nodeInput)
	}
	nodeAttributes := nodePage.Rows[0]["attributes"].(map[string]any)
	if nodePage.Rows[0]["kind"] != "node" || nodePage.Rows[0]["name"] != "worker-a" || nodePage.Rows[0]["state"] != "running" || nodePage.Rows[0]["zone"] != "cn-beijing-a" || nodeAttributes["node_pool_id"] != "pool-a" || nodeAttributes["instance_id"] != "i-a" {
		t.Fatalf("VKE node row = %#v, want normalized topology fields", nodePage.Rows[0])
	}
	if strings.Contains(fmt.Sprint(nodePage.Rows[0]), "must-not-leak") {
		t.Fatalf("VKE node row leaked initialization script: %#v", nodePage.Rows[0])
	}
	if _, _, _, _, _, err := validateVolcengineVKEInventoryRequest(provider.NativeRequest{Operation: volcengineVKEListNodesOperation, Params: map[string]any{"cluster_id": "cluster-a"}, PageToken: "opaque"}); !shared.HasProviderErrorCode(err, "invalid_cursor") {
		t.Fatalf("VKE invalid cursor error = %#v, want invalid_cursor", err)
	}
}

func TestVolcengineInstanceDetailUsesFixedDescribeInstancesRequest(t *testing.T) {
	t.Setenv("MCP_TEST_VOLC_ACCESS", "access")
	t.Setenv("MCP_TEST_VOLC_SECRET", "secret")
	var captured *volcecs.DescribeInstancesInput
	previous := newVolcengineECSDetailClient
	t.Cleanup(func() { newVolcengineECSDetailClient = previous })
	newVolcengineECSDetailClient = func(_ *volcsession.Session) volcengineECSDetailAPI {
		return volcengineInstanceDetailStub{
			capture: &captured,
			output: &volcecs.DescribeInstancesOutput{Instances: []*volcecs.InstanceForDescribeInstancesOutput{{
				InstanceId: volc.String("i-1"), InstanceName: volc.String("web-1"), Status: volc.String("Running"), InstanceTypeId: volc.String("ecs.g1.large"),
			}}},
		}
	}
	adapter := &volcengineAdapter{
		name: "volcengine-prod",
		profile: config.Profile{
			Credential: config.Credential{Source: "env", Env: map[string]string{
				"VOLCENGINE_ACCESS_KEY_ID":     "MCP_TEST_VOLC_ACCESS",
				"VOLCENGINE_SECRET_ACCESS_KEY": "MCP_TEST_VOLC_SECRET",
			}},
			Scopes:  config.Scopes{Accounts: []string{"2000000001"}},
			Regions: []string{"cn-beijing"},
		},
	}
	page, err := adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: "volcengine.ecs.describe_instances", Region: "cn-beijing", Params: map[string]any{"instance_id": "i-1"}})
	if err != nil {
		t.Fatalf("Volcengine detail NativeRead() error = %v", err)
	}
	if captured == nil || len(captured.InstanceIds) != 1 || volc.StringValue(captured.InstanceIds[0]) != "i-1" || captured.MaxResults == nil || volc.Int32Value(captured.MaxResults) != 1 {
		t.Fatalf("Volcengine DescribeInstances input = %#v, want one ID and MaxResults=1", captured)
	}
	if len(page.Rows) != 1 || page.Rows[0]["id"] != "i-1" || page.Rows[0]["name"] != "web-1" || page.Rows[0]["native"].(map[string]any)["instance_type"] != "ecs.g1.large" {
		t.Fatalf("Volcengine detail page = %#v, want normalized instance row", page)
	}
}

func TestVolcengineConsoleEvidenceNormalization(t *testing.T) {
	adapter := &volcengineAdapter{name: "volcengine-prod"}
	rdsRow := adapter.volcengineRDSDetailRow(&volcrds.DescribeDBInstanceDetailOutput{
		BasicInfo: &volcrds.BasicInfoForDescribeDBInstanceDetailOutput{
			InstanceId: volc.String("mysql-1"), InstanceName: volc.String("mysql-prod"), RegionId: volc.String("cn-shanghai"),
			Memory: volc.Int32(4), AutoUpgradeMinorVersion: volc.String("Auto"), DeletionProtection: volc.String("Enabled"),
		},
	}, "cn-beijing", "2000000001")
	rdsAttributes := rdsRow["attributes"].(map[string]any)
	if rdsAttributes["memory_mb"] != 4096 {
		t.Fatalf("Volcengine RDS memory_mb = %#v, want 4096 for provider value 4 GiB", rdsAttributes["memory_mb"])
	}
	rdsPosture := rdsAttributes["posture"].(map[string]any)
	if rdsPosture["automatic_minor_version_upgrade"] != true || rdsPosture["deletion_protection"] != true {
		t.Fatalf("Volcengine RDS posture = %#v, want console Auto/Enabled normalized true", rdsPosture)
	}

	redisRow := adapter.volcengineRedisDetailRow(&volcredis.DescribeDBInstanceDetailOutput{
		InstanceId: volc.String("redis-1"), InstanceName: volc.String("redis-prod"), RegionId: volc.String("cn-shanghai"), Status: volc.String("Running"),
		EngineVersion: volc.String("5.0"), InstanceClass: volc.String("PrimarySecondary"), ProjectName: volc.String("default"),
		Capacity:        &volcredis.CapacityForDescribeDBInstanceDetailOutput{Total: volc.Int64(1024), Used: volc.Int64(179)},
		ShardCapacityV2: volc.Int64(512), ShardNumber: volc.Int32(2), NodeNumber: volc.Int32(2), MaxConnections: volc.Int32(10000),
		MultiAZ: volc.String("disabled"), DeletionProtection: volc.String("enabled"), AutoRenew: volc.Bool(true), ShardedCluster: volc.Int32(1),
		VpcAuthMode: volc.String("close"), ZoneIds: []*string{volc.String("cn-shanghai-b")},
		VisitAddrs: []*volcredis.VisitAddrForDescribeDBInstanceDetailOutput{{Address: volc.String("must-not-leak.redis.volces.com")}},
	}, "cn-beijing", "2000000001")
	if redisRow["state"] != "running" || redisRow["kind"] != "cache" {
		t.Fatalf("Volcengine Redis identity = %#v, want running cache", redisRow)
	}
	redisAttributes := redisRow["attributes"].(map[string]any)
	if redisAttributes["memory_mb"] != int64(1024) || redisAttributes["memory_used_mb"] != int64(179) || redisAttributes["shard_memory_mb"] != int64(512) {
		t.Fatalf("Volcengine Redis memory attributes = %#v, want documented MiB values", redisAttributes)
	}
	redisPosture := redisAttributes["posture"].(map[string]any)
	if redisPosture["deletion_protection"] != true || redisPosture["automatic_renewal_enabled"] != true || redisPosture["multi_zone"] != false || redisPosture["sharded_cluster_enabled"] != true || redisPosture["password_free_access_enabled"] != false {
		t.Fatalf("Volcengine Redis posture = %#v, want normalized provider flags", redisPosture)
	}
	shared.AssertDeepDetailRowSafe(t, redisRow, "volcengine-redis", "account_id", "2000000001")

	tosRow := adapter.volcengineTOSDetailRow(&volctos.GetBucketInfoOutput{Bucket: volctos.BucketInfo{
		Name: "bucket-a", CreationDate: shared.StableObservedTime, StorageClass: volctosenum.StorageClassStandard,
		ProjectName: "project-a", Type: volctosenum.BucketTypeFNS, Location: "cn-shanghai", AzRedundancy: volctosenum.AzRedundancySingleAz,
		Versioning: "Enabled", CrossRegionReplication: volctosenum.StatusEnabled, TransferAcceleration: volctosenum.StatusDisabled,
		AccessMonitor: volctosenum.StatusEnabled, ExtranetEndpoint: "must-not-leak.tos.volces.com",
		ServerSideEncryptionConfiguration: volctos.ServerSideEncryptionConfiguration{Rule: volctos.BucketEncryptionRule{
			ApplyServerSideEncryptionByDefault: volctos.ApplyServerSideEncryptionByDefault{SSEAlgorithm: "AES256", KMSMasterKeyID: "must-not-leak-kms"},
		}},
	}}, "cn-beijing", "2000000001")
	tosAttributes := tosRow["attributes"].(map[string]any)
	if tosRow["id"] != "bucket-a" || tosRow["region"] != "cn-shanghai" || tosAttributes["storage_class"] != "STANDARD" || tosAttributes["bucket_type"] != "fns" || tosAttributes["server_side_encryption_algorithm"] != "AES256" {
		t.Fatalf("Volcengine TOS attributes = %#v, row=%#v", tosAttributes, tosRow)
	}
	tosPosture := tosAttributes["posture"].(map[string]any)
	if tosPosture["multi_zone"] != false || tosPosture["versioning_enabled"] != true || tosPosture["cross_region_replication_enabled"] != true || tosPosture["transfer_acceleration_enabled"] != false || tosPosture["access_monitor_enabled"] != true || tosPosture["server_side_encryption_enabled"] != true {
		t.Fatalf("Volcengine TOS posture = %#v, want normalized provider flags", tosPosture)
	}
	shared.AssertDeepDetailRowSafe(t, tosRow, "volcengine-tos", "account_id", "2000000001")

	tosInventoryRow := adapter.row(&volcresourcecenter.ResourceForSearchResourcesOutput{ResourceID: volc.String("sh-sit-tos-scopedb"), Service: volc.String("tos")}, shared.StableObservedTime)
	if tosInventoryRow["name"] != "sh-sit-tos-scopedb" {
		t.Fatalf("Volcengine TOS name = %#v, want ResourceID fallback", tosInventoryRow["name"])
	}
	if got := shared.FirstDimension(map[string]string{"ResourceID": "i-yee5a5aq68vr6on043hw"}); got != "i-yee5a5aq68vr6on043hw" {
		t.Fatalf("firstDimension(ResourceID) = %q, want ECS instance ID", got)
	}
}
