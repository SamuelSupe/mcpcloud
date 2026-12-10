package alibaba

import (
	"context"
	"encoding/json"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/cs"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/rds"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
	"time"
)

type alibabaRDSDetailAPI interface {
	DescribeDBInstanceAttribute(*rds.DescribeDBInstanceAttributeRequest) (*rds.DescribeDBInstanceAttributeResponse, error)
}

type alibabaCSDetailAPI interface {
	DescribeClusterDetail(*cs.DescribeClusterDetailRequest) (*cs.DescribeClusterDetailResponse, error)
}

var newAlibabaRDSDetailClient = func(profile config.Profile, region string) (alibabaRDSDetailAPI, error) {
	cred, err := alibabaSDKCredential(profile, "alibaba.rds.describe_db_instance_attribute")
	if err != nil {
		return nil, err
	}
	return rds.NewClientWithOptions(region, alibabaSDKConfig(), cred)
}

var newAlibabaCSDetailClient = func(profile config.Profile, region string) (alibabaCSDetailAPI, error) {
	cred, err := alibabaSDKCredential(profile, "alibaba.cs.describe_cluster_detail")
	if err != nil {
		return nil, err
	}
	return cs.NewClientWithOptions(region, alibabaSDKConfig(), cred)
}

type alibabaACKDetailResponse struct {
	ClusterID             string          `json:"cluster_id"`
	Name                  string          `json:"name"`
	State                 string          `json:"state"`
	RegionID              string          `json:"region_id"`
	ZoneID                string          `json:"zone_id"`
	ClusterType           string          `json:"cluster_type"`
	KubernetesVersion     string          `json:"current_version"`
	Created               string          `json:"created"`
	Updated               string          `json:"updated"`
	VPCID                 string          `json:"vpc_id"`
	VSwitchID             string          `json:"vswitch_id"`
	VSwitchIDs            []string        `json:"vswitch_ids"`
	ContainerCIDR         string          `json:"container_cidr"`
	ServiceCIDR           string          `json:"service_cidr"`
	SecurityGroupID       string          `json:"security_group_id"`
	DeletionProtection    bool            `json:"deletion_protection"`
	PrivateZone           *bool           `json:"private_zone"`
	IngressLoadBalancerID string          `json:"external_loadbalancer_id"`
	MetaData              json.RawMessage `json:"meta_data"`
	MasterURL             json.RawMessage `json:"master_url"`
	ControlPlaneEndpoints *struct {
		InternalDNS *struct {
			Enabled *bool    `json:"enabled"`
			VPCs    []string `json:"bind_vpcs"`
		} `json:"internal_dns_config"`
		LoadBalancers []struct {
			Type string `json:"endpoint_type"`
			ID   string `json:"load_balancer_id"`
		} `json:"load_balancers_config"`
	} `json:"control_plane_endpoints_config"`
	Profile string         `json:"profile"`
	Tags    alibabaACKTags `json:"tags"`
}

// ACK has returned tags both as an object and as an array of key/value objects
// across API versions. Accept both shapes so a harmless response variation does
// not make the entire fixed-detail call fail.
type alibabaACKTags map[string]string

func (tags *alibabaACKTags) UnmarshalJSON(data []byte) error {
	if string(data) == "null" || len(data) == 0 {
		*tags = nil
		return nil
	}
	var object map[string]string
	if err := json.Unmarshal(data, &object); err == nil {
		*tags = object
		return nil
	}
	var list []struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	object = make(map[string]string, len(list))
	for _, tag := range list {
		if tag.Key != "" {
			object[tag.Key] = tag.Value
		}
	}
	*tags = object
	return nil
}

func (a *alibabaAdapter) readDeepDetail(ctx context.Context, request provider.NativeRequest, spec shared.DeepDetailSpec) (provider.Page, error) {
	if err := ctx.Err(); err != nil {
		return provider.Page{}, err
	}
	if err := shared.ValidateDeepDetailRequest(spec, request); err != nil {
		return provider.Page{}, err
	}
	account, err := shared.SingleDetailAccount(a.profile, spec.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := shared.ExactDetailRegion(request.Region, a.profile.Regions, spec.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	if spec.Domain == "oss_depth" {
		return a.readOSSDepth(ctx, request, spec, account, region)
	}
	if spec.Operation == shared.AlibabaACKMonitoringOperation {
		return a.alibabaACKMonitoring(ctx, spec, request, account, region)
	}
	if spec.Operation == shared.AlibabaPolarDBDetailOperation {
		return a.alibabaPolarDBDetail(ctx, spec, request, account, region)
	}
	if spec.Kind == "cache" {
		return a.alibabaRedisDetail(ctx, spec, request, account, region)
	}
	if spec.Domain == "database" {
		id, err := shared.NativeIdentifier(request.Params, "db_instance_id")
		if err != nil {
			return provider.Page{}, shared.DeepParameterError(spec.Operation, err)
		}
		client, err := newAlibabaRDSDetailClient(a.profile, region)
		if err != nil {
			return provider.Page{}, shared.AttributeInstanceDetailError(err, spec.Operation)
		}
		attachAlibabaTransport(ctx, client)
		sdkRequest := rds.CreateDescribeDBInstanceAttributeRequest()
		sdkRequest.Scheme = "https"
		sdkRequest.DBInstanceId = id
		setAlibabaTimeout(ctx, sdkRequest.RpcRequest)
		response, err := client.DescribeDBInstanceAttribute(sdkRequest)
		if err != nil {
			return provider.Page{}, alibabaDeepError(spec.Operation, err)
		}
		if err := ctx.Err(); err != nil {
			return provider.Page{Requests: 1}, err
		}
		if response == nil {
			return provider.Page{Requests: 1}, shared.DeepNotFound(spec.Operation, spec.Kind)
		}
		for _, instance := range response.Items.DBInstanceAttribute {
			if instance.DBInstanceId == id && instance.RegionId == region {
				return shared.OneDeepDetailPage(a.alibabaRDSDetailRow(instance, account)), nil
			}
		}
		return provider.Page{Requests: 1}, shared.DeepNotFound(spec.Operation, spec.Kind)
	}
	id, err := shared.NativeIdentifier(request.Params, "cluster_id")
	if err != nil || !shared.CloudRegionPattern.MatchString(id) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: spec.Operation, Message: "cluster_id must be a single path-safe cluster identifier"}
	}
	client, err := newAlibabaCSDetailClient(a.profile, region)
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, spec.Operation)
	}
	attachAlibabaTransport(ctx, client)
	sdkRequest := cs.CreateDescribeClusterDetailRequest()
	sdkRequest.Scheme = "https"
	sdkRequest.ClusterId = id
	setAlibabaROATimeout(ctx, sdkRequest.SetReadTimeout, sdkRequest.SetConnectTimeout)
	response, err := client.DescribeClusterDetail(sdkRequest)
	if err != nil {
		return provider.Page{}, alibabaDeepError(spec.Operation, err)
	}
	if err := ctx.Err(); err != nil {
		return provider.Page{Requests: 1}, err
	}
	if response == nil || response.BaseResponse == nil {
		return provider.Page{Requests: 1}, shared.DeepNotFound(spec.Operation, spec.Kind)
	}
	var detail alibabaACKDetailResponse
	if err := json.Unmarshal(response.GetHttpContentBytes(), &detail); err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: spec.Operation, Message: "ACK cluster detail response is invalid"}
	}
	if detail.ClusterID != id || detail.RegionID != region {
		return provider.Page{Requests: 1}, shared.DeepNotFound(spec.Operation, spec.Kind)
	}
	return shared.OneDeepDetailPage(a.alibabaACKDetailRow(detail, account, region)), nil
}

func setAlibabaROATimeout(ctx context.Context, read, connect func(time.Duration)) {
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining > 0 {
			read(remaining)
			connect(shared.MinDuration(10*time.Second, remaining))
		}
	}
}

func alibabaDeepError(operation string, err error) error {
	return &provider.Error{Code: "alibaba_api_error", Operation: operation, Message: err.Error(), Retryable: shared.ContainsAny(strings.ToLower(err.Error()), "throttl", "timeout")}
}

func (a *alibabaAdapter) alibabaRDSDetailRow(instance rds.DBInstanceAttribute, account string) map[string]any {
	name := instance.DBInstanceDescription
	if name == "" {
		name = instance.DBInstanceId
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, instance.DBInstanceId, name, "rds", "ALIYUN::RDS::DBInstance", "database", "database", instance.RegionId, account)
	row["zone"] = instance.ZoneId
	row["state"] = strings.ToLower(instance.DBInstanceStatus)
	shared.SetDetailTime(row, "created_at", instance.CreationTime, time.RFC3339, time.RFC3339Nano)
	attributes := row["attributes"].(map[string]any)
	attributes["engine"] = strings.ToLower(instance.Engine)
	attributes["engine_version"] = instance.EngineVersion
	attributes["instance_type"] = instance.DBInstanceClass
	attributes["cpu_count"] = instance.DBInstanceCPU
	attributes["memory_mb"] = instance.DBInstanceMemory
	attributes["storage_gb"] = instance.DBInstanceStorage
	attributes["vpc_id"] = instance.VpcId
	attributes["subnet_id"] = instance.VSwitchId
	attributes["billing_mode"] = instance.PayType
	shared.SetPosture(row, "multi_zone", len(instance.SlaveZones.SlaveZone) > 0)
	shared.SetPosture(row, "publicly_accessible", strings.EqualFold(instance.DBInstanceNetType, "Internet"))
	shared.SetPosture(row, "deletion_protection", instance.DeletionProtection)
	shared.SetPosture(row, "automatic_minor_version_upgrade", strings.EqualFold(instance.AutoUpgradeMinorVersion, "Auto"))
	// ConnectionMode ("Standard" vs "Safe" proxy) is unrelated to TLS; TLS posture is collected by DescribeDBInstanceSSL.
	if instance.ConnectionMode != "" {
		attributes["connection_mode"] = instance.ConnectionMode
	}
	replicas := make([]string, 0, len(instance.ReadOnlyDBInstanceIds.ReadOnlyDBInstanceId))
	for _, replica := range instance.ReadOnlyDBInstanceIds.ReadOnlyDBInstanceId {
		replicas = append(replicas, replica.DBInstanceId)
	}
	zones := []string{instance.MasterZone}
	for _, zone := range instance.SlaveZones.SlaveZone {
		zones = append(zones, zone.ZoneId)
	}
	shared.SetRelated(row, "replica_ids", replicas)
	shared.SetRelated(row, "availability_zones", zones)
	row["native"].(map[string]any)["instance_type"] = instance.DBInstanceClass
	return row
}

func (a *alibabaAdapter) alibabaACKDetailRow(detail alibabaACKDetailResponse, account, fallbackRegion string) map[string]any {
	region := detail.RegionID
	if region == "" {
		region = fallbackRegion
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, detail.ClusterID, detail.Name, "cs", "ALIYUN::CS::Cluster", "kubernetes", "cluster", region, account)
	row["zone"] = detail.ZoneID
	row["state"] = strings.ToLower(detail.State)
	row["tags"] = shared.StringTags(map[string]string(detail.Tags))
	shared.SetDetailTime(row, "created_at", detail.Created, time.RFC3339, time.RFC3339Nano)
	shared.SetDetailTime(row, "updated_at", detail.Updated, time.RFC3339, time.RFC3339Nano)
	attributes := row["attributes"].(map[string]any)
	attributes["version"] = detail.KubernetesVersion
	attributes["cluster_type"] = detail.ClusterType
	attributes["network_plugin"] = detail.Profile
	attributes["vpc_id"] = detail.VPCID
	attributes["pod_cidr"] = detail.ContainerCIDR
	attributes["service_cidr"] = detail.ServiceCIDR
	shared.SetRelated(row, "subnet_ids", append(detail.VSwitchIDs, detail.VSwitchID))
	shared.SetRelated(row, "security_group_ids", []string{detail.SecurityGroupID})
	if endpoints := detail.ControlPlaneEndpoints; endpoints != nil {
		if dns := endpoints.InternalDNS; dns != nil {
			shared.SetPostureBool(row, "control_plane_internal_dns_enabled", dns.Enabled)
			shared.SetRelated(row, "control_plane_dns_vpc_ids", dns.VPCs)
		}
		var publicIDs, privateIDs []string
		public, private, complete := false, false, len(endpoints.LoadBalancers) > 0
		for _, endpoint := range endpoints.LoadBalancers {
			switch endpoint.Type {
			case "public":
				public = true
				if shared.CloudRegionPattern.MatchString(endpoint.ID) {
					publicIDs = append(publicIDs, endpoint.ID)
				}
			case "private":
				private = true
				if shared.CloudRegionPattern.MatchString(endpoint.ID) {
					privateIDs = append(privateIDs, endpoint.ID)
				}
			default:
				complete = false
			}
		}
		if complete || public {
			shared.SetPosture(row, "public_endpoint_enabled", public)
		}
		if complete || private {
			shared.SetPosture(row, "private_endpoint_enabled", private)
		}
		shared.SetRelated(row, "control_plane_public_load_balancer_ids", publicIDs)
		shared.SetRelated(row, "control_plane_private_load_balancer_ids", privateIDs)
	}
	shared.SetPosture(row, "deletion_protection", detail.DeletionProtection)
	shared.SetPostureBool(row, "private_dns_zone_enabled", detail.PrivateZone)
	shared.SetRelated(row, "ingress_load_balancer_ids", []string{detail.IngressLoadBalancerID})
	return row
}
