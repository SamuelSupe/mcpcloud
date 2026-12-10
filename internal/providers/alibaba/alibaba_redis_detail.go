package alibaba

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	kv "github.com/aliyun/alibaba-cloud-sdk-go/services/r_kvstore"
	"strings"
	"time"
)

type alibabaRedisDetailAPI interface {
	DescribeInstanceAttribute(*kv.DescribeInstanceAttributeRequest) (*kv.DescribeInstanceAttributeResponse, error)
}

var newAlibabaRedisDetailClient = func(p config.Profile, region string) (alibabaRedisDetailAPI, error) {
	cred, err := alibabaSDKCredential(p, "alibaba.redis.describe_instance_attribute")
	if err != nil {
		return nil, err
	}
	return kv.NewClientWithOptions(region, alibabaSDKConfig(), cred)
}

func (a *alibabaAdapter) alibabaRedisDetail(ctx context.Context, spec shared.DeepDetailSpec, req provider.NativeRequest, account, region string) (provider.Page, error) {
	id, e := shared.NativeIdentifier(req.Params, "instance_id")
	if e != nil {
		return provider.Page{}, shared.DeepParameterError(spec.Operation, e)
	}
	client, e := newAlibabaRedisDetailClient(a.profile, region)
	if e != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(e, spec.Operation)
	}
	attachAlibabaTransport(ctx, client)
	r := kv.CreateDescribeInstanceAttributeRequest()
	r.Scheme = "https"
	r.InstanceId = id
	setAlibabaTimeout(ctx, r.RpcRequest)
	resp, e := client.DescribeInstanceAttribute(r)
	if e != nil {
		return provider.Page{}, alibabaDeepError(spec.Operation, e)
	}
	if e = ctx.Err(); e != nil {
		return provider.Page{}, e
	}
	if resp != nil {
		for _, x := range resp.Instances.DBInstanceAttribute {
			if x.InstanceId == id && x.RegionId == region {
				return shared.OneDeepDetailPage(a.alibabaRedisDetailRow(x, account)), nil
			}
		}
	}
	return provider.Page{Requests: 1}, shared.DeepNotFound(spec.Operation, spec.Kind)
}

func (a *alibabaAdapter) alibabaRedisDetailRow(x kv.DBInstanceAttribute, account string) map[string]any {
	name := x.InstanceName
	if name == "" {
		name = x.InstanceId
	}
	r := shared.NewDeepDetailRow(a.Provider(), a.name, x.InstanceId, name, "redis", "ACS::Redis::DBInstance", "database", "cache", x.RegionId, account)
	r["zone"] = x.ZoneId
	r["state"] = strings.ToLower(x.InstanceStatus)
	shared.SetDetailTime(r, "created_at", x.CreateTime, time.RFC3339, time.RFC3339Nano)
	attrs := r["attributes"].(map[string]any)
	attrs["engine"] = x.Engine
	attrs["engine_version"] = x.EngineVersion
	attrs["memory_mb"] = x.Capacity
	attrs["instance_type"] = x.InstanceClass
	attrs["architecture_type"] = x.ArchitectureType
	attrs["node_type"] = x.NodeType
	attrs["billing_mode"] = x.ChargeType
	return r
}
