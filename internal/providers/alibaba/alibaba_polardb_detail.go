package alibaba

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/polardb"
	"strings"
	"time"
)

type alibabaPolarDBDetailAPI interface {
	DescribeDBClusterAttribute(*polardb.DescribeDBClusterAttributeRequest) (*polardb.DescribeDBClusterAttributeResponse, error)
}

var newAlibabaPolarDBDetailClient = func(p config.Profile, region string) (alibabaPolarDBDetailAPI, error) {
	cred, err := alibabaSDKCredential(p, shared.AlibabaPolarDBDetailOperation)
	if err != nil {
		return nil, err
	}
	return polardb.NewClientWithOptions(region, alibabaSDKConfig(), cred)
}

func (a *alibabaAdapter) alibabaPolarDBDetail(ctx context.Context, spec shared.DeepDetailSpec, req provider.NativeRequest, account, region string) (provider.Page, error) {
	id, err := shared.NativeIdentifier(req.Params, "db_cluster_id")
	if err != nil {
		return provider.Page{}, shared.DeepParameterError(spec.Operation, err)
	}
	if err := ctx.Err(); err != nil {
		return provider.Page{}, err
	}
	c, err := newAlibabaPolarDBDetailClient(a.profile, region)
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, spec.Operation)
	}
	attachAlibabaTransport(ctx, c)
	r := polardb.CreateDescribeDBClusterAttributeRequest()
	r.Scheme = "https"
	r.DBClusterId = id
	setAlibabaTimeout(ctx, r.RpcRequest)
	p, err := c.DescribeDBClusterAttribute(r)
	if err != nil {
		return provider.Page{}, alibabaDeepError(spec.Operation, err)
	}
	if err := ctx.Err(); err != nil {
		return provider.Page{Requests: 1}, err
	}
	if p == nil || p.DBClusterId != id || p.RegionId != region {
		return provider.Page{Requests: 1}, shared.DeepNotFound(spec.Operation, spec.Kind)
	}
	nodes := []map[string]any{}
	seen := map[string]bool{}
	for _, n := range p.DBNodes {
		if n.DBNodeId == "" || seen[n.DBNodeId] || (n.RegionId != "" && n.RegionId != region) {
			return provider.Page{Requests: 1}, &provider.Error{Code: "invalid_provider_response", Operation: spec.Operation, Message: "PolarDB node identity is invalid"}
		}
		seen[n.DBNodeId] = true
		nodes = append(nodes, map[string]any{"id": n.DBNodeId, "role": n.DBNodeRole, "state": strings.ToLower(n.DBNodeStatus), "instance_type": n.DBNodeClass})
	}
	name := p.DBClusterDescription
	if name == "" {
		name = id
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, name, "polardb", "ACS::PolarDB::DBCluster", "database", "database", region, account)
	row["state"] = strings.ToLower(p.DBClusterStatus)
	shared.SetDetailTime(row, "created_at", p.CreationTime, time.RFC3339, time.RFC3339Nano)
	attrs := row["attributes"].(map[string]any)
	attrs["engine"] = strings.ToLower(p.DBType)
	attrs["engine_version"] = p.DBVersion
	attrs["billing_mode"] = p.PayType
	attrs["nodes"] = nodes
	return shared.OneDeepDetailPage(row), nil
}
