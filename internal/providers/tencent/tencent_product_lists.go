package tencent

import (
	"context"
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
)

const (
	tencentCLBListOperationName = "tencent.clb.list_load_balancers"
	tencentAddressListOperation = "tencent.vpc.list_addresses"
	tencentNATListOperation     = "tencent.vpc.list_nat_gateways"
)

type tencentProductListSpec struct{ service, version, action, list, id string }

var tencentProductListSpecs = map[string]tencentProductListSpec{
	"tencent.cvm.list_instances":   {"cvm", "2017-03-12", "DescribeInstances", "InstanceSet", "InstanceId"},
	"tencent.cdb.list_instances":   {"cdb", "2017-03-20", "DescribeDBInstances", "Items", "InstanceId"},
	"tencent.redis.list_instances": {"redis", "2018-04-12", "DescribeInstances", "InstanceSet", "InstanceId"},
	"tencent.tke.list_clusters":    {"tke", "2018-05-25", "DescribeClusters", "Clusters", "ClusterId"},
}

type tencentOffsetListCursor struct {
	Profile, Account, Region, Operation string
	Offset, Total                       int
}

type (
	tencentCLBListCursor     = tencentOffsetListCursor
	tencentVPCListCursor     = tencentOffsetListCursor
	tencentProductListCursor = tencentOffsetListCursor
)

func tencentCLBListOperation() provider.Operation {
	return provider.Operation{Name: tencentCLBListOperationName, Provider: model.ProviderTencent, Service: "clb", Description: "List CLB instances directly in one configured region without Resource Center; offset pagination is not a snapshot; excludes addresses, listeners and targets", Parameters: map[string]any{}}
}

func tencentVPCListSpec(operation string) tencentVPCSpec {
	if operation == tencentAddressListOperation {
		return tencentVPCSpecs["tencent.vpc.describe_address"]
	}
	return tencentVPCSpecs["tencent.vpc.describe_nat_gateway"]
}

func tencentVPCListOperations() []provider.Operation {
	ops := make([]provider.Operation, 0, 2)
	for _, name := range []string{tencentAddressListOperation, tencentNATListOperation} {
		ops = append(ops, provider.Operation{Name: name, Provider: model.ProviderTencent, Service: "vpc", Description: "List EIP or NAT instances directly in one configured region without Resource Center; offset pagination is not a snapshot; excludes addresses and embedded NAT rules", Parameters: map[string]any{}})
	}
	return ops
}

func tencentProductListOperations() []provider.Operation {
	ops := make([]provider.Operation, 0, len(tencentProductListSpecs))
	for _, name := range []string{"tencent.cvm.list_instances", "tencent.cdb.list_instances", "tencent.redis.list_instances", "tencent.tke.list_clusters"} {
		s := tencentProductListSpecs[name]
		ops = append(ops, provider.Operation{Name: name, Provider: model.ProviderTencent, Service: s.service, Description: "List resources directly in one configured region without Resource Center; returns existing detail fields (CVM includes addresses); offset pagination is not a snapshot", Parameters: map[string]any{}})
	}
	return ops
}

func decodeTencentOffsetListCursor(token string, scope tencentOffsetListCursor) (tencentOffsetListCursor, error) {
	if token == "" {
		return scope, nil
	}
	var c tencentOffsetListCursor
	if !shared.DecodeJSONCursor(token, &c) || c.Profile != scope.Profile || c.Account != scope.Account || c.Region != scope.Region || c.Operation != scope.Operation || c.Offset <= 0 || c.Total <= c.Offset {
		return scope, &provider.Error{Code: "invalid_cursor", Operation: scope.Operation, Message: "list cursor does not match query scope or has an invalid offset"}
	}
	return c, nil
}

func decodeTencentCLBListCursor(token string, scope tencentCLBListCursor) (tencentCLBListCursor, error) {
	return decodeTencentOffsetListCursor(token, scope)
}

func decodeTencentVPCListCursor(token string, scope tencentVPCListCursor) (tencentVPCListCursor, error) {
	return decodeTencentOffsetListCursor(token, scope)
}

func decodeTencentProductListCursor(token string, scope tencentProductListCursor) (tencentProductListCursor, error) {
	return decodeTencentOffsetListCursor(token, scope)
}

func (a *tencentAdapter) readTencentOffsetList(ctx context.Context, req provider.NativeRequest, spec tencentProductListSpec) (provider.Page, error) {
	if err := (provider.Operation{Name: req.Operation, Parameters: map[string]any{}}).ValidateParams(req.Params); err != nil {
		return provider.Page{}, err
	}
	account, region, err := shared.ResolveDetailScope(a.profile, req.Region, req.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	scope, err := decodeTencentOffsetListCursor(req.PageToken, tencentOffsetListCursor{Profile: a.name, Account: account, Region: region, Operation: req.Operation})
	if err != nil {
		return provider.Page{}, err
	}
	limit := req.Limit
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	body, err := a.sendTencentCommonRPC(ctx, spec.service, spec.version, spec.action, region, req.Operation, map[string]any{"Offset": scope.Offset, "Limit": limit})
	if err != nil {
		return provider.Page{}, err
	}
	return a.tencentOffsetListPage(body, scope, limit, spec)
}

func (a *tencentAdapter) readCLBList(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	return a.readTencentOffsetList(ctx, req, tencentProductListSpec{"clb", "2018-03-17", "DescribeLoadBalancers", "LoadBalancerSet", "LoadBalancerId"})
}

func (a *tencentAdapter) readVPCList(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	s := tencentVPCListSpec(req.Operation)
	return a.readTencentOffsetList(ctx, req, tencentProductListSpec{"vpc", "2017-03-12", s.action, s.list, s.id})
}

func (a *tencentAdapter) readProductList(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	return a.readTencentOffsetList(ctx, req, tencentProductListSpecs[req.Operation])
}

func (a *tencentAdapter) tencentCLBListPage(body []byte, scope tencentCLBListCursor, limit int) (provider.Page, error) {
	return a.tencentOffsetListPage(body, scope, limit, tencentProductListSpec{"clb", "2018-03-17", "DescribeLoadBalancers", "LoadBalancerSet", "LoadBalancerId"})
}

func (a *tencentAdapter) tencentVPCListPage(body []byte, scope tencentVPCListCursor, limit int) (provider.Page, error) {
	s := tencentVPCListSpec(scope.Operation)
	return a.tencentOffsetListPage(body, scope, limit, tencentProductListSpec{"vpc", "2017-03-12", s.action, s.list, s.id})
}

func (a *tencentAdapter) tencentProductListPage(body []byte, scope tencentProductListCursor, limit int) (provider.Page, error) {
	return a.tencentOffsetListPage(body, scope, limit, tencentProductListSpecs[scope.Operation])
}

func (a *tencentAdapter) tencentOffsetListPage(body []byte, scope tencentOffsetListCursor, limit int, spec tencentProductListSpec) (provider.Page, error) {
	bad := func(message string) (provider.Page, error) {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: scope.Operation, Message: message}
	}
	resp, err := decodeTencentResponseMap(body, scope.Operation, "Tencent list request failed")
	if err != nil {
		return provider.Page{}, err
	}
	var totalPtr *int
	raw := resp[spec.list]
	var resources []map[string]any
	if json.Unmarshal(resp["TotalCount"], &totalPtr) != nil || totalPtr == nil || *totalPtr < 0 || len(raw) == 0 || string(raw) == "null" || json.Unmarshal(raw, &resources) != nil {
		return bad("missing or invalid list or total")
	}
	total := *totalPtr
	if scope.Offset > 0 && total != scope.Total {
		return provider.Page{}, &provider.Error{Code: "inventory_changed", Operation: scope.Operation, Message: "list total changed during pagination; restart the list"}
	}
	if len(resources) > limit || scope.Offset > total || len(resources) > total-scope.Offset || (len(resources) == 0 && scope.Offset < total) {
		return bad("list pagination is inconsistent with total")
	}
	page := provider.Page{Rows: []map[string]any{}, Scanned: len(resources), Requests: 1}
	seen := map[string]bool{}
	for _, resource := range resources {
		id, ok := resource[spec.id].(string)
		if !ok || strings.TrimSpace(id) == "" || seen[id] {
			return bad("missing or duplicate resource ID")
		}
		seen[id] = true
		var row map[string]any
		switch spec.service {
		case "clb":
			row = a.tencentCLBRow(resource, scope.Region, scope.Account)
		case "vpc":
			row = a.tencentVPCRow(resource, tencentVPCListSpec(scope.Operation), scope.Region, scope.Account)
		default:
			row, err = a.tencentProductListRow(resource, spec, scope.Region, scope.Account)
			if err != nil {
				return bad("invalid typed product fields")
			}
		}
		page.Rows = append(page.Rows, row)
	}
	if next := scope.Offset + len(resources); next < total {
		scope.Offset = next
		scope.Total = total
		page.NextToken = shared.EncodeJSONCursor(scope)
	}
	return page, nil
}

func (a *tencentAdapter) tencentProductListRow(resource map[string]any, s tencentProductListSpec, region, account string) (map[string]any, error) {
	body, err := json.Marshal(map[string]any{"Response": map[string]any{s.list: []map[string]any{resource}}})
	if err != nil {
		return nil, err
	}
	switch s.service {
	case "cvm":
		var p tencentCVMDetailResponse
		if err := json.Unmarshal(body, &p); err != nil {
			return nil, err
		}
		return a.tencentCVMDetailRow(p.Response.InstanceSet[0], region, account), nil
	case "cdb":
		var p tencentCDBDetailResponse
		if err := json.Unmarshal(body, &p); err != nil {
			return nil, err
		}
		return a.tencentCDBDetailRow(p.Response.Items[0], region, account), nil
	case "tke":
		var p tencentTKEDetailResponse
		if err := json.Unmarshal(body, &p); err != nil {
			return nil, err
		}
		return a.tencentTKEDetailRow(p.Response.Clusters[0], region, account), nil
	default:
		var p struct {
			Response struct{ InstanceSet []tencentRedisDetail }
		}
		if err := json.Unmarshal(body, &p); err != nil {
			return nil, err
		}
		return a.tencentRedisRow(p.Response.InstanceSet[0], region, account), nil
	}
}
