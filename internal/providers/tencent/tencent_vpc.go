package tencent

import (
	"context"
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	tchttp "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/http"
	"strings"
)

type tencentVPCSpec struct {
	param, action, filter, list, id, name, state, kind string
	fields                                             map[string]string
}

var tencentVPCSpecs = map[string]tencentVPCSpec{
	"tencent.vpc.describe_address":     {param: "address_id", action: "DescribeAddresses", filter: "AddressIds", list: "AddressSet", id: "AddressId", name: "AddressName", state: "AddressStatus", kind: "public_ip", fields: map[string]string{"InstanceId": "bound_resource_id", "InstanceType": "bound_resource_type", "Bandwidth": "bandwidth_limit", "InternetChargeType": "billing_mode", "BandwidthPackageId": "bandwidth_package_id"}},
	"tencent.vpc.describe_nat_gateway": {param: "nat_gateway_id", action: "DescribeNatGateways", filter: "NatGatewayIds", list: "NatGatewaySet", id: "NatGatewayId", name: "NatGatewayName", state: "State", kind: "nat_gateway", fields: map[string]string{"VpcId": "vpc_id", "SubnetId": "subnet_id", "NetworkState": "network_state", "NatType": "nat_type", "InternetMaxBandwidthOut": "max_outbound_bandwidth_mbps", "MaxConcurrentConnection": "max_concurrent_connections", "DeletionProtectionEnabled": "deletion_protection"}},
}

func (a *tencentAdapter) sendTencentCommonRPC(ctx context.Context, service, version, action, region, op string, params map[string]any) ([]byte, error) {
	client, err := a.tencentClient(service+".tencentcloudapi.com", region, op)
	if err != nil {
		return nil, err
	}
	request := tchttp.NewCommonRequest(service, version, action)
	request.SetContext(ctx)
	if err := request.SetActionParameters(params); err != nil {
		return nil, err
	}
	response := tchttp.NewCommonResponse()
	if err := client.Send(request, response); err != nil {
		return nil, tencentSourceError(op, err)
	}
	return response.GetBody(), nil
}

func decodeTencentResponseMap(body []byte, op, redactedErrMsg string) (map[string]json.RawMessage, error) {
	var payload struct {
		Response map[string]json.RawMessage `json:"Response"`
	}
	if json.Unmarshal(body, &payload) != nil || payload.Response == nil {
		return nil, &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "invalid Tencent Cloud response"}
	}
	if raw := payload.Response["Error"]; len(raw) > 0 && string(raw) != "null" {
		var e struct{ Code, Message string }
		if json.Unmarshal(raw, &e) != nil || (redactedErrMsg != "" && e.Code == "") {
			return nil, &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "invalid Tencent Cloud error payload"}
		}
		msg := e.Message
		if redactedErrMsg != "" {
			msg = redactedErrMsg
		}
		return nil, &provider.Error{Code: e.Code, Operation: op, Message: msg}
	}
	return payload.Response, nil
}

func tencentVPCOperations() []provider.Operation {
	ops := []provider.Operation{}
	for _, name := range []string{"tencent.vpc.describe_address", "tencent.vpc.describe_nat_gateway"} {
		s := tencentVPCSpecs[name]
		ops = append(ops, provider.Operation{Name: name, Provider: model.ProviderTencent, Service: "vpc", Description: "Get one " + s.kind + " by ID; excludes IP addresses and embedded NAT rules", Parameters: shared.DetailParameters(s.param)})
	}
	return ops
}

func (a *tencentAdapter) readTencentSingleDetail(ctx context.Context, req provider.NativeRequest, service, version string, s tencentVPCSpec, toRow func(map[string]any, string, string) map[string]any) (provider.Page, error) {
	id, err := shared.RequireDetailParam(req, s.param, true)
	if err != nil {
		return provider.Page{}, err
	}
	account, region, err := shared.ResolveDetailScope(a.profile, req.Region, req.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	body, err := a.sendTencentCommonRPC(ctx, service, version, s.action, region, req.Operation, map[string]any{s.filter: []string{id}, "Limit": 1})
	if err != nil {
		return provider.Page{}, err
	}
	resp, err := decodeTencentResponseMap(body, req.Operation, "")
	if err != nil {
		return provider.Page{}, err
	}
	var resources []map[string]any
	if err := json.Unmarshal(resp[s.list], &resources); err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: req.Operation, Message: "missing or invalid resource list"}
	}
	for _, d := range resources {
		if d[s.id] == id {
			return shared.OneDeepDetailPage(toRow(d, region, account)), nil
		}
	}
	return provider.Page{Requests: 1}, shared.DeepNotFound(req.Operation, s.kind)
}

func (a *tencentAdapter) readVPCDetail(ctx context.Context, req provider.NativeRequest, s tencentVPCSpec) (provider.Page, error) {
	return a.readTencentSingleDetail(ctx, req, "vpc", "2017-03-12", s, func(d map[string]any, region, account string) map[string]any {
		return a.tencentVPCRow(d, s, region, account)
	})
}

func (a *tencentAdapter) tencentVPCRow(d map[string]any, s tencentVPCSpec, region, account string) map[string]any {
	text := func(key string) string { v, _ := d[key].(string); return v }
	nativeType := "QCS::VPC::Address"
	if s.kind == "nat_gateway" {
		nativeType = "QCS::VPC::NatGateway"
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, text(s.id), text(s.name), "vpc", nativeType, "network", s.kind, region, account)
	row["state"] = strings.ToLower(text(s.state))
	shared.CopyScalarAttrs(row["attributes"].(map[string]any), d, s.fields)
	if s.kind == "nat_gateway" {
		ids := []string{}
		if items, ok := d["PublicIpAddressSet"].([]any); ok {
			for _, item := range items {
				if m, ok := item.(map[string]any); ok {
					if id, ok := m["AddressId"].(string); ok {
						ids = append(ids, id)
					}
				}
			}
		}
		shared.SetRelated(row, "eip_ids", ids)
	}
	row["tags"] = extractTencentTagMap(d, "TagSet", "Key", "Value")
	return row
}

func extractTencentTagMap(d map[string]any, listKey, keyField, valField string) map[string]any {
	tags := map[string]any{}
	if items, ok := d[listKey].([]any); ok {
		for _, item := range items {
			if m, ok := item.(map[string]any); ok {
				key, _ := m[keyField].(string)
				value, valid := m[valField].(string)
				if key != "" && valid {
					tags[key] = value
				}
			}
		}
	}
	return tags
}
