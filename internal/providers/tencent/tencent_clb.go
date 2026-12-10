package tencent

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

const tencentCLBOperationName = "tencent.clb.describe_load_balancer"

var tencentCLBSpec = tencentVPCSpec{param: "load_balancer_id", action: "DescribeLoadBalancers", filter: "LoadBalancerIds", list: "LoadBalancerSet", id: "LoadBalancerId", kind: "load_balancer"}

func tencentCLBOperation() provider.Operation {
	return provider.Operation{Name: tencentCLBOperationName, Provider: model.ProviderTencent, Service: "clb", Description: "Get one CLB instance by ID; excludes addresses, listeners and targets", Parameters: shared.DetailParameters("load_balancer_id")}
}

func (a *tencentAdapter) readCLBDetail(ctx context.Context, req provider.NativeRequest, s tencentVPCSpec) (provider.Page, error) {
	return a.readTencentSingleDetail(ctx, req, "clb", "2018-03-17", s, a.tencentCLBRow)
}

func (a *tencentAdapter) tencentCLBRow(d map[string]any, region, account string) map[string]any {
	text := func(key string) string { v, _ := d[key].(string); return v }
	row := shared.NewDeepDetailRow(a.Provider(), a.name, text("LoadBalancerId"), text("LoadBalancerName"), "clb", "QCS::CLB::LoadBalancer", "network", "load_balancer", region, account)
	row["state"] = "unknown"
	if status, ok := d["Status"].(float64); ok {
		row["native"].(map[string]any)["status_code"] = status
		if status == 0 {
			row["state"] = "creating"
		} else if status == 1 {
			row["state"] = "running"
		}
	}
	attrs := row["attributes"].(map[string]any)
	shared.CopyScalarAttrs(attrs, d, map[string]string{"LoadBalancerType": "network_type", "VpcId": "vpc_id", "SubnetId": "subnet_id", "ChargeType": "billing_mode", "ProjectId": "project_id", "AddressIPVersion": "ip_version", "Forward": "forward_type", "SlaType": "sla_type"})
	if network, ok := d["NetworkAttributes"].(map[string]any); ok {
		shared.CopyScalarAttrs(attrs, network, map[string]string{"InternetChargeType": "internet_billing_mode", "InternetMaxBandwidthOut": "max_outbound_bandwidth_mbps"})
	}
	row["tags"] = extractTencentTagMap(d, "Tags", "TagKey", "TagValue")
	return row
}
