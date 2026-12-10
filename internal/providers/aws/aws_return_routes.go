package aws

import (
	"context"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/netip"
	"slices"
	"strings"
)

func awsReturnDestinations(path []types.PathComponent, scope arn.ARN, table string) (destinations []string, linked, missingDestination bool) {
	scope.Resource = "route-table/" + table
	for _, step := range path {
		if step.Component == nil || awsbase.ToString(step.Component.Arn) != scope.String() || step.Component.Id != nil && *step.Component.Id != table {
			continue
		}
		linked = true
		route := step.RouteTableRoute
		if route == nil {
			missingDestination = true
			continue
		}
		if prefix, err := netip.ParsePrefix(awsbase.ToString(route.DestinationCidr)); err == nil && route.DestinationPrefixListId == nil {
			destinations = append(destinations, prefix.Masked().String())
		} else if id := awsbase.ToString(route.DestinationPrefixListId); route.DestinationCidr == nil && strings.HasPrefix(id, "pl-") && shared.CloudRegionPattern.MatchString(id) {
			destinations = append(destinations, id)
		} else {
			missingDestination = true
		}
	}
	slices.Sort(destinations)
	return slices.Compact(destinations), linked, missingDestination
}

func readAWSReturnRoutes(ctx context.Context, cfg awsbase.Config, req provider.NativeRequest, page *provider.Page, attrs, state map[string]any, table, account string, destinations []string) error {
	if len(destinations) == 0 {
		return &provider.Error{Code: "missing_network_data", Operation: req.Operation, Message: "analysis did not record a destination for the return table"}
	}
	if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
		return &provider.Error{Code: "query_budget_exceeded", Operation: req.Operation}
	}
	page.Requests++
	result, err := ec2.NewFromConfig(cfg).DescribeRouteTables(ctx, &ec2.DescribeRouteTablesInput{RouteTableIds: []string{table}})
	if err != nil {
		return awsReadError(ctx, req.Operation, "referenced return route table", err)
	}
	if len(result.RouteTables) != 1 || awsbase.ToString(result.NextToken) != "" {
		return shared.InvalidDatabaseResponse(req.Operation, "EC2 did not return one complete return route table")
	}
	rt := result.RouteTables[0]
	if awsbase.ToString(rt.RouteTableId) != table || awsbase.ToString(rt.OwnerId) != account || rt.Routes == nil {
		return shared.InvalidDatabaseResponse(req.Operation, "EC2 did not confirm the return table, its owner and routes")
	}
	for _, route := range rt.Routes {
		if awsbase.ToString(route.DestinationCidrBlock) == "" && awsbase.ToString(route.DestinationIpv6CidrBlock) == "" && awsbase.ToString(route.DestinationPrefixListId) == "" {
			return shared.InvalidDatabaseResponse(req.Operation, "EC2 omitted a route destination")
		}
	}
	rows := make([]map[string]any, 0, len(destinations))
	for _, dest := range destinations {
		entries := []map[string]any{}
		for _, route := range rt.Routes {
			if !awsRouteMatchesDestination(route, dest) {
				continue
			}
			if route.State == "" {
				return shared.InvalidDatabaseResponse(req.Operation, "EC2 omitted the current route state")
			}
			entry := map[string]any{"state": string(route.State)}
			for field, value := range map[string]*string{"gateway_id": route.GatewayId, "nat_gateway_id": route.NatGatewayId, "transit_gateway_id": route.TransitGatewayId, "network_interface_id": route.NetworkInterfaceId, "egress_only_internet_gateway_id": route.EgressOnlyInternetGatewayId, "instance_id": route.InstanceId, "vpc_peering_connection_id": route.VpcPeeringConnectionId, "local_gateway_id": route.LocalGatewayId, "carrier_gateway_id": route.CarrierGatewayId, "core_network_arn": route.CoreNetworkArn} {
				if value != nil {
					entry[field] = *value
				}
			}
			entries = append(entries, entry)
		}
		rows = append(rows, map[string]any{"route_table_id": table, "destination": dest, "present": len(entries) > 0, "entries": entries})
	}
	attrs["current_return_routes"], state["current_return_routes"] = rows, "collected"
	return nil
}

func awsRouteMatchesDestination(route types.Route, dest string) bool {
	if pl := awsbase.ToString(route.DestinationPrefixListId); pl != "" && pl == dest {
		return true
	}
	for _, raw := range []string{awsbase.ToString(route.DestinationCidrBlock), awsbase.ToString(route.DestinationIpv6CidrBlock)} {
		if raw == "" {
			continue
		}
		if raw == dest {
			return true
		}
		if prefix, err := netip.ParsePrefix(raw); err == nil && prefix.Masked().String() == dest {
			return true
		}
	}
	return false
}
