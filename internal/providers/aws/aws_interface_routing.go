package aws

import (
	"context"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
)

func awsInterfaceRoutingOperation() provider.Operation {
	op := shared.Operation(provider.AWSInterfaceRoutingOperation, model.ProviderAWS, "ec2", "Read one network interface and its explicit or main subnet route table", shared.DetailParameters("network_interface_id"))
	op.RequestsPerRead = 4
	return shared.OperationEvidence(op, "ec2:DescribeNetworkInterfaces ec2:DescribeRouteTables", "attributes.vpc_id attributes.subnet_id attributes.related.instance_ids attributes.related.security_group_ids attributes.related.route_table_ids attributes.related.internet_gateway_ids attributes.posture.ipv4_has_public_address attributes.posture.ipv4_default_route_via_internet_gateway attributes.posture.route_table_association attributes.evidence")
}

func (a *awsAdapter) readInterfaceRouting(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := awsInterfaceRoutingOperation()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	id, err := shared.NativeLiteral(req.Params, "network_interface_id")
	if err != nil || !strings.HasPrefix(id, "eni-") || !shared.CloudRegionPattern.MatchString(id) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact network interface ID"}
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "network interface evidence returns one row"}
	}
	if req.RequestBudget > 0 && req.RequestBudget < op.RequestsPerRead {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "insufficient request budget for interface and route evidence"}
	}
	if !shared.NetworkServiceAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow network or ec2"}
	}
	account, region, cfg, page, err := a.awsVerifiedSession(ctx, req.Region, op.Name)
	if err != nil {
		return page, err
	}
	client := ec2.NewFromConfig(cfg)
	page.Requests++
	out, err := client.DescribeNetworkInterfaces(ctx, &ec2.DescribeNetworkInterfacesInput{NetworkInterfaceIds: []string{id}})
	if err != nil {
		return page, awsReadError(ctx, op.Name, "EC2 network interface", err)
	}
	if len(out.NetworkInterfaces) == 0 {
		return page, shared.DeepNotFound(op.Name, "network interface")
	}
	if len(out.NetworkInterfaces) != 1 || awsbase.ToString(out.NextToken) != "" {
		return page, shared.InvalidDatabaseResponse(op.Name, "EC2 did not return one exact interface")
	}
	iface := out.NetworkInterfaces[0]
	if awsbase.ToString(iface.NetworkInterfaceId) != id || awsbase.ToString(iface.OwnerId) != account {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "EC2 returned an interface outside the selected account or ID"}
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, id, "ec2", "AWS::EC2::NetworkInterface", "network", "network_interface", region, account)
	attrs := row["attributes"].(map[string]any)
	evidence := map[string]any{"effective_public_reachability": "not_collected"}
	attrs["evidence"] = evidence
	vpc, subnet := awsbase.ToString(iface.VpcId), awsbase.ToString(iface.SubnetId)
	attrs["vpc_id"], attrs["subnet_id"] = vpc, subnet
	public := iface.Association != nil && awsbase.ToString(iface.Association.PublicIp) != ""
	for _, ip := range iface.PrivateIpAddresses {
		public = public || ip.Association != nil && awsbase.ToString(ip.Association.PublicIp) != ""
	}
	shared.SetPosture(row, "ipv4_has_public_address", public)
	if iface.Attachment != nil {
		shared.SetRelated(row, "instance_ids", []string{awsbase.ToString(iface.Attachment.InstanceId)})
	}
	groups := make([]string, 0, len(iface.Groups))
	for _, group := range iface.Groups {
		groups = append(groups, awsbase.ToString(group.GroupId))
	}
	shared.SetRelated(row, "security_group_ids", groups)
	page.Rows, page.Scanned = []map[string]any{row}, 1

	incomplete := func(cause error) (provider.Page, error) {
		page.Incomplete = shared.AuditReadIssue(op.Name, id, "could not determine the subnet route table", cause)
		evidence["ipv4_default_route_via_internet_gateway"] = shared.StorageEvidenceState(page.Incomplete)
		return page, nil
	}
	if vpc == "" || subnet == "" {
		return incomplete(shared.InvalidDatabaseResponse(op.Name, "EC2 omitted VPC or subnet identity"))
	}
	lookup := func(filter, value string) ([]types.RouteTable, error) {
		page.Requests++
		response, err := client.DescribeRouteTables(ctx, &ec2.DescribeRouteTablesInput{Filters: []types.Filter{
			{Name: awsbase.String("vpc-id"), Values: []string{vpc}},
			{Name: awsbase.String(filter), Values: []string{value}},
		}})
		if err != nil {
			return nil, awsReadError(ctx, op.Name, "EC2 subnet route table", err)
		}
		if awsbase.ToString(response.NextToken) != "" || len(response.RouteTables) > 1 {
			return nil, shared.InvalidDatabaseResponse(op.Name, "EC2 returned an ambiguous subnet route table")
		}
		return response.RouteTables, nil
	}
	association := "explicit"
	tables, err := lookup("association.subnet-id", subnet)
	if err != nil {
		return incomplete(err)
	}
	if len(tables) == 0 {
		association = "main"
		tables, err = lookup("association.main", "true")
		if err != nil {
			return incomplete(err)
		}
	}
	if len(tables) != 1 || awsbase.ToString(tables[0].VpcId) != vpc || awsbase.ToString(tables[0].OwnerId) != account || awsbase.ToString(tables[0].RouteTableId) == "" {
		return incomplete(&provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "resolved route table does not match the interface VPC and configured owner"})
	}
	table := tables[0]
	confirmed := false
	for _, link := range table.Associations {
		if (association == "explicit" && awsbase.ToString(link.SubnetId) == subnet) || (association == "main" && awsbase.ToBool(link.Main)) {
			confirmed = true
		}
	}
	if !confirmed {
		return incomplete(shared.InvalidDatabaseResponse(op.Name, "EC2 did not report the requested route table association"))
	}
	shared.SetRelated(row, "route_table_ids", []string{awsbase.ToString(table.RouteTableId)})
	shared.SetPosture(row, "route_table_association", association)
	if table.Routes == nil {
		return incomplete(shared.InvalidDatabaseResponse(op.Name, "EC2 omitted route table entries"))
	}
	gateways := []string{}
	for _, route := range table.Routes {
		gateway := awsbase.ToString(route.GatewayId)
		if awsbase.ToString(route.DestinationCidrBlock) != "0.0.0.0/0" || !strings.HasPrefix(gateway, "igw-") {
			continue
		}
		switch route.State {
		case types.RouteStateActive:
			gateways = append(gateways, gateway)
		case types.RouteStateBlackhole, types.RouteStateFiltered:
		default:
			return incomplete(shared.InvalidDatabaseResponse(op.Name, "EC2 omitted a usable Internet gateway route state"))
		}
	}
	shared.SetRelated(row, "internet_gateway_ids", gateways)
	shared.SetPosture(row, "ipv4_default_route_via_internet_gateway", len(gateways) > 0)
	return page, nil
}
