package aws

import (
	"context"
	"errors"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancing"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	"strings"
)

func awsDirectOperations() []provider.Operation {
	names := []string{"ec2.describe_instances", "ec2.describe_volumes", "ec2.describe_vpcs", "ec2.describe_subnets", "ec2.describe_security_groups", "ec2.describe_addresses", "ec2.describe_nat_gateways", "rds.describe_db_instances", "eks.list_clusters", "elb.describe_load_balancers", "elbv2.describe_load_balancers", "elbv2.describe_target_groups", "s3.list_buckets", "elasticache.describe_cache_clusters", "elasticache.describe_replication_groups", "ecs.list_clusters"}
	ops := make([]provider.Operation, 0, len(names))
	for _, name := range names {
		service := strings.SplitN(name, ".", 2)[0]
		description := "Read regional product inventory directly from AWS; continue with the returned native token until empty."
		if name == "ec2.describe_addresses" {
			description = "Read all regional EIP allocations directly from AWS. Unpaginated: page_size does not truncate results and cursor must be empty."
		}
		op := shared.Operation("aws."+name, model.ProviderAWS, service, description, map[string]any{})
		op.RequestsPerRead = 2
		ops = append(ops, op)
	}
	// These APIs deliberately require an exact resource identifier.  They do not
	// accept arbitrary filters, endpoints, or provider actions.
	bucketConfig := shared.Operation("aws.s3.get_bucket_configuration", model.ProviderAWS, "s3", "Read allow-listed bucket region, public-access, versioning, and lifecycle posture without listing objects or returning ACL principals.", shared.DetailParameters("bucket_name"))
	bucketConfig.RequestsPerRead = 6
	detailOps := []provider.Operation{
		shared.Operation("aws.elbv2.describe_listeners", model.ProviderAWS, "elbv2", "List listeners for one ALB/NLB using its exact ARN; returns only safe listener metadata.", shared.DetailParameters("load_balancer_arn")),
		shared.Operation("aws.elbv2.describe_target_health", model.ProviderAWS, "elbv2", "Read backend health for one target group; target addresses and ports are intentionally omitted.", shared.DetailParameters("target_group_arn")),
		bucketConfig,
		shared.Operation("aws.ecs.list_services", model.ProviderAWS, "ecs", "List service ARNs for one exact ECS cluster; no task definition or environment values are returned.", shared.DetailParameters("cluster_arn")),
		shared.Operation("aws.ecs.list_tasks", model.ProviderAWS, "ecs", "List task ARNs for one exact ECS cluster; no task overrides or environment values are returned.", shared.DetailParameters("cluster_arn")),
		shared.Operation("aws.eks.list_nodegroups", model.ProviderAWS, "eks", "List nodegroup names for one exact EKS cluster.", shared.DetailParameters("cluster_name")),
		shared.Operation("aws.eks.describe_nodegroup", model.ProviderAWS, "eks", "Read safe EKS nodegroup scaling and status metadata; no node IPs, labels, or kubeconfig.", shared.DetailParameters("cluster_name", "nodegroup_name")),
	}
	for i := range detailOps {
		if detailOps[i].RequestsPerRead == 0 {
			detailOps[i].RequestsPerRead = 2
		}
	}
	ops = append(ops, detailOps...)
	routes := shared.Operation("aws.ec2.describe_route_tables", model.ProviderAWS, "ec2", "List route tables, subnet associations and routes in one VPC", shared.DetailParameters("vpc_id"))
	interfaces := shared.Operation("aws.ec2.describe_network_interfaces", model.ProviderAWS, "ec2", "List network interfaces, addresses and associations in one VPC", shared.DetailParameters("vpc_id"))
	routes.RequestsPerRead, interfaces.RequestsPerRead = 2, 2
	return append(ops, routes, interfaces)
}

func (a *awsAdapter) readDirectInventory(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
	fail := func(message string) (provider.Page, error) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: message}
	}
	if err := op.ValidateParams(req.Params); err != nil {
		return fail(err.Error())
	}
	for name := range op.Parameters {
		if _, err := shared.AwsDirectIdentifier(req, name); err != nil {
			return provider.Page{}, err
		}
	}
	region, err := shared.ExactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	account, err := shared.SingleDetailAccount(a.profile, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	min, max := 5, 1000
	if op.Service == "rds" {
		min, max = 20, 100
	}
	if op.Service == "eks" {
		min, max = 1, 100
	}
	if op.Service == "elasticache" {
		min, max = 1, 100
	}
	if op.Service == "ecs" {
		min, max = 1, 100
	}
	if op.Service == "elb" || op.Service == "elbv2" {
		min, max = 1, 400
	}
	if op.Service == "s3" {
		min, max = 1, 10000
	}
	limit := req.Limit
	if limit == 0 {
		limit = 100
	}
	if op.Name == "aws.ec2.describe_addresses" || op.Name == "aws.elbv2.describe_target_health" || op.Name == "aws.s3.get_bucket_configuration" || op.Name == "aws.eks.describe_nodegroup" {
		if req.PageToken != "" {
			return fail("operation does not accept a pagination token")
		}
	} else if limit < min || limit > max {
		return fail(fmt.Sprintf("page size must be between %d and %d", min, max))
	}
	var netCursor *shared.NetworkRuleCursor
	if op.Name == "aws.ec2.describe_route_tables" || op.Name == "aws.ec2.describe_network_interfaces" {
		vpc, err := shared.AwsDirectIdentifier(req, "vpc_id")
		if err != nil || !strings.HasPrefix(vpc, "vpc-") {
			return fail("an exact VPC identifier is required")
		}
		cursor := shared.NetworkRuleCursor{Profile: a.name, Scope: account + "/" + vpc, Region: region, Operation: op.Name}
		req.PageToken, err = cursor.Decode(req.PageToken)
		if err != nil {
			return provider.Page{}, err
		}
		netCursor = &cursor
	}
	if err := validateAWSDirectInputARN(req, region, account); err != nil {
		return provider.Page{}, err
	}
	minProductCalls := 1
	if op.Name == "aws.s3.get_bucket_configuration" {
		minProductCalls = 5
	}
	if req.RequestBudget > 0 && (req.RequestBudget < minProductCalls || req.RequestBudget == 1) {
		message := "operation requires caller verification and product read request budget"
		if op.Name == "aws.ec2.describe_route_tables" || op.Name == "aws.ec2.describe_network_interfaces" {
			message = "network inventory requires caller verification and one EC2 request"
		} else if op.Name == "aws.s3.get_bucket_configuration" {
			message = "bucket configuration requires verified account ownership and 5 S3 reads"
		}
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: message}
	}
	cfg, err := a.sdkConfig(ctx, region, op.Name)
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, op.Name)
	}
	_, stsReqs, err := a.verifyCallerAccount(ctx, cfg, account, op.Name)
	if err != nil {
		return provider.Page{Requests: stsReqs}, err
	}
	if req.RequestBudget > 0 && stsReqs+minProductCalls > req.RequestBudget {
		return provider.Page{Requests: stsReqs}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "operation exceeded remaining request budget"}
	}
	page, err := a.fetchDirectInventory(ctx, cfg, req, region, account, int32(limit))
	page.Requests += stsReqs
	if netCursor != nil {
		page.NextToken = netCursor.Encode(page.NextToken)
	}
	return page, err
}

func validateAWSDirectInputARN(req provider.NativeRequest, region, account string) error {
	switch req.Operation {
	case "aws.elbv2.describe_listeners":
		raw, err := shared.AwsDirectIdentifier(req, "load_balancer_arn")
		if err != nil {
			return err
		}
		return verifyAWSResourceARN(raw, "elasticloadbalancing", region, account, req.Operation, "a load balancer ARN")
	case "aws.elbv2.describe_target_health":
		raw, err := shared.AwsDirectIdentifier(req, "target_group_arn")
		if err != nil {
			return err
		}
		return verifyAWSResourceARN(raw, "elasticloadbalancing", region, account, req.Operation, "a target group ARN")
	case "aws.ecs.list_services", "aws.ecs.list_tasks":
		raw, err := shared.AwsDirectIdentifier(req, "cluster_arn")
		if err != nil {
			return err
		}
		return verifyAWSResourceARN(raw, "ecs", region, account, req.Operation, "an ECS cluster ARN")
	default:
		return nil
	}
}

func verifyAWSOwnerAccount(owner *string, account, op, what string) error {
	if awsbase.ToString(owner) != account {
		return &provider.Error{
			Code:      "scope_not_allowed",
			Operation: op,
			Message:   fmt.Sprintf("EC2 returned %s outside the configured account", what),
		}
	}
	return nil
}

func verifyAWSResourceARN(rawARN, service, region, account, op, what string) error {
	parsed, err := arn.Parse(rawARN)
	if err != nil || parsed.Service != service || parsed.Region != region || parsed.AccountID != account {
		return &provider.Error{
			Code:      "scope_not_allowed",
			Operation: op,
			Message:   fmt.Sprintf("AWS returned %s outside the configured account or region", what),
		}
	}
	return nil
}

func (a *awsAdapter) fetchDirectInventory(ctx context.Context, cfg awsbase.Config, req provider.NativeRequest, region, account string, limit int32) (provider.Page, error) {
	page := provider.Page{Rows: []map[string]any{}, Requests: 1}
	var token *string
	if req.PageToken != "" {
		token = &req.PageToken
	}
	client := ec2.NewFromConfig(cfg)
	row := func(id, service, nativeType, domain, kind string) map[string]any {
		return shared.NewDeepDetailRow(a.Provider(), a.name, id, id, service, nativeType, domain, kind, region, account)
	}
	var err error
	switch req.Operation {
	case "aws.ec2.describe_instances":
		var out *ec2.DescribeInstancesOutput
		out, err = client.DescribeInstances(ctx, &ec2.DescribeInstancesInput{MaxResults: &limit, NextToken: token, Filters: []ec2types.Filter{{Name: awsbase.String("owner-id"), Values: []string{account}}}})
		if err == nil {
			page.NextToken = awsbase.ToString(out.NextToken)
			for _, res := range out.Reservations {
				if ownerErr := verifyAWSOwnerAccount(res.OwnerId, account, req.Operation, "an instance"); ownerErr != nil {
					return provider.Page{Requests: 1}, ownerErr
				}
				for _, v := range res.Instances {
					page.Rows = append(page.Rows, a.awsInstanceDetailRow(v, region, account))
				}
			}
		}
	case "aws.elasticache.describe_cache_clusters", "aws.elasticache.describe_replication_groups", "aws.ecs.list_clusters", "aws.ecs.list_services", "aws.ecs.list_tasks":
		return a.fetchAWSRawService(ctx, cfg, req, region, account, limit)
	case "aws.ec2.describe_volumes":
		var out *ec2.DescribeVolumesOutput
		out, err = client.DescribeVolumes(ctx, &ec2.DescribeVolumesInput{MaxResults: &limit, NextToken: token})
		if err == nil {
			page.NextToken = awsbase.ToString(out.NextToken)
			for _, v := range out.Volumes {
				r := row(awsbase.ToString(v.VolumeId), "ec2", "AWS::EC2::Volume", "compute", "disk")
				r["state"] = string(v.State)
				r["zone"] = awsbase.ToString(v.AvailabilityZone)
				r["attributes"] = map[string]any{"size_gb": awsbase.ToInt32(v.Size), "volume_type": string(v.VolumeType), "encrypted": awsbase.ToBool(v.Encrypted), "iops": awsbase.ToInt32(v.Iops)}
				page.Rows = append(page.Rows, r)
			}
		}
	case "aws.ec2.describe_vpcs":
		var out *ec2.DescribeVpcsOutput
		out, err = client.DescribeVpcs(ctx, &ec2.DescribeVpcsInput{MaxResults: &limit, NextToken: token, Filters: []ec2types.Filter{{Name: awsbase.String("owner-id"), Values: []string{account}}}})
		if err == nil {
			page.NextToken = awsbase.ToString(out.NextToken)
			for _, v := range out.Vpcs {
				if ownerErr := verifyAWSOwnerAccount(v.OwnerId, account, req.Operation, "a VPC"); ownerErr != nil {
					return provider.Page{Requests: 1}, ownerErr
				}
				r := row(awsbase.ToString(v.VpcId), "ec2", "AWS::EC2::VPC", "network", "vpc")
				r["state"] = string(v.State)
				r["attributes"] = map[string]any{"cidr_block": awsbase.ToString(v.CidrBlock), "is_default": awsbase.ToBool(v.IsDefault)}
				page.Rows = append(page.Rows, r)
			}
		}
	case "aws.ec2.describe_subnets":
		var out *ec2.DescribeSubnetsOutput
		out, err = client.DescribeSubnets(ctx, &ec2.DescribeSubnetsInput{MaxResults: &limit, NextToken: token, Filters: []ec2types.Filter{{Name: awsbase.String("owner-id"), Values: []string{account}}}})
		if err == nil {
			page.NextToken = awsbase.ToString(out.NextToken)
			for _, v := range out.Subnets {
				if ownerErr := verifyAWSOwnerAccount(v.OwnerId, account, req.Operation, "a subnet"); ownerErr != nil {
					return provider.Page{Requests: 1}, ownerErr
				}
				r := row(awsbase.ToString(v.SubnetId), "ec2", "AWS::EC2::Subnet", "network", "subnet")
				r["state"] = string(v.State)
				r["zone"] = awsbase.ToString(v.AvailabilityZone)
				r["attributes"] = map[string]any{"vpc_id": awsbase.ToString(v.VpcId), "cidr_block": awsbase.ToString(v.CidrBlock), "available_ip_count": awsbase.ToInt32(v.AvailableIpAddressCount)}
				page.Rows = append(page.Rows, r)
			}
		}
	case "aws.ec2.describe_security_groups":
		var out *ec2.DescribeSecurityGroupsOutput
		out, err = client.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{MaxResults: &limit, NextToken: token, Filters: []ec2types.Filter{{Name: awsbase.String("owner-id"), Values: []string{account}}}})
		if err == nil {
			page.NextToken = awsbase.ToString(out.NextToken)
			for _, v := range out.SecurityGroups {
				if ownerErr := verifyAWSOwnerAccount(v.OwnerId, account, req.Operation, "a security group"); ownerErr != nil {
					return provider.Page{Requests: 1}, ownerErr
				}
				r := row(awsbase.ToString(v.GroupId), "ec2", "AWS::EC2::SecurityGroup", "network", "security_group")
				r["name"] = awsbase.ToString(v.GroupName)
				r["attributes"] = map[string]any{"vpc_id": awsbase.ToString(v.VpcId)}
				page.Rows = append(page.Rows, r)
			}
		}
	case "aws.ec2.describe_route_tables":
		vpc := req.Params["vpc_id"].(string)
		out, err := client.DescribeRouteTables(ctx, &ec2.DescribeRouteTablesInput{MaxResults: &limit, NextToken: token, Filters: []ec2types.Filter{{Name: awsbase.String("vpc-id"), Values: []string{vpc}}, {Name: awsbase.String("owner-id"), Values: []string{account}}}})
		if err != nil {
			return page, awsReadError(ctx, req.Operation, "EC2 route tables", err)
		}
		page.NextToken = awsbase.ToString(out.NextToken)
		for _, table := range out.RouteTables {
			if awsbase.ToString(table.VpcId) != vpc || awsbase.ToString(table.OwnerId) != account {
				return provider.Page{Requests: 1}, shared.InvalidDatabaseResponse(req.Operation, "EC2 returned a route table outside the selected VPC and account")
			}
			r := row(awsbase.ToString(table.RouteTableId), "ec2", "AWS::EC2::RouteTable", "network", "route_table")
			associations := make([]map[string]any, 0, len(table.Associations))
			for _, association := range table.Associations {
				associations = append(associations, map[string]any{"subnet_id": awsbase.ToString(association.SubnetId), "gateway_id": awsbase.ToString(association.GatewayId), "main": shared.DatabaseField(association.Main)})
			}
			routes := make([]map[string]string, 0, len(table.Routes))
			for _, route := range table.Routes {
				routes = append(routes, map[string]string{"destination_cidr": awsbase.ToString(route.DestinationCidrBlock), "destination_ipv6_cidr": awsbase.ToString(route.DestinationIpv6CidrBlock), "destination_prefix_list_id": awsbase.ToString(route.DestinationPrefixListId), "gateway_id": awsbase.ToString(route.GatewayId), "nat_gateway_id": awsbase.ToString(route.NatGatewayId), "network_interface_id": awsbase.ToString(route.NetworkInterfaceId), "state": string(route.State), "origin": string(route.Origin)})
			}
			r["attributes"] = map[string]any{"vpc_id": vpc, "associations": associations, "routes": routes}
			page.Rows = append(page.Rows, r)
		}
	case "aws.ec2.describe_network_interfaces":
		vpc := req.Params["vpc_id"].(string)
		out, err := client.DescribeNetworkInterfaces(ctx, &ec2.DescribeNetworkInterfacesInput{MaxResults: &limit, NextToken: token, Filters: []ec2types.Filter{{Name: awsbase.String("vpc-id"), Values: []string{vpc}}, {Name: awsbase.String("owner-id"), Values: []string{account}}}})
		if err != nil {
			return page, awsReadError(ctx, req.Operation, "EC2 network interfaces", err)
		}
		page.NextToken = awsbase.ToString(out.NextToken)
		for _, nic := range out.NetworkInterfaces {
			if awsbase.ToString(nic.VpcId) != vpc || awsbase.ToString(nic.OwnerId) != account {
				return provider.Page{Requests: 1}, shared.InvalidDatabaseResponse(req.Operation, "EC2 returned an interface outside the selected VPC and account")
			}
			r := row(awsbase.ToString(nic.NetworkInterfaceId), "ec2", "AWS::EC2::NetworkInterface", "network", "network_interface")
			attrs := r["attributes"].(map[string]any)
			attrs["vpc_id"], attrs["subnet_id"], attrs["private_ip"] = vpc, awsbase.ToString(nic.SubnetId), awsbase.ToString(nic.PrivateIpAddress)
			if nic.Attachment != nil {
				attrs["instance_id"] = awsbase.ToString(nic.Attachment.InstanceId)
			}
			if nic.Association != nil {
				attrs["public_ip"], attrs["allocation_id"] = awsbase.ToString(nic.Association.PublicIp), awsbase.ToString(nic.Association.AllocationId)
			}
			groups := make([]string, 0, len(nic.Groups))
			for _, group := range nic.Groups {
				groups = append(groups, awsbase.ToString(group.GroupId))
			}
			shared.SetRelated(r, "security_group_ids", groups)
			page.Rows = append(page.Rows, r)
		}
	case "aws.ec2.describe_addresses":
		var out *ec2.DescribeAddressesOutput
		out, err = client.DescribeAddresses(ctx, &ec2.DescribeAddressesInput{})
		if err == nil {
			for _, v := range out.Addresses {
				id := awsbase.ToString(v.AllocationId)
				if id == "" {
					id = awsbase.ToString(v.PublicIp)
				}
				r := row(id, "ec2", "AWS::EC2::EIP", "network", "eip")
				r["attributes"] = map[string]any{"public_ip": awsbase.ToString(v.PublicIp), "private_ip": awsbase.ToString(v.PrivateIpAddress), "association_id": awsbase.ToString(v.AssociationId), "instance_id": awsbase.ToString(v.InstanceId), "network_interface_id": awsbase.ToString(v.NetworkInterfaceId)}
				page.Rows = append(page.Rows, r)
			}
		}
	case "aws.ec2.describe_nat_gateways":
		var out *ec2.DescribeNatGatewaysOutput
		out, err = client.DescribeNatGateways(ctx, &ec2.DescribeNatGatewaysInput{MaxResults: &limit, NextToken: token})
		if err == nil {
			page.NextToken = awsbase.ToString(out.NextToken)
			for _, v := range out.NatGateways {
				r := row(awsbase.ToString(v.NatGatewayId), "ec2", "AWS::EC2::NatGateway", "network", "nat_gateway")
				r["state"] = string(v.State)
				addresses := []map[string]any{}
				for _, ip := range v.NatGatewayAddresses {
					addresses = append(addresses, map[string]any{"allocation_id": awsbase.ToString(ip.AllocationId), "public_ip": awsbase.ToString(ip.PublicIp), "private_ip": awsbase.ToString(ip.PrivateIp)})
				}
				r["attributes"] = map[string]any{"vpc_id": awsbase.ToString(v.VpcId), "subnet_id": awsbase.ToString(v.SubnetId), "connectivity_type": string(v.ConnectivityType), "addresses": addresses}
				page.Rows = append(page.Rows, r)
			}
		}
	case "aws.rds.describe_db_instances":
		var out *rds.DescribeDBInstancesOutput
		out, err = rds.NewFromConfig(cfg).DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{MaxRecords: &limit, Marker: token})
		if err == nil {
			page.NextToken = awsbase.ToString(out.Marker)
			for _, v := range out.DBInstances {
				if v.DBInstanceArn != nil {
					if arnErr := verifyAWSResourceARN(*v.DBInstanceArn, "rds", region, account, req.Operation, "an RDS instance"); arnErr != nil {
						return provider.Page{Requests: 1}, arnErr
					}
				}
				page.Rows = append(page.Rows, a.awsRDSDetailRow(v, region, account))
			}
		}
	case "aws.eks.list_clusters":
		var out *eks.ListClustersOutput
		out, err = eks.NewFromConfig(cfg).ListClusters(ctx, &eks.ListClustersInput{MaxResults: &limit, NextToken: token})
		if err == nil {
			page.NextToken = awsbase.ToString(out.NextToken)
			for _, name := range out.Clusters {
				page.Rows = append(page.Rows, row(name, "eks", "AWS::EKS::Cluster", "kubernetes", "cluster"))
			}
		}
	case "aws.eks.list_nodegroups":
		cluster, e := shared.AwsDirectIdentifier(req, "cluster_name")
		if e != nil {
			return provider.Page{}, e
		}
		out, e := eks.NewFromConfig(cfg).ListNodegroups(ctx, &eks.ListNodegroupsInput{ClusterName: &cluster, MaxResults: &limit, NextToken: token})
		err = e
		if err == nil {
			page.NextToken = awsbase.ToString(out.NextToken)
			for _, name := range out.Nodegroups {
				r := row(name, "eks", "AWS::EKS::Nodegroup", "kubernetes", "nodegroup")
				r["attributes"] = map[string]any{"cluster_name": cluster}
				page.Rows = append(page.Rows, r)
			}
		}
	case "aws.eks.describe_nodegroup":
		cluster, e := shared.AwsDirectIdentifier(req, "cluster_name")
		if e != nil {
			return provider.Page{}, e
		}
		name, e := shared.AwsDirectIdentifier(req, "nodegroup_name")
		if e != nil {
			return provider.Page{}, e
		}
		out, e := eks.NewFromConfig(cfg).DescribeNodegroup(ctx, &eks.DescribeNodegroupInput{ClusterName: &cluster, NodegroupName: &name})
		err = e
		if err == nil && out.Nodegroup != nil {
			if out.Nodegroup.NodegroupArn != nil {
				if arnErr := verifyAWSResourceARN(*out.Nodegroup.NodegroupArn, "eks", region, account, req.Operation, "an EKS nodegroup"); arnErr != nil {
					return provider.Page{Requests: 1}, arnErr
				}
			}
			r := row(name, "eks", "AWS::EKS::Nodegroup", "kubernetes", "nodegroup")
			r["state"] = string(out.Nodegroup.Status)
			a := map[string]any{"cluster_name": cluster, "instance_types": out.Nodegroup.InstanceTypes, "capacity_type": string(out.Nodegroup.CapacityType)}
			if out.Nodegroup.ScalingConfig != nil {
				a["min_size"] = awsbase.ToInt32(out.Nodegroup.ScalingConfig.MinSize)
				a["max_size"] = awsbase.ToInt32(out.Nodegroup.ScalingConfig.MaxSize)
				a["desired_size"] = awsbase.ToInt32(out.Nodegroup.ScalingConfig.DesiredSize)
			}
			r["attributes"] = a
			page.Rows = append(page.Rows, r)
		}
	case "aws.elb.describe_load_balancers":
		var out *elasticloadbalancing.DescribeLoadBalancersOutput
		out, err = elasticloadbalancing.NewFromConfig(cfg).DescribeLoadBalancers(ctx, &elasticloadbalancing.DescribeLoadBalancersInput{PageSize: &limit, Marker: token})
		if err == nil {
			page.NextToken = awsbase.ToString(out.NextMarker)
			for _, v := range out.LoadBalancerDescriptions {
				r := row(awsbase.ToString(v.LoadBalancerName), "elasticloadbalancing", "AWS::ElasticLoadBalancing::LoadBalancer", "network", "load_balancer")
				r["attributes"] = map[string]any{"dns_name": awsbase.ToString(v.DNSName), "vpc_id": awsbase.ToString(v.VPCId), "scheme": awsbase.ToString(v.Scheme), "subnet_ids": v.Subnets, "security_group_ids": v.SecurityGroups}
				page.Rows = append(page.Rows, r)
			}
		}
	case "aws.elbv2.describe_load_balancers":
		var out *elasticloadbalancingv2.DescribeLoadBalancersOutput
		out, err = elasticloadbalancingv2.NewFromConfig(cfg).DescribeLoadBalancers(ctx, &elasticloadbalancingv2.DescribeLoadBalancersInput{PageSize: &limit, Marker: token})
		if err == nil {
			page.NextToken = awsbase.ToString(out.NextMarker)
			for _, v := range out.LoadBalancers {
				lbARN := awsbase.ToString(v.LoadBalancerArn)
				if arnErr := verifyAWSResourceARN(lbARN, "elasticloadbalancing", region, account, req.Operation, "a load balancer"); arnErr != nil {
					return provider.Page{Requests: 1}, arnErr
				}
				r := row(lbARN, "elasticloadbalancingv2", "AWS::ElasticLoadBalancingV2::LoadBalancer", "network", "load_balancer")
				r["name"] = awsbase.ToString(v.LoadBalancerName)
				if v.State != nil {
					r["state"] = string(v.State.Code)
				}
				r["attributes"] = map[string]any{"dns_name": awsbase.ToString(v.DNSName), "vpc_id": awsbase.ToString(v.VpcId), "scheme": string(v.Scheme), "type": string(v.Type), "security_group_ids": v.SecurityGroups}
				var subnets []string
				for _, zone := range v.AvailabilityZones {
					subnets = append(subnets, awsbase.ToString(zone.SubnetId))
				}
				shared.SetRelated(r, "subnet_ids", subnets)
				page.Rows = append(page.Rows, r)
			}
		}
	case "aws.elbv2.describe_listeners":
		lbARN, e := shared.AwsDirectIdentifier(req, "load_balancer_arn")
		if e != nil {
			return provider.Page{}, e
		}
		if arnErr := verifyAWSResourceARN(lbARN, "elasticloadbalancing", region, account, req.Operation, "a load balancer ARN"); arnErr != nil {
			return provider.Page{}, arnErr
		}
		var out *elasticloadbalancingv2.DescribeListenersOutput
		out, err = elasticloadbalancingv2.NewFromConfig(cfg).DescribeListeners(ctx, &elasticloadbalancingv2.DescribeListenersInput{LoadBalancerArn: &lbARN, PageSize: &limit, Marker: token})
		if err == nil {
			page.NextToken = awsbase.ToString(out.NextMarker)
			for _, v := range out.Listeners {
				id := awsbase.ToString(v.ListenerArn)
				if id != "" {
					if arnErr := verifyAWSResourceARN(id, "elasticloadbalancing", region, account, req.Operation, "a listener"); arnErr != nil {
						return provider.Page{Requests: 1}, arnErr
					}
				}
				r := row(id, "elasticloadbalancingv2", "AWS::ElasticLoadBalancingV2::Listener", "network", "listener")
				r["state"] = string(v.Protocol)
				r["attributes"] = map[string]any{"load_balancer_arn": lbARN, "port": awsbase.ToInt32(v.Port), "protocol": string(v.Protocol), "default_action_count": len(v.DefaultActions)}
				page.Rows = append(page.Rows, r)
			}
		}
	case "aws.elbv2.describe_target_groups":
		var out *elasticloadbalancingv2.DescribeTargetGroupsOutput
		out, err = elasticloadbalancingv2.NewFromConfig(cfg).DescribeTargetGroups(ctx, &elasticloadbalancingv2.DescribeTargetGroupsInput{PageSize: &limit, Marker: token})
		if err == nil {
			page.NextToken = awsbase.ToString(out.NextMarker)
			for _, v := range out.TargetGroups {
				id := awsbase.ToString(v.TargetGroupArn)
				if arnErr := verifyAWSResourceARN(id, "elasticloadbalancing", region, account, req.Operation, "a target group"); arnErr != nil {
					return provider.Page{Requests: 1}, arnErr
				}
				r := row(id, "elasticloadbalancingv2", "AWS::ElasticLoadBalancingV2::TargetGroup", "network", "target_group")
				r["name"] = awsbase.ToString(v.TargetGroupName)
				r["attributes"] = map[string]any{"protocol": string(v.Protocol), "port": awsbase.ToInt32(v.Port), "target_type": string(v.TargetType), "vpc_id": awsbase.ToString(v.VpcId), "health_check_enabled": awsbase.ToBool(v.HealthCheckEnabled), "health_check_protocol": string(v.HealthCheckProtocol)}
				page.Rows = append(page.Rows, r)
			}
		}
	case "aws.elbv2.describe_target_health":
		tgARN, e := shared.AwsDirectIdentifier(req, "target_group_arn")
		if e != nil {
			return provider.Page{}, e
		}
		if arnErr := verifyAWSResourceARN(tgARN, "elasticloadbalancing", region, account, req.Operation, "a target group ARN"); arnErr != nil {
			return provider.Page{}, arnErr
		}
		var out *elasticloadbalancingv2.DescribeTargetHealthOutput
		out, err = elasticloadbalancingv2.NewFromConfig(cfg).DescribeTargetHealth(ctx, &elasticloadbalancingv2.DescribeTargetHealthInput{TargetGroupArn: &tgARN})
		if err == nil {
			for index, v := range out.TargetHealthDescriptions {
				// IDs may be private IP addresses. Keep the stable ordinal scoped to the target group instead.
				id := fmt.Sprintf("%s#%d", tgARN, index)
				r := row(id, "elasticloadbalancingv2", "AWS::ElasticLoadBalancingV2::TargetHealth", "network", "target_health")
				state, reason := "", ""
				if v.TargetHealth != nil {
					state, reason = string(v.TargetHealth.State), string(v.TargetHealth.Reason)
				}
				r["state"] = state
				r["attributes"] = map[string]any{"target_group_arn": tgARN, "health_reason": reason}
				page.Rows = append(page.Rows, r)
			}
		}
	case "aws.s3.list_buckets":
		var out *s3.ListBucketsOutput
		out, err = s3.NewFromConfig(cfg).ListBuckets(ctx, &s3.ListBucketsInput{MaxBuckets: &limit, ContinuationToken: token, BucketRegion: &region})
		if err == nil {
			page.NextToken = awsbase.ToString(out.ContinuationToken)
			for _, v := range out.Buckets {
				if v.BucketRegion != nil && awsbase.ToString(v.BucketRegion) != region {
					return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: req.Operation, Message: "S3 returned a bucket outside the requested region"}
				}
				r := row(awsbase.ToString(v.Name), "s3", "AWS::S3::Bucket", "storage", "bucket")
				if v.CreationDate != nil {
					r["created_at"] = v.CreationDate.UTC().Format("2006-01-02T15:04:05Z")
				}
				page.Rows = append(page.Rows, r)
			}
		}
	case "aws.s3.get_bucket_configuration":
		bucket, e := shared.AwsDirectIdentifier(req, "bucket_name")
		if e != nil {
			return provider.Page{}, e
		}
		s3client := s3.NewFromConfig(cfg)
		calls := 0
		calls++
		location, e := s3client.GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: &bucket, ExpectedBucketOwner: &account})
		if e != nil {
			page.Requests = calls
			return page, shared.AttributeInstanceDetailError(classifyAWSError(e), req.Operation)
		}
		bucketRegion := "us-east-1"
		if location != nil && location.LocationConstraint != "" {
			bucketRegion = string(location.LocationConstraint)
			if bucketRegion == "EU" {
				bucketRegion = "eu-west-1"
			}
		}
		if bucketRegion != region {
			page.Requests = calls
			return page, &provider.Error{Code: "scope_not_allowed", Operation: req.Operation, Message: "bucket region does not match the requested region"}
		}
		calls++
		versioning, e := s3client.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: &bucket, ExpectedBucketOwner: &account})
		if e != nil {
			page.Requests = calls
			return page, shared.AttributeInstanceDetailError(classifyAWSError(e), req.Operation)
		}
		calls++
		block, e := s3client.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: &bucket, ExpectedBucketOwner: &account})
		if e != nil && !awsS3OptionalConfigurationError(e, "NoSuchPublicAccessBlockConfiguration") {
			page.Requests = calls
			return page, shared.AttributeInstanceDetailError(classifyAWSError(e), req.Operation)
		}
		calls++
		lifecycle, e := s3client.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{Bucket: &bucket, ExpectedBucketOwner: &account})
		if e != nil && !awsS3OptionalConfigurationError(e, "NoSuchLifecycleConfiguration") {
			page.Requests = calls
			return page, shared.AttributeInstanceDetailError(classifyAWSError(e), req.Operation)
		}
		calls++
		acl, e := s3client.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: &bucket, ExpectedBucketOwner: &account})
		if e != nil {
			page.Requests = calls
			return page, shared.AttributeInstanceDetailError(classifyAWSError(e), req.Operation)
		}
		page.Requests = calls
		publicACL := false
		for _, grant := range acl.Grants {
			if grant.Grantee != nil && (strings.Contains(awsbase.ToString(grant.Grantee.URI), "AllUsers") || strings.Contains(awsbase.ToString(grant.Grantee.URI), "AuthenticatedUsers")) {
				publicACL = true
			}
		}
		attributes := map[string]any{"public_acl": publicACL, "lifecycle_rule_count": 0, "region": bucketRegion}
		if versioning != nil {
			attributes["versioning"] = string(versioning.Status)
			attributes["mfa_delete"] = string(versioning.MFADelete)
		}
		if lifecycle != nil {
			attributes["lifecycle_rule_count"] = len(lifecycle.Rules)
		}
		if block != nil && block.PublicAccessBlockConfiguration != nil {
			b := block.PublicAccessBlockConfiguration
			attributes["block_public_acls"] = awsbase.ToBool(b.BlockPublicAcls)
			attributes["ignore_public_acls"] = awsbase.ToBool(b.IgnorePublicAcls)
			attributes["block_public_policy"] = awsbase.ToBool(b.BlockPublicPolicy)
			attributes["restrict_public_buckets"] = awsbase.ToBool(b.RestrictPublicBuckets)
		}
		r := row(bucket, "s3", "AWS::S3::Bucket", "storage", "bucket")
		r["attributes"] = attributes
		page.Rows = append(page.Rows, r)
	default:
		return provider.Page{}, &provider.Error{Code: "operation_not_allowed", Operation: req.Operation, Message: "operation is not registered"}
	}
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(classifyAWSError(err), req.Operation)
	}
	page.Scanned = len(page.Rows)
	return page, nil
}

func awsS3OptionalConfigurationError(err error, code string) bool {
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode() == code
}
