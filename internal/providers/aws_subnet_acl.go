package providers

import (
	"context"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

func awsSubnetACLOperation() provider.Operation {
	op := operation(provider.AWSSubnetACLOperation, model.ProviderAWS, "ec2", "Read the associated network ACL and ordered ingress and egress rules for one subnet", detailParameters("subnet_id"))
	op.RequestsPerRead = 2
	return operationEvidence(op, "ec2:DescribeNetworkAcls", "attributes.vpc_id attributes.subnet_id attributes.related.network_acl_ids attributes.posture.network_acl_rules attributes.evidence")
}

func (a *awsAdapter) readSubnetACL(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := awsSubnetACLOperation()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, deepParameterError(op.Name, err)
	}
	id, err := nativeLiteral(req.Params, "subnet_id")
	if err != nil || !strings.HasPrefix(id, "subnet-") || !cloudRegionPattern.MatchString(id) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact subnet ID"}
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "subnet ACL evidence returns one row"}
	}
	if req.RequestBudget > 0 && req.RequestBudget < op.RequestsPerRead {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "subnet ACL evidence requires account verification and one product request"}
	}
	if !networkServiceAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow network or ec2"}
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	account, err := singleDetailAccount(a.profile, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	cfg, err := a.sdkConfig(ctx, region, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	if err := verifyAWSCallerAccount(ctx, cfg, account, op.Name); err != nil {
		return page, err
	}
	page.Requests++
	out, err := ec2.NewFromConfig(cfg).DescribeNetworkAcls(ctx, &ec2.DescribeNetworkAclsInput{Filters: []types.Filter{
		{Name: awsbase.String("association.subnet-id"), Values: []string{id}},
	}})
	if err != nil {
		return page, awsReadError(ctx, op.Name, "EC2 subnet network ACL", err)
	}
	if len(out.NetworkAcls) == 0 && awsbase.ToString(out.NextToken) == "" {
		return page, deepNotFound(op.Name, "subnet network ACL")
	}
	if len(out.NetworkAcls) != 1 || awsbase.ToString(out.NextToken) != "" {
		return page, invalidDatabaseResponse(op.Name, "EC2 did not return one exact subnet ACL")
	}
	acl := out.NetworkAcls[0]
	aclID, vpcID := awsbase.ToString(acl.NetworkAclId), awsbase.ToString(acl.VpcId)
	bound := false
	for _, link := range acl.Associations {
		bound = bound || awsbase.ToString(link.SubnetId) == id && awsbase.ToString(link.NetworkAclId) == aclID
	}
	if !bound || aclID == "" || vpcID == "" || awsbase.ToString(acl.OwnerId) != account {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "EC2 did not confirm the subnet ACL association and owner"}
	}
	row := newDeepDetailRow(a.Provider(), a.name, id, id, "ec2", "AWS::EC2::Subnet", "network", "subnet", region, account)
	attrs := row["attributes"].(map[string]any)
	attrs["subnet_id"], attrs["vpc_id"] = id, vpcID
	setRelated(row, "network_acl_ids", []string{aclID})
	page.Rows, page.Scanned = []map[string]any{row}, 1
	rules := make([]map[string]any, 0, len(acl.Entries))
	for _, entry := range acl.Entries {
		rule := subnetACLRule(entry)
		if rule == nil {
			page.Incomplete = invalidDatabaseResponse(op.Name, "EC2 returned an incomplete network ACL rule")
			page.Incomplete.ResourceID = id
			return page, nil
		}
		rules = append(rules, rule)
	}
	if len(rules) == 0 {
		page.Incomplete = invalidDatabaseResponse(op.Name, "EC2 did not return network ACL rules")
		page.Incomplete.ResourceID = id
		return page, nil
	}
	sort.SliceStable(rules, func(i, j int) bool {
		left, right := rules[i], rules[j]
		if left["direction"] != right["direction"] {
			return left["direction"] == "ingress"
		}
		return left["priority"].(int32) < right["priority"].(int32)
	})
	setPosture(row, "network_acl_rules", rules)
	return page, nil
}

func subnetACLRule(entry types.NetworkAclEntry) map[string]any {
	protocol, err := strconv.Atoi(awsbase.ToString(entry.Protocol))
	v4, v6 := awsbase.ToString(entry.CidrBlock), awsbase.ToString(entry.Ipv6CidrBlock)
	if err != nil || protocol < -1 || protocol > 255 || entry.Egress == nil || entry.RuleNumber == nil || (v4 == "") == (v6 == "") ||
		(entry.RuleAction != types.RuleActionAllow && entry.RuleAction != types.RuleActionDeny) {
		return nil
	}
	scope := v4
	if scope == "" {
		scope = v6
	}
	cidr, err := netip.ParsePrefix(scope)
	if err != nil || cidr.Addr().Is4() != (v4 != "") {
		return nil
	}
	direction := "ingress"
	if *entry.Egress {
		direction = "egress"
	}
	rule := map[string]any{"direction": direction, "priority": *entry.RuleNumber, "action": string(entry.RuleAction), "protocol_number": protocol, "cidr": cidr.Masked().String()}
	if ports := entry.PortRange; ports != nil && ports.From != nil && ports.To != nil {
		rule["port_from"], rule["port_to"] = *ports.From, *ports.To
	} else if protocol == 6 || protocol == 17 {
		return nil
	}
	if icmp := entry.IcmpTypeCode; icmp != nil && icmp.Type != nil && icmp.Code != nil {
		rule["icmp_type"], rule["icmp_code"] = *icmp.Type, *icmp.Code
	}
	return rule
}
