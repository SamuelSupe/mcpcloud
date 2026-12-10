package aws

import (
	"context"
	"errors"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func (a *awsAdapter) allowsNetworkRules() bool {
	services := a.profile.Services
	return len(services) == 0 || shared.StringIn(services, "*") || shared.StringIn(services, "network") || shared.StringIn(services, "ec2")
}

func (a *awsAdapter) readSecurityGroupRules(ctx context.Context, requestedRegion, cursor string, limit, requestBudget int) (provider.Page, error) {
	op := provider.AWSSecurityGroupRulesOperation
	if !a.allowsNetworkRules() {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "profile services must allow the network domain or ec2 service"}
	}
	if limit < 5 || limit > 1000 {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op, Message: "page size must be between 5 and 1000"}
	}
	region, err := shared.ExactDetailRegion(requestedRegion, a.profile.Regions, op)
	if err != nil {
		return provider.Page{}, err
	}
	account, err := shared.SingleDetailAccount(a.profile, op)
	if err != nil {
		return provider.Page{}, err
	}
	if requestBudget == 1 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op, Message: "verifying the AWS caller and reading one page requires two provider requests"}
	}
	scope := shared.NetworkRuleCursor{Profile: a.name, Scope: account, Region: region, Operation: op}
	token, err := scope.Decode(cursor)
	if err != nil {
		return provider.Page{}, err
	}
	cfg, err := a.sdkConfig(ctx, region, op)
	if err != nil {
		return provider.Page{}, err
	}
	// The owner of an empty EC2 page cannot establish which account was scanned.
	_, stsReqs, err := a.verifyCallerAccount(ctx, cfg, account, op)
	page := provider.Page{Requests: stsReqs}
	if err != nil {
		return page, err
	}
	input := &ec2.DescribeSecurityGroupRulesInput{MaxResults: awsbase.Int32(int32(limit))}
	if token != "" {
		input.NextToken = &token
	}
	page.Requests++
	result, err := ec2.NewFromConfig(cfg).DescribeSecurityGroupRules(ctx, input)
	if err != nil {
		return page, awsSecurityGroupRuleError(err)
	}
	rows := make([]map[string]any, 0, len(result.SecurityGroupRules))
	for _, rule := range result.SecurityGroupRules {
		if owner := awsbase.ToString(rule.GroupOwnerId); owner != "" && owner != account {
			return page, &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "AWS returned a security group rule outside the configured account"}
		}
		if awsbase.ToString(rule.SecurityGroupRuleId) == "" || awsbase.ToString(rule.GroupId) == "" || rule.IsEgress == nil || awsbase.ToString(rule.IpProtocol) == "" {
			return page, &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "AWS returned a security group rule with missing identity, direction, or protocol"}
		}
		rows = append(rows, a.securityGroupRuleRow(rule, region, account))
	}
	page.Rows, page.Scanned = rows, len(rows)
	page.NextToken = scope.Encode(awsbase.ToString(result.NextToken))
	return page, nil
}

func (a *awsAdapter) securityGroupRuleRow(rule types.SecurityGroupRule, region, account string) map[string]any {
	id := awsbase.ToString(rule.SecurityGroupRuleId)
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, id, "ec2", "AWS::EC2::SecurityGroupRule", "network", "network_rule", region, account)
	direction := "ingress"
	if awsbase.ToBool(rule.IsEgress) {
		direction = "egress"
	}
	protocol := shared.NormalizeNetworkProtocol(awsbase.ToString(rule.IpProtocol))
	attrs := row["attributes"].(map[string]any)
	attrs["rule_id"] = id
	attrs["group_id"] = awsbase.ToString(rule.GroupId)
	attrs["direction"], attrs["action"], attrs["enabled"], attrs["protocol"] = direction, "allow", true, protocol
	switch protocol {
	case "all":
		attrs["port_from"], attrs["port_to"] = int32(0), int32(65535)
	case "tcp", "udp":
		if rule.FromPort != nil && rule.ToPort != nil {
			attrs["port_from"], attrs["port_to"] = *rule.FromPort, *rule.ToPort
		}
	case "icmp", "icmpv6":
		if rule.FromPort != nil && rule.ToPort != nil {
			attrs["icmp_type"], attrs["icmp_code"] = *rule.FromPort, *rule.ToPort
		}
	}
	if cidr := awsbase.ToString(rule.CidrIpv4); cidr != "" {
		attrs["peer_cidr"] = cidr
	} else if cidr := awsbase.ToString(rule.CidrIpv6); cidr != "" {
		attrs["peer_cidr"] = cidr
	}
	if direction == "ingress" {
		cidr, _ := attrs["peer_cidr"].(string)
		attrs["any_source_address"] = shared.AnyNetworkAddress([]string{cidr})
	}
	if rule.ReferencedGroupInfo != nil {
		attrs["peer_group_id"] = awsbase.ToString(rule.ReferencedGroupInfo.GroupId)
		if owner := awsbase.ToString(rule.ReferencedGroupInfo.UserId); owner != "" {
			attrs["peer_account_id"] = owner
		}
	}
	if prefixList := awsbase.ToString(rule.PrefixListId); prefixList != "" {
		attrs["peer_prefix_list_id"] = prefixList
	}
	return row
}

func awsSecurityGroupRuleError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	op := provider.AWSSecurityGroupRulesOperation
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "UnauthorizedOperation", "AccessDenied", "AccessDeniedException":
			return &provider.Error{Code: "permission_denied", Operation: op, Message: "AWS denied the security group rule read or caller identity verification"}
		case "InvalidNextToken":
			return &provider.Error{Code: "invalid_cursor", Operation: op, Message: "AWS rejected the security group rule cursor"}
		case "RequestLimitExceeded", "Throttling", "ThrottlingException", "ServiceUnavailable":
			return &provider.Error{Code: "aws_api_error", Operation: op, Message: "AWS could not serve the security group rule request", Retryable: true}
		}
	}
	return shared.AttributeInstanceDetailError(classifyAWSError(err), op)
}
