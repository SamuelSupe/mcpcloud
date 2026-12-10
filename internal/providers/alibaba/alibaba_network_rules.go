package alibaba

import (
	"context"
	"errors"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	alierrors "github.com/aliyun/alibaba-cloud-sdk-go/sdk/errors"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/responses"
	aliecs "github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
	alists "github.com/aliyun/alibaba-cloud-sdk-go/services/sts"
	"strconv"
	"strings"
)

type alibabaGroupRuleClient struct {
	target shared.GroupRuleTarget
	client *aliecs.Client
}

func (a *alibabaAdapter) openGroupRules(ctx context.Context, t shared.GroupRuleTarget) (shared.GroupRuleClient, error) {
	cred, err := alibabaSDKCredential(a.profile, t.Op)
	if err != nil {
		return nil, err
	}
	client, err := aliecs.NewClientWithOptions(t.Region, alibabaSDKConfig(), cred)
	if err != nil {
		return nil, &provider.Error{Code: "authentication_error", Operation: t.Op, Message: "could not initialize Alibaba Cloud credentials"}
	}
	client.SetTransport(alibabaSafeTransport(ctx))
	return alibabaGroupRuleClient{t, client}, nil
}

func (a alibabaGroupRuleClient) Identity(ctx context.Context) (string, error) {
	req := alists.CreateGetCallerIdentityRequest()
	req.Scheme, req.Domain = "https", "sts.cn-hangzhou.aliyuncs.com"
	setAlibabaTimeout(ctx, req.RpcRequest)
	resp := alists.CreateGetCallerIdentityResponse()
	if err := a.client.DoAction(req, resp); err != nil {
		return "", a.apiError(ctx, err)
	}
	return resp.AccountId, ctx.Err()
}

func (a alibabaGroupRuleClient) Groups(ctx context.Context, token string) ([]string, string, error) {
	req := aliecs.CreateDescribeSecurityGroupsRequest()
	req.Scheme, req.RegionId, req.NextToken = "https", a.target.Region, token
	req.MaxResults = requests.NewInteger(shared.SecurityGroupBatch)
	setAlibabaTimeout(ctx, req.RpcRequest)
	resp, err := a.client.DescribeSecurityGroups(req)
	if err != nil {
		return nil, "", a.apiError(ctx, err)
	}
	if resp.RegionId != a.target.Region || resp.SecurityGroups.SecurityGroup == nil {
		return nil, "", a.target.InvalidResponse("Alibaba ECS omitted the regional security group list")
	}
	ids := make([]string, 0, len(resp.SecurityGroups.SecurityGroup))
	for _, group := range resp.SecurityGroups.SecurityGroup {
		ids = append(ids, group.SecurityGroupId)
	}
	return ids, resp.NextToken, ctx.Err()
}

type alibabaGroupPermission struct {
	aliecs.Permission
	PortRangeListID string `json:"PortRangeListId"`
}

func (a alibabaGroupRuleClient) Rules(ctx context.Context, group, token string, limit int) (provider.Page, error) {
	req := aliecs.CreateDescribeSecurityGroupAttributeRequest()
	req.Scheme, req.RegionId, req.SecurityGroupId, req.NextToken = "https", a.target.Region, group, token
	req.Direction = "all"
	if limit <= 0 {
		limit = 100
	}
	req.MaxResults = requests.NewInteger(max(10, min(limit, 1000)))
	setAlibabaTimeout(ctx, req.RpcRequest)
	resp := struct {
		*responses.BaseResponse
		RegionId, SecurityGroupId, NextToken string
		Permissions                          struct{ Permission []alibabaGroupPermission }
	}{BaseResponse: &responses.BaseResponse{}}
	if err := a.client.DoAction(req, &resp); err != nil {
		return provider.Page{}, a.apiError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return provider.Page{}, err
	}
	if resp.SecurityGroupId != group || resp.RegionId != a.target.Region {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: a.target.Op, Message: "Alibaba ECS returned a different group or region"}
	}
	if resp.Permissions.Permission == nil {
		return provider.Page{}, a.target.InvalidResponse("Alibaba ECS omitted the group permission list")
	}
	page := provider.Page{NextToken: resp.NextToken, Scanned: len(resp.Permissions.Permission)}
	for _, rule := range resp.Permissions.Permission {
		attrs := alibabaRuleAttributes(rule)
		if attrs == nil {
			page.Incomplete = a.target.MissingFields(group)
			continue
		}
		page.Rows = append(page.Rows, a.target.RuleRow(group, rule.SecurityGroupRuleId, "ALIYUN::ECS::SecurityGroupRule", attrs))
	}
	return page, nil
}

func alibabaRuleAttributes(rule alibabaGroupPermission) map[string]any {
	direction, action := strings.ToLower(rule.Direction), strings.ToLower(rule.Policy)
	protocol := shared.NormalizeNetworkProtocol(rule.IpProtocol)
	priority, err := strconv.Atoi(rule.Priority)
	if (direction != "ingress" && direction != "egress") || (action != "accept" && action != "drop") || protocol == "" || err != nil {
		return nil
	}
	action = shared.RuleAction(action)
	attrs := map[string]any{"direction": direction, "action": action, "protocol": protocol, "priority": priority}
	ipv4, ipv6, group, account, prefix := rule.SourceCidrIp, rule.Ipv6SourceCidrIp, rule.SourceGroupId, rule.SourceGroupOwnerAccount, rule.SourcePrefixListId
	local4, local6, localGroup, localPrefix := rule.DestCidrIp, rule.Ipv6DestCidrIp, rule.DestGroupId, rule.DestPrefixListId
	if direction == "egress" {
		ipv4, ipv6, group, account, prefix = rule.DestCidrIp, rule.Ipv6DestCidrIp, rule.DestGroupId, rule.DestGroupOwnerAccount, rule.DestPrefixListId
		local4, local6, localGroup, localPrefix = rule.SourceCidrIp, rule.Ipv6SourceCidrIp, rule.SourceGroupId, rule.SourcePrefixListId
	}
	if !shared.SecurityGroupPeer(attrs, ipv4, ipv6) {
		return nil
	}
	if group != "" {
		attrs["peer_group_id"] = group
	}
	if account != "" {
		attrs["peer_account_id"] = account
	}
	if prefix != "" {
		attrs["peer_prefix_list_id"] = prefix
	}
	if attrs["peer_cidrs"] == nil && group == "" && prefix == "" {
		return nil
	}
	if cidrs, ok := shared.NetworkCIDRs(local4, local6); !ok {
		return nil
	} else if len(cidrs) > 0 {
		attrs["local_cidrs"] = cidrs
	}
	if localGroup != "" {
		attrs["local_group_id"] = localGroup
	}
	if localPrefix != "" {
		attrs["local_prefix_list_id"] = localPrefix
	}
	if rule.SourcePortRange != "" {
		attrs["source_port_range"] = rule.SourcePortRange
	}
	if rule.PortRangeListID != "" {
		attrs["port_list_id"] = rule.PortRangeListID
	}
	if protocol == "tcp" || protocol == "udp" || protocol == "all" {
		span := strings.Replace(rule.PortRange, "/", "-", 1)
		if rule.PortRange == "-1/-1" || protocol == "all" && span == "" && rule.PortRangeListID == "" {
			span = "*"
		}
		if span != "" || rule.PortRangeListID == "" {
			from, to, ok := shared.NetworkPortSpan(span)
			if !ok {
				return nil
			}
			attrs["port_from"], attrs["port_to"] = from, to
		}
	}
	return attrs
}

func (a alibabaGroupRuleClient) apiError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var upstream alierrors.Error
	if errors.As(err, &upstream) {
		return shared.GroupRuleError(a.target.Op, upstream.ErrorCode())
	}
	return shared.GroupRuleTransportError(a.target.Op, err)
}
