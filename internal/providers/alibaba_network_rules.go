package providers

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	alierrors "github.com/aliyun/alibaba-cloud-sdk-go/sdk/errors"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/responses"
	aliecs "github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
	alists "github.com/aliyun/alibaba-cloud-sdk-go/services/sts"

	"mcpcloud/internal/provider"
)

type alibabaGroupRuleClient struct {
	target groupRuleTarget
	client *aliecs.Client
}

func (a *alibabaAdapter) openGroupRules(ctx context.Context, t groupRuleTarget) (groupRuleClient, error) {
	var client *aliecs.Client
	var err error
	if a.profile.Credential.Source == "env" {
		access := envValue(a.profile, "ALIBABA_CLOUD_ACCESS_KEY_ID", "ALIBABA_CLOUD_ACCESS_KEY_ID")
		secret := envValue(a.profile, "ALIBABA_CLOUD_ACCESS_KEY_SECRET", "ALIBABA_CLOUD_ACCESS_KEY_SECRET")
		token := envValue(a.profile, "ALIBABA_CLOUD_SECURITY_TOKEN", "ALIBABA_CLOUD_SECURITY_TOKEN")
		if access == "" || secret == "" {
			return nil, &provider.Error{Code: "missing_credentials", Operation: t.op, Message: "Alibaba Cloud credential environment variables are not set"}
		}
		if token == "" {
			client, err = aliecs.NewClientWithAccessKey(t.region, access, secret)
		} else {
			client, err = aliecs.NewClientWithStsToken(t.region, access, secret, token)
		}
	} else {
		client, err = aliecs.NewClientWithProvider(t.region)
	}
	if err != nil {
		return nil, &provider.Error{Code: "authentication_error", Operation: t.op, Message: "could not initialize Alibaba Cloud credentials"}
	}
	client.SetTransport(setupContextTransport{ctx, http.DefaultTransport})
	return alibabaGroupRuleClient{t, client}, nil
}

func (a alibabaGroupRuleClient) identity(ctx context.Context) (string, error) {
	req := alists.CreateGetCallerIdentityRequest()
	req.Scheme, req.Domain = "https", "sts.cn-hangzhou.aliyuncs.com"
	setAlibabaTimeout(ctx, req.RpcRequest)
	resp := alists.CreateGetCallerIdentityResponse()
	if err := a.client.DoAction(req, resp); err != nil {
		return "", a.apiError(ctx, err)
	}
	return resp.AccountId, ctx.Err()
}

func (a alibabaGroupRuleClient) groups(ctx context.Context, token string) ([]string, string, error) {
	req := aliecs.CreateDescribeSecurityGroupsRequest()
	req.Scheme, req.RegionId, req.NextToken = "https", a.target.region, token
	req.MaxResults = requests.NewInteger(securityGroupBatch)
	setAlibabaTimeout(ctx, req.RpcRequest)
	resp, err := a.client.DescribeSecurityGroups(req)
	if err != nil {
		return nil, "", a.apiError(ctx, err)
	}
	if resp.RegionId != a.target.region || resp.SecurityGroups.SecurityGroup == nil {
		return nil, "", a.target.invalidResponse("Alibaba ECS omitted the regional security group list")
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

func (a alibabaGroupRuleClient) rules(ctx context.Context, group, token string, limit int) (provider.Page, error) {
	req := aliecs.CreateDescribeSecurityGroupAttributeRequest()
	req.Scheme, req.RegionId, req.SecurityGroupId, req.NextToken = "https", a.target.region, group, token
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
	if resp.SecurityGroupId != group || resp.RegionId != a.target.region {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: a.target.op, Message: "Alibaba ECS returned a different group or region"}
	}
	if resp.Permissions.Permission == nil {
		return provider.Page{}, a.target.invalidResponse("Alibaba ECS omitted the group permission list")
	}
	page := provider.Page{NextToken: resp.NextToken, Scanned: len(resp.Permissions.Permission)}
	for _, rule := range resp.Permissions.Permission {
		attrs := alibabaRuleAttributes(rule)
		if attrs == nil {
			page.Incomplete = a.target.missingFields(group)
			continue
		}
		page.Rows = append(page.Rows, a.target.ruleRow(group, rule.SecurityGroupRuleId, "ALIYUN::ECS::SecurityGroupRule", attrs))
	}
	return page, nil
}

func alibabaRuleAttributes(rule alibabaGroupPermission) map[string]any {
	direction, action := strings.ToLower(rule.Direction), strings.ToLower(rule.Policy)
	protocol := normalizeNetworkProtocol(rule.IpProtocol)
	priority, err := strconv.Atoi(rule.Priority)
	if (direction != "ingress" && direction != "egress") || (action != "accept" && action != "drop") || protocol == "" || err != nil {
		return nil
	}
	action = ruleAction(action)
	attrs := map[string]any{"direction": direction, "action": action, "protocol": protocol, "priority": priority}
	ipv4, ipv6, group, account, prefix := rule.SourceCidrIp, rule.Ipv6SourceCidrIp, rule.SourceGroupId, rule.SourceGroupOwnerAccount, rule.SourcePrefixListId
	local4, local6, localGroup, localPrefix := rule.DestCidrIp, rule.Ipv6DestCidrIp, rule.DestGroupId, rule.DestPrefixListId
	if direction == "egress" {
		ipv4, ipv6, group, account, prefix = rule.DestCidrIp, rule.Ipv6DestCidrIp, rule.DestGroupId, rule.DestGroupOwnerAccount, rule.DestPrefixListId
		local4, local6, localGroup, localPrefix = rule.SourceCidrIp, rule.Ipv6SourceCidrIp, rule.SourceGroupId, rule.SourcePrefixListId
	}
	if !securityGroupPeer(attrs, ipv4, ipv6) {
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
	if cidrs, ok := networkCIDRs(local4, local6); !ok {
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
			from, to, ok := networkPortSpan(span)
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
		return groupRuleError(a.target.op, upstream.ErrorCode())
	}
	return groupRuleTransportError(a.target.op, err)
}
