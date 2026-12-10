package volcengine

import (
	"context"
	"errors"
	"github.com/volcengine/volcengine-go-sdk/service/sts"
	"github.com/volcengine/volcengine-go-sdk/service/vpc"
	volc "github.com/volcengine/volcengine-go-sdk/volcengine"
	"github.com/volcengine/volcengine-go-sdk/volcengine/response"
	"github.com/volcengine/volcengine-go-sdk/volcengine/volcengineerr"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strconv"
	"strings"
)

type volcengineGroupRuleClient struct {
	target shared.GroupRuleTarget
	sts    *sts.STS
	vpc    *vpc.VPC
}

func (a *volcengineAdapter) openGroupRules(ctx context.Context, t shared.GroupRuleTarget) (shared.GroupRuleClient, error) {
	sess, err := a.session(t.Region, t.Op)
	if err != nil {
		return nil, err
	}
	return volcengineGroupRuleClient{t, sts.New(sess), vpc.New(sess)}, nil
}

func (a volcengineGroupRuleClient) Identity(ctx context.Context) (string, error) {
	out, err := a.sts.GetCallerIdentityWithContext(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", a.apiError(ctx, err)
	}
	if out.AccountId == nil || *out.AccountId <= 0 {
		return "", a.target.InvalidResponse("Volcengine STS omitted the caller account")
	}
	return strconv.FormatInt(*out.AccountId, 10), nil
}

func (a volcengineGroupRuleClient) Groups(ctx context.Context, token string) ([]string, string, error) {
	input := &vpc.DescribeSecurityGroupsInput{MaxResults: volc.Int64(shared.SecurityGroupBatch)}
	if token != "" {
		input.NextToken = &token
	}
	out, err := a.vpc.DescribeSecurityGroupsWithContext(ctx, input)
	if err != nil {
		return nil, "", a.apiError(ctx, err)
	}
	if out.SecurityGroups == nil {
		return nil, "", a.target.InvalidResponse("Volcengine omitted the security group list")
	}
	ids := make([]string, 0, len(out.SecurityGroups))
	for _, group := range out.SecurityGroups {
		if group == nil {
			return nil, "", a.target.InvalidResponse("Volcengine returned a missing security group")
		}
		if owner := volc.StringValue(group.AccountId); owner != "" && owner != a.target.Account {
			return nil, "", &provider.Error{Code: "scope_not_allowed", Operation: a.target.Op, Message: "Volcengine returned a security group outside the configured account"}
		}
		ids = append(ids, volc.StringValue(group.SecurityGroupId))
	}
	return ids, volc.StringValue(out.NextToken), nil
}

type volcengineGroupPermission struct {
	vpc.PermissionForDescribeSecurityGroupAttributesOutput
	SecurityGroupRuleId, LocalCidrIp string
	SourcePortStart, SourcePortEnd   *int64
}

func (a volcengineGroupRuleClient) Rules(ctx context.Context, group, _ string, _ int) (provider.Page, error) {
	req, _ := a.vpc.DescribeSecurityGroupAttributesRequest(&vpc.DescribeSecurityGroupAttributesInput{SecurityGroupId: &group})
	// The installed SDK model does not yet include SecurityGroupRuleId in the response.
	out := struct {
		Metadata                   *response.ResponseMetadata
		AccountId, SecurityGroupId string
		Permissions                []*volcengineGroupPermission
	}{}
	req.Data = &out
	req.SetContext(ctx)
	if err := req.Send(); err != nil {
		return provider.Page{}, a.apiError(ctx, err)
	}
	if out.SecurityGroupId != group || out.AccountId != "" && out.AccountId != a.target.Account {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: a.target.Op, Message: "Volcengine returned a different group or account"}
	}
	if out.Permissions == nil {
		return provider.Page{}, a.target.InvalidResponse("Volcengine omitted the group permission list")
	}
	page := provider.Page{Scanned: len(out.Permissions)}
	for _, rule := range out.Permissions {
		if rule == nil {
			page.Incomplete = a.target.MissingFields(group)
			continue
		}
		attrs := volcengineRuleAttributes(rule)
		if attrs == nil {
			page.Incomplete = a.target.MissingFields(group)
			continue
		}
		page.Rows = append(page.Rows, a.target.RuleRow(group, rule.SecurityGroupRuleId, "Volcengine::VPC::SecurityGroupRule", attrs))
	}
	return page, nil
}

func volcengineRuleAttributes(rule *volcengineGroupPermission) map[string]any {
	direction := strings.ToLower(volc.StringValue(rule.Direction))
	action := shared.RuleAction(strings.ToLower(volc.StringValue(rule.Policy)))
	protocol := shared.NormalizeNetworkProtocol(volc.StringValue(rule.Protocol))
	if (direction != "ingress" && direction != "egress") || (action != "allow" && action != "deny") || protocol == "" {
		return nil
	}
	attrs := map[string]any{"direction": direction, "action": action, "protocol": protocol}
	if rule.Priority != nil {
		attrs["priority"] = *rule.Priority
	}
	if !shared.SecurityGroupPeer(attrs, volc.StringValue(rule.CidrIp)) {
		return nil
	}
	if id := volc.StringValue(rule.SourceGroupId); id != "" {
		attrs["peer_group_id"] = id
	}
	if id := volc.StringValue(rule.PrefixListId); id != "" {
		attrs["peer_prefix_list_id"] = id
		rawCIDRs := stringPointers(rule.PrefixListCidrs)
		if len(rawCIDRs) > 0 {
			prefixCIDRs, ok := shared.NetworkCIDRs(rawCIDRs...)
			if !ok {
				return nil
			}
			attrs["peer_prefix_list_cidrs"] = prefixCIDRs
			if direction == "ingress" {
				allCIDRs := append([]string(nil), prefixCIDRs...)
				if existing, ok := attrs["peer_cidrs"].([]string); ok {
					allCIDRs = append(allCIDRs, existing...)
				}
				attrs["any_source_address"] = shared.AnyNetworkAddress(allCIDRs)
			}
		} else {
			attrs["peer_prefix_list_cidrs"] = rawCIDRs
		}
	}
	if attrs["peer_cidrs"] == nil && attrs["peer_group_id"] == nil && attrs["peer_prefix_list_id"] == nil {
		return nil
	}
	if rule.LocalCidrIp != "" {
		attrs["local_cidr"] = rule.LocalCidrIp
	}
	if rule.SourcePortStart != nil && rule.SourcePortEnd != nil {
		attrs["source_port_from"], attrs["source_port_to"] = *rule.SourcePortStart, *rule.SourcePortEnd
	}
	if protocol == "tcp" || protocol == "udp" || protocol == "all" {
		if rule.PortStart == nil || rule.PortEnd == nil {
			if protocol != "all" || rule.PortStart != nil || rule.PortEnd != nil {
				return nil
			}
			attrs["port_from"], attrs["port_to"] = 0, 65535
		} else {
			from, to := *rule.PortStart, *rule.PortEnd
			if from == -1 && to == -1 {
				from, to = 0, 65535
			}
			if from < 0 || from > to || to > 65535 {
				return nil
			}
			attrs["port_from"], attrs["port_to"] = from, to
		}
	}
	return attrs
}

func (a volcengineGroupRuleClient) apiError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var requestError volcengineerr.RequestFailure
	if errors.As(err, &requestError) && requestError.StatusCode() == 403 {
		return shared.GroupRuleError(a.target.Op, "forbidden")
	}
	var sdkError volcengineerr.Error
	if errors.As(err, &sdkError) {
		return shared.GroupRuleError(a.target.Op, sdkError.Code())
	}
	return shared.GroupRuleTransportError(a.target.Op, err)
}
