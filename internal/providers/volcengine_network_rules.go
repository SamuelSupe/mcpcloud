package providers

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/volcengine/volcengine-go-sdk/service/sts"
	"github.com/volcengine/volcengine-go-sdk/service/vpc"
	volc "github.com/volcengine/volcengine-go-sdk/volcengine"
	"github.com/volcengine/volcengine-go-sdk/volcengine/response"
	"github.com/volcengine/volcengine-go-sdk/volcengine/volcengineerr"

	"mcpcloud/internal/provider"
)

type volcengineGroupRuleClient struct {
	target groupRuleTarget
	sts    *sts.STS
	vpc    *vpc.VPC
}

func (a *volcengineAdapter) openGroupRules(ctx context.Context, t groupRuleTarget) (groupRuleClient, error) {
	sess, err := a.session(t.region, t.op)
	if err != nil {
		return nil, err
	}
	sess.Config.HTTPClient = &http.Client{Transport: setupContextTransport{ctx, http.DefaultTransport}}
	return volcengineGroupRuleClient{t, sts.New(sess), vpc.New(sess)}, nil
}

func (a volcengineGroupRuleClient) identity(ctx context.Context) (string, error) {
	out, err := a.sts.GetCallerIdentityWithContext(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", a.apiError(ctx, err)
	}
	if out.AccountId == nil || *out.AccountId <= 0 {
		return "", a.target.invalidResponse("Volcengine STS omitted the caller account")
	}
	return strconv.FormatInt(*out.AccountId, 10), nil
}

func (a volcengineGroupRuleClient) groups(ctx context.Context, token string) ([]string, string, error) {
	input := &vpc.DescribeSecurityGroupsInput{MaxResults: volc.Int64(securityGroupBatch)}
	if token != "" {
		input.NextToken = &token
	}
	out, err := a.vpc.DescribeSecurityGroupsWithContext(ctx, input)
	if err != nil {
		return nil, "", a.apiError(ctx, err)
	}
	if out.SecurityGroups == nil {
		return nil, "", a.target.invalidResponse("Volcengine omitted the security group list")
	}
	ids := make([]string, 0, len(out.SecurityGroups))
	for _, group := range out.SecurityGroups {
		if group == nil {
			return nil, "", a.target.invalidResponse("Volcengine returned a missing security group")
		}
		if owner := volc.StringValue(group.AccountId); owner != "" && owner != a.target.account {
			return nil, "", &provider.Error{Code: "scope_not_allowed", Operation: a.target.op, Message: "Volcengine returned a security group outside the configured account"}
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

func (a volcengineGroupRuleClient) rules(ctx context.Context, group, _ string, _ int) (provider.Page, error) {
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
	if out.SecurityGroupId != group || out.AccountId != "" && out.AccountId != a.target.account {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: a.target.op, Message: "Volcengine returned a different group or account"}
	}
	if out.Permissions == nil {
		return provider.Page{}, a.target.invalidResponse("Volcengine omitted the group permission list")
	}
	page := provider.Page{Scanned: len(out.Permissions)}
	for _, rule := range out.Permissions {
		if rule == nil {
			page.Incomplete = a.target.missingFields(group)
			continue
		}
		attrs := volcengineRuleAttributes(rule)
		if attrs == nil {
			page.Incomplete = a.target.missingFields(group)
			continue
		}
		page.Rows = append(page.Rows, a.target.ruleRow(group, rule.SecurityGroupRuleId, "Volcengine::VPC::SecurityGroupRule", attrs))
	}
	return page, nil
}

func volcengineRuleAttributes(rule *volcengineGroupPermission) map[string]any {
	direction := strings.ToLower(volc.StringValue(rule.Direction))
	action := ruleAction(strings.ToLower(volc.StringValue(rule.Policy)))
	protocol := normalizeNetworkProtocol(volc.StringValue(rule.Protocol))
	if (direction != "ingress" && direction != "egress") || (action != "allow" && action != "deny") || protocol == "" {
		return nil
	}
	attrs := map[string]any{"direction": direction, "action": action, "protocol": protocol}
	if rule.Priority != nil {
		attrs["priority"] = *rule.Priority
	}
	if !securityGroupPeer(attrs, volc.StringValue(rule.CidrIp)) {
		return nil
	}
	if id := volc.StringValue(rule.SourceGroupId); id != "" {
		attrs["peer_group_id"] = id
	}
	if id := volc.StringValue(rule.PrefixListId); id != "" {
		attrs["peer_prefix_list_id"] = id
		attrs["peer_prefix_list_cidrs"] = stringPointers(rule.PrefixListCidrs)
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
		return groupRuleError(a.target.op, "forbidden")
	}
	var sdkError volcengineerr.Error
	if errors.As(err, &sdkError) {
		return groupRuleError(a.target.op, sdkError.Code())
	}
	return groupRuleTransportError(a.target.op, err)
}
