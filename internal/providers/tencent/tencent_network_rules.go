package tencent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	tencent "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tcerrors "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/errors"
	tchttp "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/http"
	"strconv"
	"strings"
)

type tencentGroupRuleClient struct {
	target shared.GroupRuleTarget
	sts    *tencent.Client
	vpc    *tencent.Client
}

func (a *tencentAdapter) openGroupRules(_ context.Context, target shared.GroupRuleTarget) (shared.GroupRuleClient, error) {
	cred, err := a.credential()
	if err != nil {
		return nil, shared.AttributeInstanceDetailError(err, target.Op)
	}
	return tencentGroupRuleClient{
		target,
		newTencentCommonClient(cred, target.Region, "sts.tencentcloudapi.com"),
		newTencentCommonClient(cred, target.Region, "vpc.tencentcloudapi.com"),
	}, nil
}

func (a tencentGroupRuleClient) send(ctx context.Context, client tencentDetailSender, service, version, action string, params map[string]any, out any) error {
	req := tchttp.NewCommonRequest(service, version, action)
	req.SetContext(ctx)
	if err := req.SetActionParameters(params); err != nil {
		return a.target.InvalidResponse("could not encode the Tencent request")
	}
	response := tchttp.NewCommonResponse()
	if err := client.Send(req, response); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var upstream *tcerrors.TencentCloudSDKError
		if errors.As(err, &upstream) {
			return shared.GroupRuleError(a.target.Op, upstream.Code)
		}
		return shared.GroupRuleTransportError(a.target.Op, err)
	}
	var envelope struct{ Response json.RawMessage }
	var status struct{ Error *struct{ Code string } }
	if json.Unmarshal(response.GetBody(), &envelope) != nil || len(envelope.Response) == 0 || string(envelope.Response) == "null" || json.Unmarshal(envelope.Response, &status) != nil {
		return a.target.InvalidResponse("invalid Tencent API response")
	}
	if status.Error != nil {
		return shared.GroupRuleError(a.target.Op, status.Error.Code)
	}
	if json.Unmarshal(envelope.Response, out) != nil {
		return a.target.InvalidResponse("unexpected Tencent API response shape")
	}
	return nil
}

func (a tencentGroupRuleClient) Identity(ctx context.Context) (string, error) {
	var out struct{ AccountId string }
	err := a.send(ctx, a.sts, "sts", "2018-08-13", "GetCallerIdentity", map[string]any{}, &out)
	return out.AccountId, err
}

func (a tencentGroupRuleClient) Groups(ctx context.Context, token string) ([]string, string, error) {
	offset, previousTotal := 0, -1
	if token != "" {
		o, t, _ := strings.Cut(token, ":")
		var offsetErr, totalErr error
		offset, offsetErr = strconv.Atoi(o)
		previousTotal, totalErr = strconv.Atoi(t)
		if offsetErr != nil || totalErr != nil || offset <= 0 || previousTotal <= offset {
			return nil, "", a.target.InvalidResponse("invalid Tencent security group offset")
		}
	}
	var out struct {
		TotalCount       *int
		SecurityGroupSet []struct{ SecurityGroupId string }
	}
	if err := a.send(ctx, a.vpc, "vpc", "2017-03-12", "DescribeSecurityGroups", map[string]any{"Offset": offset, "Limit": shared.SecurityGroupBatch}, &out); err != nil {
		return nil, "", err
	}
	if out.TotalCount == nil || out.SecurityGroupSet == nil || *out.TotalCount < offset || len(out.SecurityGroupSet) > *out.TotalCount-offset || (len(out.SecurityGroupSet) == 0 && offset < *out.TotalCount) {
		return nil, "", a.target.InvalidResponse("Tencent returned an inconsistent security group count")
	}
	if previousTotal >= 0 && previousTotal != *out.TotalCount {
		return nil, "", &provider.Error{Code: "inventory_changed", Operation: a.target.Op, Message: "Tencent security group count changed during pagination; restart the inventory"}
	}
	ids := make([]string, 0, len(out.SecurityGroupSet))
	for _, group := range out.SecurityGroupSet {
		ids = append(ids, group.SecurityGroupId)
	}
	next := ""
	if offset+len(ids) < *out.TotalCount {
		next = fmt.Sprintf("%d:%d", offset+len(ids), *out.TotalCount)
	}
	return ids, next, nil
}

type tencentGroupPolicy struct {
	PolicyIndex, Priority                     *int
	Action, Protocol, Port                    string
	CidrBlock, Ipv6CidrBlock, SecurityGroupId string
	AddressTemplate                           *struct{ AddressId, AddressGroupId string }
	ServiceTemplate                           *struct{ ServiceId, ServiceGroupId string }
}

func (a tencentGroupRuleClient) Rules(ctx context.Context, group, _ string, _ int) (provider.Page, error) {
	var out struct {
		SecurityGroupPolicySet *struct {
			Ingress, Egress []tencentGroupPolicy
			Version         json.RawMessage
		}
	}
	if err := a.send(ctx, a.vpc, "vpc", "2017-03-12", "DescribeSecurityGroupPolicies", map[string]any{"SecurityGroupId": group}, &out); err != nil {
		return provider.Page{}, err
	}
	set := out.SecurityGroupPolicySet
	if set == nil || set.Ingress == nil || set.Egress == nil {
		return provider.Page{}, a.target.InvalidResponse("Tencent omitted the inbound or outbound policy list")
	}
	version := strings.Trim(string(set.Version), `"`)
	if _, err := strconv.ParseUint(version, 10, 64); err != nil {
		version = ""
	}
	page := provider.Page{Scanned: len(set.Ingress) + len(set.Egress)}
	for _, list := range []struct {
		direction string
		rules     []tencentGroupPolicy
	}{{"ingress", set.Ingress}, {"egress", set.Egress}} {
		for _, rule := range list.rules {
			rows := a.policyRows(group, list.direction, version, rule)
			if len(rows) == 0 {
				page.Incomplete = a.target.MissingFields(group)
			}
			page.Rows = append(page.Rows, rows...)
		}
	}
	return page, nil
}

func (a tencentGroupRuleClient) policyRows(group, direction, version string, rule tencentGroupPolicy) []map[string]any {
	action := shared.RuleAction(strings.ToLower(rule.Action))
	protocol := shared.NormalizeNetworkProtocol(rule.Protocol)
	if (action != "allow" && action != "deny") || (protocol == "" && rule.ServiceTemplate == nil) {
		return nil
	}
	attrs := map[string]any{"direction": direction, "action": action}
	if protocol != "" {
		attrs["protocol"] = protocol
	}
	if rule.PolicyIndex != nil {
		attrs["policy_index"] = *rule.PolicyIndex
	}
	if rule.Priority != nil {
		attrs["priority"] = *rule.Priority
	}
	if version != "" {
		attrs["policy_version"] = version
	}
	if !shared.SecurityGroupPeer(attrs, rule.CidrBlock, rule.Ipv6CidrBlock) {
		return nil
	}
	if rule.SecurityGroupId != "" {
		attrs["peer_group_id"] = rule.SecurityGroupId
	}
	if rule.AddressTemplate != nil {
		if rule.AddressTemplate.AddressId != "" {
			attrs["peer_address_template_id"] = rule.AddressTemplate.AddressId
		}
		if rule.AddressTemplate.AddressGroupId != "" {
			attrs["peer_address_template_group_id"] = rule.AddressTemplate.AddressGroupId
		}
	}
	if rule.ServiceTemplate != nil {
		if rule.ServiceTemplate.ServiceId != "" {
			attrs["service_template_id"] = rule.ServiceTemplate.ServiceId
		}
		if rule.ServiceTemplate.ServiceGroupId != "" {
			attrs["service_template_group_id"] = rule.ServiceTemplate.ServiceGroupId
		}
	}
	if attrs["peer_cidrs"] == nil && attrs["peer_group_id"] == nil && attrs["peer_address_template_id"] == nil && attrs["peer_address_template_group_id"] == nil {
		return nil
	}
	hasServiceTemplate := attrs["service_template_id"] != nil || attrs["service_template_group_id"] != nil
	if protocol == "" && !hasServiceTemplate {
		return nil
	}
	var spans [][2]int
	if !hasServiceTemplate && (protocol == "tcp" || protocol == "udp" || protocol == "all") {
		if protocol == "all" && strings.TrimSpace(rule.Port) == "" {
			spans = [][2]int{{0, 65535}}
		} else {
			for _, port := range strings.Split(rule.Port, ",") {
				port = strings.TrimSpace(port)
				if strings.EqualFold(port, "all") {
					port = "*"
				}
				from, to, ok := shared.NetworkPortSpan(port)
				if !ok {
					return nil
				}
				spans = append(spans, [2]int{from, to})
			}
		}
	}
	if len(spans) > 0 {
		attrs["port_ranges"] = spans
	}
	row := a.target.RuleRow(group, "", "QCS::VPC::SecurityGroupRule", attrs)
	return shared.NetworkRulePortRows(row, spans)
}
