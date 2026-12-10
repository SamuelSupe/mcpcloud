package huawei

import (
	"context"
	"errors"
	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core"
	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/basic"
	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/region"
	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/sdkerr"
	vpc "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v3"
	vpcmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v3/model"
	vpcregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v3/region"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"strings"
)

type huaweiNetworkRule struct {
	vpcmodel.SecurityGroupRule
	Enabled *bool `json:"enabled"`
}

type huaweiNetworkRuleResponse struct {
	SecurityGroupRules *[]huaweiNetworkRule `json:"security_group_rules"`
	PageInfo           *vpcmodel.PageInfo   `json:"page_info"`
	HttpStatusCode     int                  `json:"-"`
}

var newHuaweiVPCRuleClient = func(ctx context.Context, reg *region.Region, cred *basic.Credentials) (*core.HcHttpClient, error) {
	return vpc.VpcClientBuilder().WithRegion(reg).WithCredential(cred).WithHttpConfig(huaweiHTTPConfig(ctx)).SafeBuild()
}

func (a *huaweiAdapter) allowsNetworkRules() bool {
	services := a.profile.Services
	return len(services) == 0 || shared.StringIn(services, "*") || shared.StringIn(services, "network") || shared.StringIn(services, "vpc")
}

func (a *huaweiAdapter) listSecurityGroupRules(ctx context.Context, requestedProject, requestedRegion, cursor string, pageSize int) (provider.Page, error) {
	op := provider.HuaweiSecurityGroupRulesOperation
	if !a.allowsNetworkRules() {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "profile services must allow the network domain or vpc service"}
	}
	project, err := shared.ExactDetailScope(a.profile.Scopes.Projects, requestedProject, op, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	regionID, err := shared.ExactDetailRegion(requestedRegion, a.profile.Regions, op)
	if err != nil {
		return provider.Page{}, err
	}
	scope := shared.NetworkRuleCursor{Profile: a.name, Scope: project, Region: regionID, Operation: op}
	marker, err := scope.Decode(cursor)
	if err != nil {
		return provider.Page{}, err
	}
	reg, err := vpcregion.SafeValueOf(regionID)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_region", Operation: op, Message: "Huawei SDK does not recognize the requested VPC region"}
	}
	cred, err := a.huaweiBasicCredential(op, project)
	if err != nil {
		return provider.Page{}, err
	}
	client, err := newHuaweiVPCRuleClient(ctx, reg, cred)
	if err != nil {
		return provider.Page{}, huaweiDeepError(op, err)
	}
	if err := ctx.Err(); err != nil {
		return provider.Page{}, err
	}
	limit := nativeHuaweiListLimit(pageSize, 1000)
	request := &vpcmodel.ListSecurityGroupRulesRequest{Limit: &limit}
	if marker != "" {
		request.Marker = &marker
	}
	definition := vpc.GenReqDefForListSecurityGroupRules()
	// The generated Enabled bool cannot distinguish a disabled rule from a missing value.
	definition.Response = new(huaweiNetworkRuleResponse)
	page := provider.Page{Requests: 1}
	response, err := client.Sync(request, definition)
	if ctx.Err() != nil {
		return page, ctx.Err()
	}
	if err != nil {
		var serviceError *sdkerr.ServiceResponseError
		if errors.As(err, &serviceError) && serviceError.StatusCode == http.StatusForbidden {
			return page, &provider.Error{Code: "permission_denied", Operation: op, Message: "Huawei Cloud denied the security group rule read"}
		}
		return page, huaweiDeepError(op, err)
	}
	output := response.(*huaweiNetworkRuleResponse)
	if output.SecurityGroupRules == nil || output.PageInfo == nil {
		return page, &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "Huawei Cloud omitted the security group rule list or its pagination information"}
	}
	page.NextToken = scope.Encode(shared.Deref(output.PageInfo.NextMarker))
	for _, rule := range *output.SecurityGroupRules {
		if rule.ProjectId != project {
			return provider.Page{Requests: 1}, &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "Huawei Cloud returned a rule without the configured project identity"}
		}
		rows := a.huaweiSecurityGroupRuleRows(rule, regionID, project)
		if len(rows) == 0 || rule.Enabled == nil {
			page.Incomplete = &provider.Error{Code: "missing_network_rule_data", Operation: op, Message: "Huawei Cloud returned a rule with missing or unsupported fields"}
		}
		page.Rows = append(page.Rows, rows...)
	}
	page.Scanned = max(len(page.Rows), len(*output.SecurityGroupRules))
	return page, nil
}

func (a *huaweiAdapter) huaweiSecurityGroupRuleRows(rule huaweiNetworkRule, region, project string) []map[string]any {
	direction, action := rule.Direction, rule.Action
	if rule.Id == "" || rule.SecurityGroupId == "" || rule.Priority < 1 || (direction != "ingress" && direction != "egress") || (action != "allow" && action != "deny") {
		return nil
	}
	protocol, family := shared.NormalizeNetworkProtocol(rule.Protocol), strings.ToLower(rule.Ethertype)
	if protocol == "" {
		protocol = "all"
	}
	if family == "" {
		family = "ipv4"
	}
	peer := rule.RemoteIpPrefix
	if peer == "" && rule.RemoteGroupId == "" && rule.RemoteAddressGroupId == "" {
		if family == "ipv6" {
			peer = "::/0"
		} else {
			peer = "0.0.0.0/0"
		}
	}
	ports := []string{"*"}
	transport := protocol == "tcp" || protocol == "udp" || protocol == "all"
	if transport && rule.Multiport != "" {
		ports = strings.Split(rule.Multiport, ",")
	}
	rows := make([]map[string]any, 0, len(ports))
	for _, port := range ports {
		from, to, ok := shared.NetworkPortSpan(port)
		if !ok {
			return nil
		}
		id := rule.Id
		if len(ports) > 1 {
			id += "#" + port
		}
		row := shared.NewDeepDetailRow(a.Provider(), a.name, id, id, "vpc", "VPC::SecurityGroupRule", "network", "network_rule", region, project)
		attrs := row["attributes"].(map[string]any)
		attrs["rule_id"], attrs["group_id"], attrs["priority"], attrs["ip_family"] = rule.Id, rule.SecurityGroupId, rule.Priority, family
		attrs["direction"], attrs["action"], attrs["protocol"] = direction, action, protocol
		if rule.Enabled != nil {
			attrs["enabled"] = *rule.Enabled
		}
		if transport {
			attrs["port_from"], attrs["port_to"] = from, to
		}
		if peer != "" {
			attrs["peer_cidr"] = peer
		}
		if rule.RemoteGroupId != "" {
			attrs["peer_group_id"] = rule.RemoteGroupId
		}
		if rule.RemoteAddressGroupId != "" {
			attrs["peer_address_group_id"] = rule.RemoteAddressGroupId
		}
		if direction == "ingress" && peer != "" {
			attrs["any_source_address"] = shared.AnyNetworkAddress([]string{peer})
		}
		rows = append(rows, row)
	}
	return rows
}
