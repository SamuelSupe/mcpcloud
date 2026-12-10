package azure

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/url"
	"strings"
)

type azureNSGRule struct {
	ID, Name   string
	Properties struct {
		Priority                                                              *int
		Access, Direction, Protocol                                           string
		SourceAddressPrefix, DestinationAddressPrefix                         string
		SourcePortRange, DestinationPortRange                                 string
		SourceAddressPrefixes, DestinationAddressPrefixes                     []string
		SourcePortRanges, DestinationPortRanges                               []string
		SourceApplicationSecurityGroups, DestinationApplicationSecurityGroups []azureNSGReference
	}
}

type azureNSGReference struct{ ID string }

type azureNSGRuleGroup struct {
	ID, Location string
	Properties   struct {
		SecurityRules, DefaultSecurityRules []azureNSGRule
	}
}

func (a *azureAdapter) allowsNetworkRules() bool {
	services := a.profile.Services
	return len(services) == 0 || shared.StringIn(services, "*") || shared.StringIn(services, "network")
}

func (a *azureAdapter) listSecurityGroupRules(ctx context.Context, requestedSub, cursor string) (provider.Page, error) {
	op := provider.AzureSecurityGroupRulesOperation
	if !a.allowsNetworkRules() {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "profile services must allow the network domain"}
	}
	sub, err := shared.ExactDetailScope(a.profile.Scopes.Subscriptions, requestedSub, op, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	const version = "2024-05-01"
	path := "/subscriptions/" + url.PathEscape(sub) + "/providers/Microsoft.Network/networkSecurityGroups"
	endpoint := "https://management.azure.com" + path + "?api-version=" + version
	if cursor != "" {
		if !validAzureARMContinuation(cursor, path, version) {
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "cursor does not match this Azure subscription"}
		}
		endpoint = cursor
	}
	token, err := a.accessToken(ctx, op)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	var response struct {
		Value    *[]azureNSGRuleGroup
		NextLink string
	}
	if err := azureDetailGET(ctx, endpoint, token, op, &response); err != nil {
		return page, err
	}
	if response.Value == nil || (response.NextLink != "" && !validAzureARMContinuation(response.NextLink, path, version)) {
		return page, &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "Azure returned an invalid NSG list or continuation link"}
	}
	page.NextToken = response.NextLink
	for _, group := range *response.Value {
		parts := strings.Split(strings.Trim(group.ID, "/"), "/")
		if len(parts) != 8 || !strings.EqualFold(parts[0], "subscriptions") || !strings.EqualFold(parts[1], sub) || !strings.EqualFold(parts[2], "resourceGroups") || !strings.EqualFold(parts[4], "providers") || !strings.EqualFold(parts[5], "Microsoft.Network") || !strings.EqualFold(parts[6], "networkSecurityGroups") || group.Location == "" {
			return provider.Page{Requests: 1}, &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "Azure returned an NSG with an invalid identity or outside the selected subscription"}
		}
		for _, ruleSet := range []struct {
			rules   []azureNSGRule
			builtin bool
		}{{group.Properties.SecurityRules, false}, {group.Properties.DefaultSecurityRules, true}} {
			if ruleSet.rules == nil && ruleSet.builtin {
				page.Incomplete = &provider.Error{Code: "missing_network_rule_data", Operation: op, Message: "Azure omitted default security rules for one or more NSGs"}
			}
			for _, rule := range ruleSet.rules {
				rows := a.azureNSGRuleRows(group, rule, sub, ruleSet.builtin)
				if len(rows) == 0 {
					page.Incomplete = &provider.Error{Code: "missing_network_rule_data", Operation: op, Message: "Azure returned an NSG rule with missing or unsupported fields"}
				}
				for _, row := range rows {
					row["scope"].(map[string]any)["resource_group_id"] = parts[3]
				}
				page.Rows = append(page.Rows, rows...)
			}
		}
	}
	page.Scanned = max(len(page.Rows), len(*response.Value))
	return page, nil
}

func validAzureARMContinuation(link, path, version string) bool {
	u, err := url.Parse(link)
	return err == nil && u.Scheme == "https" && u.Host == "management.azure.com" && u.User == nil && u.Fragment == "" && strings.EqualFold(u.EscapedPath(), path) && u.Query().Get("api-version") == version
}

func (a *azureAdapter) azureNSGRuleRows(group azureNSGRuleGroup, rule azureNSGRule, sub string, builtin bool) []map[string]any {
	p := rule.Properties
	direction, action := strings.ToLower(p.Direction), strings.ToLower(p.Access)
	if rule.ID == "" || !strings.HasPrefix(strings.ToLower(rule.ID), strings.ToLower(group.ID)+"/") || (direction != "inbound" && direction != "outbound") || (action != "allow" && action != "deny") || p.Priority == nil || p.Protocol == "" {
		return nil
	}
	source := appendAzureSelector(p.SourceAddressPrefixes, p.SourceAddressPrefix)
	destination := appendAzureSelector(p.DestinationAddressPrefixes, p.DestinationAddressPrefix)
	if (len(source) == 0 && len(p.SourceApplicationSecurityGroups) == 0) || (len(destination) == 0 && len(p.DestinationApplicationSecurityGroups) == 0) {
		return nil
	}
	peer := source
	if direction == "outbound" {
		direction, peer = "egress", destination
	} else {
		direction = "ingress"
	}
	protocol := shared.NormalizeNetworkProtocol(p.Protocol)
	ports := appendAzureSelector(p.DestinationPortRanges, p.DestinationPortRange)
	if len(ports) == 0 && (protocol == "icmp" || protocol == "esp" || protocol == "ah") {
		ports = []string{"*"}
	}
	sourceGroups := azureNSGIDs(p.SourceApplicationSecurityGroups)
	destinationGroups := azureNSGIDs(p.DestinationApplicationSecurityGroups)
	rows := make([]map[string]any, 0, len(ports))
	for _, port := range ports {
		from, to, ok := shared.NetworkPortSpan(port)
		if !ok {
			return nil
		}
		id := rule.ID
		if len(ports) > 1 {
			id += "#" + port
		}
		row := shared.NewDeepDetailRow(a.Provider(), a.name, id, rule.Name, "network", "Microsoft.Network/networkSecurityGroups/securityRules", "network", "network_rule", group.Location, sub)
		attrs := row["attributes"].(map[string]any)
		attrs["rule_id"], attrs["group_id"], attrs["priority"], attrs["default_rule"] = rule.ID, group.ID, *p.Priority, builtin
		attrs["direction"], attrs["action"], attrs["protocol"] = direction, action, protocol
		attrs["enabled"] = true
		attrs["source_addresses"], attrs["destination_addresses"] = source, destination
		attrs["source_ports"] = appendAzureSelector(p.SourcePortRanges, p.SourcePortRange)
		attrs["any_source_address"] = azureAnySourceAddress(source)
		if protocol == "tcp" || protocol == "udp" || protocol == "all" {
			attrs["port_from"], attrs["port_to"] = from, to
		}
		if cidr := shared.SingleNetworkCIDR(peer); cidr != "" {
			attrs["peer_cidr"] = cidr
		}
		attrs["source_group_ids"], attrs["destination_group_ids"] = sourceGroups, destinationGroups
		rows = append(rows, row)
	}
	return rows
}

func azureAnySourceAddress(values []string) bool {
	if shared.AnyNetworkAddress(values) {
		return true
	}
	for _, value := range values {
		if strings.EqualFold(value, "Internet") || strings.EqualFold(value, "Any") {
			return true
		}
	}
	return false
}

func azureNSGIDs(groups []azureNSGReference) []string {
	ids := make([]string, 0, len(groups))
	for _, group := range groups {
		if group.ID != "" {
			ids = append(ids, group.ID)
		}
	}
	return ids
}

func appendAzureSelector(values []string, single string) []string {
	if single == "" || shared.StringIn(values, single) {
		return values
	}
	return append(append([]string(nil), values...), single)
}
