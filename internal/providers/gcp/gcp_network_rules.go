package gcp

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type gcpFirewallEntry struct {
	IPProtocol string
	Ports      []string
}

type gcpFirewallRule struct {
	Name, SelfLink, Network, Direction           string
	Priority                                     *int
	Disabled                                     bool
	SourceRanges, DestinationRanges              []string
	SourceTags, TargetTags                       []string
	SourceServiceAccounts, TargetServiceAccounts []string
	Allowed, Denied                              []gcpFirewallEntry
}

func (a *gcpAdapter) allowsNetworkRules() bool {
	services := a.profile.Services
	return len(services) == 0 || shared.StringIn(services, "*") || shared.StringIn(services, "network") || shared.StringIn(services, "compute")
}

func (a *gcpAdapter) listFirewallRules(ctx context.Context, scope, pageToken string, limit int) (provider.Page, error) {
	op := provider.GCPFirewallRulesOperation
	if !a.allowsNetworkRules() {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "profile services must allow the network domain or compute service"}
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, op)
	}
	project := shared.ScopeTail(scope)
	values := url.Values{"maxResults": {strconv.Itoa(min(max(1, limit), 500))}}
	if pageToken != "" {
		values.Set("pageToken", pageToken)
	}
	endpoint := "https://compute.googleapis.com/compute/v1/projects/" + url.PathEscape(project) + "/global/firewalls?" + values.Encode()
	var response struct {
		Items         []gcpFirewallRule
		NextPageToken string
		Warning       struct{ Code string }
	}
	page := provider.Page{Requests: 1}
	if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, op, &response); err != nil {
		return page, err
	}
	page.NextToken = response.NextPageToken
	if code := response.Warning.Code; code != "" && code != "NO_RESULTS_ON_PAGE" {
		page.Incomplete = &provider.Error{Code: "incomplete_network_rule_data", Operation: op, Message: "GCP returned a warning while listing VPC firewall rules"}
	}
	for _, rule := range response.Items {
		rows := a.gcpFirewallRows(project, rule)
		if len(rows) == 0 {
			page.Incomplete = &provider.Error{Code: "missing_network_rule_data", Operation: op, Message: "GCP returned a firewall rule with missing or unsupported fields"}
		}
		page.Rows = append(page.Rows, rows...)
	}
	page.Scanned = max(len(page.Rows), len(response.Items))
	return page, nil
}

func (a *gcpAdapter) gcpFirewallRows(project string, rule gcpFirewallRule) []map[string]any {
	direction := strings.ToLower(rule.Direction)
	if (direction != "ingress" && direction != "egress") || rule.SelfLink == "" || rule.Network == "" || rule.Priority == nil {
		return nil
	}
	source, destination := rule.SourceRanges, rule.DestinationRanges
	if direction == "ingress" && len(source) == 0 && len(rule.SourceTags) == 0 && len(rule.SourceServiceAccounts) == 0 {
		source = []string{"0.0.0.0/0"}
	}
	if direction == "egress" && len(destination) == 0 {
		destination = []string{"0.0.0.0/0"}
	}
	peer := source
	if direction == "egress" {
		peer = destination
	}
	var rows []map[string]any
	for _, entries := range []struct {
		action string
		values []gcpFirewallEntry
	}{{"allow", rule.Allowed}, {"deny", rule.Denied}} {
		for _, entry := range entries.values {
			protocol := shared.NormalizeNetworkProtocol(entry.IPProtocol)
			if protocol == "" {
				return nil
			}
			ports := entry.Ports
			if len(ports) == 0 {
				ports = []string{"*"}
			}
			for _, port := range ports {
				from, to, ok := shared.NetworkPortSpan(port)
				if !ok {
					return nil
				}
				id := rule.SelfLink + "#" + entries.action + "/" + protocol + "/" + port
				row := shared.NewDeepDetailRow(a.Provider(), a.name, id, rule.Name, "compute", "compute.googleapis.com/Firewall", "network", "network_rule", "global", project)
				attrs := row["attributes"].(map[string]any)
				attrs["rule_id"], attrs["group_id"], attrs["priority"] = rule.SelfLink, rule.Network, *rule.Priority
				attrs["direction"], attrs["action"], attrs["protocol"], attrs["enabled"] = direction, entries.action, protocol, !rule.Disabled
				attrs["source_addresses"], attrs["destination_addresses"] = source, destination
				attrs["source_tags"], attrs["target_tags"] = rule.SourceTags, rule.TargetTags
				attrs["source_service_accounts"], attrs["target_service_accounts"] = rule.SourceServiceAccounts, rule.TargetServiceAccounts
				attrs["any_source_address"] = shared.AnyNetworkAddress(source)
				if protocol == "tcp" || protocol == "udp" || protocol == "all" {
					attrs["port_from"], attrs["port_to"] = from, to
				}
				if cidr := shared.SingleNetworkCIDR(peer); cidr != "" {
					attrs["peer_cidr"] = cidr
				}
				rows = append(rows, row)
			}
		}
	}
	return rows
}
