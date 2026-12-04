package providers

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"strings"

	"mcpcloud/internal/config"
	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

const securityGroupBatch = 25

var securityGroupID = regexp.MustCompile(`^sg-[a-zA-Z0-9-]{1,120}$`)

type groupRuleTarget struct {
	profile, account, region, op, service string
	cloud                                 model.Provider
}

type groupRuleClient interface {
	identity(context.Context) (string, error)
	groups(context.Context, string) ([]string, string, error)
	rules(context.Context, string, string, int) (provider.Page, error)
}

type groupRuleFactory func(context.Context, groupRuleTarget) (groupRuleClient, error)

func networkServiceAllowed(profile config.Profile, service string) bool {
	return len(profile.Services) == 0 || stringIn(profile.Services, "*") || stringIn(profile.Services, "network") || stringIn(profile.Services, service)
}

func groupRulesConfigured(profile config.Profile, service string) bool {
	return len(profile.Scopes.Accounts) == 1 && networkServiceAllowed(profile, service)
}

func newGroupRuleTarget(adapter provider.Adapter, profile config.Profile, service, operation, requestedRegion string, requestedAccounts []string) (groupRuleTarget, error) {
	if !networkServiceAllowed(profile, service) {
		return groupRuleTarget{}, &provider.Error{Code: "scope_not_allowed", Operation: operation, Message: "profile services do not allow network rule reads"}
	}
	if _, err := restrictValues(profile.Scopes.Accounts, requestedAccounts, operation, "account"); err != nil {
		return groupRuleTarget{}, err
	}
	account, err := singleDetailAccount(profile, operation)
	if err != nil {
		return groupRuleTarget{}, err
	}
	region, err := exactDetailRegion(requestedRegion, profile.Regions, operation)
	return groupRuleTarget{profile: adapter.Profile(), account: account, region: region, op: operation, service: service, cloud: adapter.Provider()}, err
}

type groupRuleWalk struct {
	Groups                  []string
	InventoryPage, RulePage string
}

func (t groupRuleTarget) query(ctx context.Context, req provider.QueryRequest, open groupRuleFactory) (provider.Page, error) {
	scope := networkRuleCursor{Profile: t.profile, Scope: t.account, Region: t.region, Operation: t.op + ".query"}
	var walk groupRuleWalk
	if req.PageToken != "" {
		raw, err := scope.decode(req.PageToken)
		if err != nil || json.Unmarshal([]byte(raw), &walk) != nil || len(walk.Groups) > securityGroupBatch || (len(walk.Groups) == 0 && (walk.InventoryPage == "" || walk.RulePage != "")) {
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: t.op, Message: "invalid security group scan cursor"}
		}
	}
	client, page, err := t.verifiedClient(ctx, req.RequestBudget, open)
	if err != nil {
		return page, err
	}
	page.Requests++
	if len(walk.Groups) == 0 {
		groups, next, err := client.groups(ctx, walk.InventoryPage)
		if err != nil {
			return page, err
		}
		if len(groups) > securityGroupBatch || (next != "" && next == walk.InventoryPage) {
			return page, t.invalidResponse("invalid security group inventory pagination")
		}
		seen := map[string]bool{}
		for _, id := range groups {
			if !securityGroupID.MatchString(id) || seen[id] {
				return page, t.invalidResponse("missing, malformed or duplicate security group ID")
			}
			seen[id] = true
		}
		walk.Groups, walk.InventoryPage = groups, next
		page.Scanned = len(groups)
	} else {
		id := walk.Groups[0]
		rules, err := client.rules(ctx, id, walk.RulePage, req.Limit)
		if err != nil {
			var issue *provider.Error
			if !errors.As(err, &issue) || (issue.Code != "permission_denied" && issue.Code != "not_found" && issue.Code != "invalid_provider_response") {
				return page, err
			}
			detail := *issue
			detail.ResourceID = id
			page.Incomplete = &detail
		} else {
			page.Rows, page.Scanned, page.Incomplete = rules.Rows, rules.Scanned, rules.Incomplete
			if rules.NextToken != "" && rules.NextToken == walk.RulePage {
				page.Incomplete = &provider.Error{Code: "invalid_provider_response", Operation: t.op, ResourceID: id, Message: "security group rule pagination repeated its token"}
			} else {
				walk.RulePage = rules.NextToken
				if walk.RulePage != "" {
					raw, _ := json.Marshal(walk)
					page.NextToken = scope.encode(string(raw))
					return page, nil
				}
			}
		}
		walk.Groups, walk.RulePage = walk.Groups[1:], ""
	}
	if len(walk.Groups) > 0 || walk.InventoryPage != "" {
		raw, _ := json.Marshal(walk)
		page.NextToken = scope.encode(string(raw))
	}
	return page, nil
}

func (t groupRuleTarget) native(ctx context.Context, req provider.NativeRequest, pageable bool, open groupRuleFactory) (provider.Page, error) {
	if err := (provider.Operation{Name: t.op, Parameters: detailParameters("security_group_id")}).ValidateParams(req.Params); err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: t.op, Message: err.Error()}
	}
	id, _ := req.Params["security_group_id"].(string)
	if !securityGroupID.MatchString(id) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: t.op, Message: "security_group_id must identify one security group"}
	}
	if !pageable && req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "cursor_not_supported", Operation: t.op, Message: "this cloud returns all rules for one group in one response"}
	}
	scope := networkRuleCursor{Profile: t.profile, Scope: t.account + "/" + id, Region: t.region, Operation: t.op}
	next, err := scope.decode(req.PageToken)
	if err != nil {
		return provider.Page{}, err
	}
	client, page, err := t.verifiedClient(ctx, req.RequestBudget, open)
	if err != nil {
		return page, err
	}
	page, err = client.rules(ctx, id, next, req.Limit)
	page.Requests = 2
	page.NextToken = scope.encode(page.NextToken)
	return page, err
}

func (t groupRuleTarget) verifiedClient(ctx context.Context, budget int, open groupRuleFactory) (groupRuleClient, provider.Page, error) {
	if err := ctx.Err(); err != nil {
		return nil, provider.Page{}, err
	}
	if budget == 1 {
		return nil, provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: t.op, Message: "verifying the caller and reading one page requires two provider requests"}
	}
	client, err := open(ctx, t)
	if err != nil {
		return nil, provider.Page{}, err
	}
	account, err := client.identity(ctx)
	page := provider.Page{Requests: 1}
	if err == nil && account != t.account {
		err = &provider.Error{Code: "scope_not_allowed", Operation: t.op, Message: "cloud caller account does not match the configured account"}
	}
	return client, page, err
}

func (t groupRuleTarget) invalidResponse(message string) *provider.Error {
	return &provider.Error{Code: "invalid_provider_response", Operation: t.op, Message: message}
}

func (t groupRuleTarget) missingFields(group string) *provider.Error {
	return &provider.Error{Code: "missing_network_rule_data", Operation: t.op, ResourceID: group, Message: "cloud returned security group rules with missing or invalid fields"}
}

func (t groupRuleTarget) ruleRow(group, ruleID, nativeType string, attrs map[string]any) map[string]any {
	if ruleID == "" {
		// Some APIs have no stable rule ID. Hash normalized evidence, excluding comments and timestamps.
		encoded, _ := json.Marshal(attrs)
		ruleID = fmt.Sprintf("%s#%x", group, sha256.Sum256(encoded))
	}
	attrs["rule_id"], attrs["group_id"], attrs["enabled"] = ruleID, group, true
	row := newDeepDetailRow(t.cloud, t.profile, ruleID, ruleID, t.service, nativeType, "network", "network_rule", t.region, t.account)
	row["attributes"] = attrs
	return row
}

func securityGroupPeer(attrs map[string]any, addresses ...string) bool {
	prefixes, ok := networkCIDRs(addresses...)
	if !ok {
		return false
	}
	if len(prefixes) > 0 {
		attrs["peer_cidrs"] = prefixes
		if len(prefixes) == 1 {
			attrs["peer_cidr"] = prefixes[0]
		}
		if attrs["direction"] == "ingress" {
			attrs["any_source_address"] = anyNetworkAddress(prefixes)
		}
	}
	return true
}

func networkCIDRs(addresses ...string) ([]string, bool) {
	var prefixes []string
	for _, address := range addresses {
		if address == "" {
			continue
		}
		if addr, err := netip.ParseAddr(address); err == nil {
			address = netip.PrefixFrom(addr, addr.BitLen()).String()
		}
		prefix, err := netip.ParsePrefix(address)
		if err != nil {
			return nil, false
		}
		prefixes = append(prefixes, prefix.Masked().String())
	}
	return prefixes, true
}

func groupRuleError(op, providerCode string) *provider.Error {
	code := strings.ToLower(providerCode)
	err := &provider.Error{Code: "network_rule_api_error", Operation: op, Message: "cloud rejected the security group API request"}
	switch {
	case containsAny(code, "notfound", "notexist"):
		err.Code, err.Message = "not_found", "security group no longer exists"
	case containsAny(code, "invalidaccesskey", "authfailure", "invalidcredential", "expiredtoken", "signature"):
		err.Code, err.Message = "authentication_error", "cloud could not authenticate the security group request"
	case containsAny(code, "permission", "unauthorized", "forbidden", "accessdenied"):
		err.Code, err.Message = "permission_denied", "cloud denied the security group read"
	case containsAny(code, "throttl", "requestlimit", "timeout", "networkerror", "internalerror", "serviceunavailable"):
		err.Retryable = true
	}
	return err
}

func groupRuleTransportError(op string, err error) *provider.Error {
	result := groupRuleError(op, "")
	var networkError net.Error
	result.Retryable = errors.As(err, &networkError)
	return result
}

func ruleAction(action string) string {
	if action == "accept" {
		return "allow"
	}
	if action == "drop" {
		return "deny"
	}
	return action
}

func networkRulePortRows(row map[string]any, spans [][2]int) []map[string]any {
	if len(spans) == 0 {
		return []map[string]any{row}
	}
	rows := make([]map[string]any, 0, len(spans))
	for _, span := range spans {
		entry := maps.Clone(row)
		attrs := maps.Clone(row["attributes"].(map[string]any))
		attrs["port_from"], attrs["port_to"] = span[0], span[1]
		entry["attributes"] = attrs
		if len(spans) > 1 {
			entry["id"] = fmt.Sprintf("%s#%d-%d", row["id"], span[0], span[1])
		}
		rows = append(rows, entry)
	}
	return rows
}
