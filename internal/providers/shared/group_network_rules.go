package shared

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/lazyregexp"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"maps"
	"net"
	"net/netip"
	"strings"
)

const SecurityGroupBatch = 25

var SecurityGroupID = lazyregexp.New(`^sg-[a-zA-Z0-9-]{1,120}$`)

type GroupRuleTarget struct {
	Profile, Account, Region, Op, Service string
	Cloud                                 model.Provider
}

type GroupRuleClient interface {
	Identity(context.Context) (string, error)
	Groups(context.Context, string) ([]string, string, error)
	Rules(context.Context, string, string, int) (provider.Page, error)
}

type GroupRuleFactory func(context.Context, GroupRuleTarget) (GroupRuleClient, error)

func NetworkServiceAllowed(profile config.Profile, service string) bool {
	return len(profile.Services) == 0 || StringIn(profile.Services, "*") || StringIn(profile.Services, "network") || StringIn(profile.Services, service)
}

func GroupRulesConfigured(profile config.Profile, service string) bool {
	return len(profile.Scopes.Accounts) == 1 && NetworkServiceAllowed(profile, service)
}

func NewGroupRuleTarget(adapter provider.Adapter, profile config.Profile, service, operation, requestedRegion string, requestedAccounts []string) (GroupRuleTarget, error) {
	if !NetworkServiceAllowed(profile, service) {
		return GroupRuleTarget{}, &provider.Error{Code: "scope_not_allowed", Operation: operation, Message: "profile services do not allow network rule reads"}
	}
	if _, err := RestrictValues(profile.Scopes.Accounts, requestedAccounts, operation, "account"); err != nil {
		return GroupRuleTarget{}, err
	}
	account, err := SingleDetailAccount(profile, operation)
	if err != nil {
		return GroupRuleTarget{}, err
	}
	region, err := ExactDetailRegion(requestedRegion, profile.Regions, operation)
	return GroupRuleTarget{Profile: adapter.Profile(), Account: account, Region: region, Op: operation, Service: service, Cloud: adapter.Provider()}, err
}

type GroupRuleWalk struct {
	Groups                  []string
	InventoryPage, RulePage string
}

func (t GroupRuleTarget) Query(ctx context.Context, req provider.QueryRequest, open GroupRuleFactory) (provider.Page, error) {
	scope := NetworkRuleCursor{Profile: t.Profile, Scope: t.Account, Region: t.Region, Operation: t.Op + ".query"}
	var walk GroupRuleWalk
	if req.PageToken != "" {
		raw, err := scope.Decode(req.PageToken)
		if err != nil || json.Unmarshal([]byte(raw), &walk) != nil || len(walk.Groups) > SecurityGroupBatch || (len(walk.Groups) == 0 && (walk.InventoryPage == "" || walk.RulePage != "")) {
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: t.Op, Message: "invalid security group scan cursor"}
		}
	}
	client, page, err := t.VerifiedClient(ctx, req.RequestBudget, open)
	if err != nil {
		return page, err
	}
	page.Requests++
	if len(walk.Groups) == 0 {
		groups, next, err := client.Groups(ctx, walk.InventoryPage)
		if err != nil {
			return page, err
		}
		if len(groups) > SecurityGroupBatch || (next != "" && next == walk.InventoryPage) {
			return page, t.InvalidResponse("invalid security group inventory pagination")
		}
		seen := map[string]bool{}
		for _, id := range groups {
			if !SecurityGroupID.MatchString(id) || seen[id] {
				return page, t.InvalidResponse("missing, malformed or duplicate security group ID")
			}
			seen[id] = true
		}
		walk.Groups, walk.InventoryPage = groups, next
		page.Scanned = len(groups)
	} else {
		id := walk.Groups[0]
		rules, err := client.Rules(ctx, id, walk.RulePage, req.Limit)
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
				page.Incomplete = &provider.Error{Code: "invalid_provider_response", Operation: t.Op, ResourceID: id, Message: "security group rule pagination repeated its token"}
			} else {
				walk.RulePage = rules.NextToken
				if walk.RulePage != "" {
					raw, _ := json.Marshal(walk)
					page.NextToken = scope.Encode(string(raw))
					return page, nil
				}
			}
		}
		walk.Groups, walk.RulePage = walk.Groups[1:], ""
	}
	if len(walk.Groups) > 0 || walk.InventoryPage != "" {
		raw, _ := json.Marshal(walk)
		page.NextToken = scope.Encode(string(raw))
	}
	return page, nil
}

func (t GroupRuleTarget) Native(ctx context.Context, req provider.NativeRequest, pageable bool, open GroupRuleFactory) (provider.Page, error) {
	if err := (provider.Operation{Name: t.Op, Parameters: DetailParameters("security_group_id")}).ValidateParams(req.Params); err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: t.Op, Message: err.Error()}
	}
	id, _ := req.Params["security_group_id"].(string)
	if !SecurityGroupID.MatchString(id) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: t.Op, Message: "security_group_id must identify one security group"}
	}
	if !pageable && req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "cursor_not_supported", Operation: t.Op, Message: "this cloud returns all rules for one group in one response"}
	}
	scope := NetworkRuleCursor{Profile: t.Profile, Scope: t.Account + "/" + id, Region: t.Region, Operation: t.Op}
	next, err := scope.Decode(req.PageToken)
	if err != nil {
		return provider.Page{}, err
	}
	client, page, err := t.VerifiedClient(ctx, req.RequestBudget, open)
	if err != nil {
		return page, err
	}
	page, err = client.Rules(ctx, id, next, req.Limit)
	page.Requests = 2
	page.NextToken = scope.Encode(page.NextToken)
	return page, err
}

func (t GroupRuleTarget) VerifiedClient(ctx context.Context, budget int, open GroupRuleFactory) (GroupRuleClient, provider.Page, error) {
	if err := ctx.Err(); err != nil {
		return nil, provider.Page{}, err
	}
	if budget == 1 {
		return nil, provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: t.Op, Message: "verifying the caller and reading one page requires two provider requests"}
	}
	client, err := open(ctx, t)
	if err != nil {
		return nil, provider.Page{}, err
	}
	account, err := client.Identity(ctx)
	page := provider.Page{Requests: 1}
	if err == nil && account != t.Account {
		err = &provider.Error{Code: "scope_not_allowed", Operation: t.Op, Message: "cloud caller account does not match the configured account"}
	}
	return client, page, err
}

func (t GroupRuleTarget) InvalidResponse(message string) *provider.Error {
	return &provider.Error{Code: "invalid_provider_response", Operation: t.Op, Message: message}
}

func (t GroupRuleTarget) MissingFields(group string) *provider.Error {
	return &provider.Error{Code: "missing_network_rule_data", Operation: t.Op, ResourceID: group, Message: "cloud returned security group rules with missing or invalid fields"}
}

func (t GroupRuleTarget) RuleRow(group, ruleID, nativeType string, attrs map[string]any) map[string]any {
	if ruleID == "" {
		// Some APIs have no stable rule ID. Hash normalized evidence, excluding comments and timestamps.
		encoded, _ := json.Marshal(attrs)
		ruleID = fmt.Sprintf("%s#%x", group, sha256.Sum256(encoded))
	}
	attrs["rule_id"], attrs["group_id"], attrs["enabled"] = ruleID, group, true
	row := NewDeepDetailRow(t.Cloud, t.Profile, ruleID, ruleID, t.Service, nativeType, "network", "network_rule", t.Region, t.Account)
	row["attributes"] = attrs
	return row
}

func SecurityGroupPeer(attrs map[string]any, addresses ...string) bool {
	prefixes, ok := NetworkCIDRs(addresses...)
	if !ok {
		return false
	}
	if len(prefixes) > 0 {
		attrs["peer_cidrs"] = prefixes
		if len(prefixes) == 1 {
			attrs["peer_cidr"] = prefixes[0]
		}
		if attrs["direction"] == "ingress" {
			attrs["any_source_address"] = AnyNetworkAddress(prefixes)
		}
	}
	return true
}

func NetworkCIDRs(addresses ...string) ([]string, bool) {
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

func GroupRuleError(op, providerCode string) *provider.Error {
	code := strings.ToLower(providerCode)
	err := &provider.Error{Code: "network_rule_api_error", Operation: op, Message: "cloud rejected the security group API request"}
	switch {
	case ContainsAny(code, "notfound", "notexist"):
		err.Code, err.Message = "not_found", "security group no longer exists"
	case ContainsAny(code, "invalidaccesskey", "authfailure", "invalidcredential", "expiredtoken", "signature"):
		err.Code, err.Message = "authentication_error", "cloud could not authenticate the security group request"
	case ContainsAny(code, "permission", "unauthorized", "forbidden", "accessdenied"):
		err.Code, err.Message = "permission_denied", "cloud denied the security group read"
	case ContainsAny(code, "throttl", "requestlimit", "timeout", "networkerror", "internalerror", "serviceunavailable"):
		err.Retryable = true
	}
	return err
}

func GroupRuleTransportError(op string, err error) *provider.Error {
	result := GroupRuleError(op, "")
	var networkError net.Error
	result.Retryable = errors.As(err, &networkError)
	return result
}

func RuleAction(action string) string {
	if action == "accept" {
		return "allow"
	}
	if action == "drop" {
		return "deny"
	}
	return action
}

func NetworkRulePortRows(row map[string]any, spans [][2]int) []map[string]any {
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
