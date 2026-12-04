package providers

import (
	"encoding/json"
	"strings"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

func matchObjectRequestPolicy(cloud model.Provider, st storagePolicyStatement, object string, access tosAnonymousContext, source map[string]any) tosPolicyMatch {
	principal := tosUnknown
	if len(st.NotPrincipal) == 0 {
		var groups map[string]storagePolicyValues
		var literal string
		if json.Unmarshal(st.Principal, &literal) == nil && literal == "*" {
			principal = tosMatch
		} else if json.Unmarshal(st.Principal, &groups) == nil && len(groups) > 0 {
			principal = tosNoMatch
			for kind, members := range groups {
				if strings.EqualFold(kind, "service") {
					continue
				}
				if !(cloud == model.ProviderTencent && strings.EqualFold(kind, "qcs") || cloud == model.ProviderHuawei && strings.EqualFold(kind, "ID")) || len(members) == 0 {
					principal = tosUnknown
					continue
				}
				for _, m := range members {
					if m == "*" || cloud == model.ProviderTencent && m == "qcs::cam::anyone:anyone" {
						principal = tosMatch
						break
					}
				}
				if principal == tosMatch {
					break
				}
			}
		}
	}
	actions := func(values []string) []string {
		normalized := make([]string, len(values))
		for i, v := range values {
			if cloud == model.ProviderTencent {
				v = strings.TrimPrefix(v, "name/")
			} else if after, ok := strings.CutPrefix(strings.ToLower(v), "obs:object:"); ok {
				v = after
			}
			if cloud == model.ProviderHuawei {
				v = strings.ToLower(v)
			}
			normalized[i] = v
		}
		return normalized
	}
	action := "getobject"
	if cloud == model.ProviderTencent {
		action = "cos:GetObject"
	}
	matches := []tosPolicyMatch{principal, matchTOSPolicyPattern(actions(st.Action), actions(st.NotAction), action), matchTOSPolicyPattern(st.Resource, st.NotResource, object)}
	for op, terms := range st.Condition {
		if len(terms) == 0 {
			matches = append(matches, tosUnknown)
		}
		for name, value := range terms {
			condition := tosUnknown
			key, operator := strings.ToLower(name), strings.ToLower(op)
			if cloud == model.ProviderHuawei {
				switch key {
				case "g:sourceip", "sourceip":
					condition = matchTOSPolicyCondition(operator, "sourceip", value, access.ip, access.secure)
				case "sourcevpc", "g:sourcevpc", "sourcevpce", "g:sourcevpce":
					param := "source_vpc"
					if strings.HasSuffix(key, "vpce") {
						param = "source_vpce"
					}
					id, _ := source[param].(string)
					condition = matchOBSNetworkCondition(operator, value, id)
				case "g:securetransport", "securetransport":
					condition = matchTOSPolicyCondition(operator, "securetransport", value, access.ip, access.secure)
				}
			} else {
				switch {
				case key == "qcs:ip" && operator == "ip_equal":
					condition = matchTOSPolicyCondition("ipaddress", "sourceip", value, access.ip, access.secure)
				case key == "qcs:ip" && operator == "ip_not_equal":
					condition = matchTOSPolicyCondition("notipaddress", "sourceip", value, access.ip, access.secure)
				case key == "cos:secure-transport" && operator == "bool_equal":
					condition = matchTOSPolicyCondition("bool", "securetransport", value, access.ip, access.secure)
				}
			}
			matches = append(matches, condition)
		}
	}
	result := tosMatch
	for _, m := range matches {
		if m == tosNoMatch {
			return tosNoMatch
		}
		if m == tosUnknown {
			result = tosUnknown
		}
	}
	return result
}

func collectObjectRequestBudget(page *provider.Page, req provider.NativeRequest) error {
	if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
		return &provider.Error{Code: "query_budget_exceeded", Operation: req.Operation}
	}
	page.Requests++
	return nil
}

func objectRequestIssue(page *provider.Page, req provider.NativeRequest, state map[string]any, field string, err error) {
	issue := storageAccessIssue(req.Operation, page.Rows[0]["id"].(string), "could not verify object access "+field, err)
	if page.Incomplete == nil {
		page.Incomplete = issue
	}
	state[field] = storageEvidenceState(issue)
}

func recordObjectRequestDecision(attrs map[string]any, decision string, acl bool, aclKnown bool) {
	attrs["policy_decision"] = decision
	state := attrs["evidence"].(map[string]any)
	switch {
	case decision == "explicit_deny":
		attrs["anonymous_read"], attrs["anonymous_read_denial_reason"], state["effective_access"] = false, "explicit_policy_deny", "collected"
	case decision == "allows" || decision == "no_match" && aclKnown:
		allow := decision == "allows" || acl
		attrs["bucket_configuration_allows_anonymous_read"] = allow
		if !allow {
			attrs["anonymous_read"], state["effective_access"] = false, "collected"
		}
	}
}
