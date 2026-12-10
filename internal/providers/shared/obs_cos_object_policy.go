package shared

import (
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"strings"
)

func MatchObjectRequestPolicy(cloud model.Provider, st StoragePolicyStatement, object string, access TosAnonymousContext, source map[string]any) TosPolicyMatch {
	principal := TosUnknown
	if !HasRawJSONValue(st.NotPrincipal) {
		var groups map[string]StoragePolicyValues
		var literal string
		if json.Unmarshal(st.Principal, &literal) == nil && literal == "*" {
			principal = TosMatch
		} else if json.Unmarshal(st.Principal, &groups) == nil && len(groups) > 0 {
			hasUnknown := false
			matched := false
			for kind, members := range groups {
				if strings.EqualFold(kind, "service") {
					continue
				}
				if !(cloud == model.ProviderTencent && strings.EqualFold(kind, "qcs") || cloud == model.ProviderHuawei && strings.EqualFold(kind, "ID")) || len(members) == 0 {
					hasUnknown = true
					continue
				}
				for _, m := range members {
					if m == "*" || cloud == model.ProviderTencent && strings.EqualFold(m, "qcs::cam::anyone:anyone") {
						matched = true
						break
					}
					if !isKnownNonAnonymousPrincipal(cloud, m) {
						hasUnknown = true
					}
				}
				if matched {
					break
				}
			}
			switch {
			case matched:
				principal = TosMatch
			case hasUnknown:
				principal = TosUnknown
			default:
				principal = TosNoMatch
			}
		}
	}
	actions := func(values []string) []string {
		normalized := make([]string, len(values))
		for i, v := range values {
			v = strings.ToLower(v)
			if cloud == model.ProviderTencent {
				v = strings.TrimPrefix(v, "name/")
			} else if cloud == model.ProviderHuawei {
				if v != "" && v != "*" && !strings.Contains(v, ":") {
					v = "obs:object:" + v
				} else if after, ok := strings.CutPrefix(v, "obs:"); ok && !strings.Contains(after, ":") && after != "" {
					// Wildcards like obs:* or obs:o* match obs:object:getobject directly;
					// 2-segment S3-style actions like obs:GetObject normalize into obs:object:.
					if !strings.HasPrefix("obs:object:getobject", strings.TrimSuffix(v, "*")) {
						v = "obs:object:" + after
					}
				}
			}
			normalized[i] = v
		}
		return normalized
	}
	action := "obs:object:getobject"
	if cloud == model.ProviderTencent {
		action = "cos:getobject"
	}
	matches := []TosPolicyMatch{principal, MatchTOSPolicyPattern(actions(st.Action), actions(st.NotAction), action), MatchTOSPolicyPattern(st.Resource, st.NotResource, object)}
	for op, terms := range st.Condition {
		if len(terms) == 0 {
			matches = append(matches, TosUnknown)
		}
		for name, value := range terms {
			condition := TosUnknown
			key, operator := strings.ToLower(name), strings.ToLower(op)
			if cloud == model.ProviderHuawei {
				switch key {
				case "g:sourceip", "sourceip":
					condition = MatchTOSPolicyCondition(operator, "sourceip", value, access.Ip, access.Secure, access.HasTransport)
				case "sourcevpc", "g:sourcevpc", "sourcevpce", "g:sourcevpce":
					param := "source_vpc"
					if strings.HasSuffix(key, "vpce") {
						param = "source_vpce"
					}
					id, _ := source[param].(string)
					condition = MatchOBSNetworkCondition(operator, value, id)
				case "g:securetransport", "securetransport":
					condition = MatchTOSPolicyCondition(operator, "securetransport", value, access.Ip, access.Secure, access.HasTransport)
				}
			} else {
				switch {
				case key == "qcs:ip" && operator == "ip_equal":
					condition = MatchTOSPolicyCondition("ipaddress", "sourceip", value, access.Ip, access.Secure, access.HasTransport)
				case key == "qcs:ip" && operator == "ip_not_equal":
					condition = MatchTOSPolicyCondition("notipaddress", "sourceip", value, access.Ip, access.Secure, access.HasTransport)
				case key == "cos:secure-transport" && operator == "bool_equal":
					condition = MatchTOSPolicyCondition("bool", "securetransport", value, access.Ip, access.Secure, access.HasTransport)
				}
			}
			matches = append(matches, condition)
		}
	}
	result := TosMatch
	for _, m := range matches {
		if m == TosNoMatch {
			return TosNoMatch
		}
		if m == TosUnknown {
			result = TosUnknown
		}
	}
	return result
}

func isKnownNonAnonymousPrincipal(cloud model.Provider, member string) bool {
	if member == "" || strings.ContainsAny(member, " \t\r\n") {
		return false
	}
	switch cloud {
	case model.ProviderTencent:
		account, all := StoragePrincipalAccount(model.ProviderTencent, member)
		return !all && account != ""
	case model.ProviderHuawei:
		// Huawei OBS authenticated principals have form domain/<domain-id> or
		// domain/<domain-id>:user/<user-id-or-star> (or :agency/<name>). Reject
		// wildcards in the domain ID or unrecognized forms so evaluation fails closed.
		lower := strings.ToLower(member)
		rest, ok := strings.CutPrefix(lower, "domain/")
		if !ok {
			return false
		}
		domainID, suffix, hasSuffix := strings.Cut(rest, ":")
		if domainID == "" || strings.ContainsAny(domainID, "*?/") {
			return false
		}
		if hasSuffix && suffix == "" {
			return false
		}
		return true
	default:
		return false
	}
}

func CollectObjectRequestBudget(page *provider.Page, req provider.NativeRequest) error {
	if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
		return &provider.Error{Code: "query_budget_exceeded", Operation: req.Operation}
	}
	page.Requests++
	return nil
}

func ObjectRequestIssue(page *provider.Page, req provider.NativeRequest, state map[string]any, field string, err error) {
	issue := StorageAccessIssue(req.Operation, page.Rows[0]["id"].(string), "could not verify object access "+field, err)
	if page.Incomplete == nil {
		page.Incomplete = issue
	}
	state[field] = StorageEvidenceState(issue)
}

func RecordObjectRequestDecision(attrs map[string]any, decision string, acl bool, aclKnown bool) {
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
