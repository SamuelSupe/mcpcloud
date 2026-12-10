package shared

import (
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"net/netip"
	"strings"
)

func TosAnonymousPolicySpec() provider.Operation {
	params := DetailParameters("bucket_name", "object_key", "client_ip", "transport")
	params["network_plane"] = TosPublicNetworkParameter()
	op := Operation(provider.VolcengineAnonymousPolicyOperation, model.ProviderVolcengine, "tos", "Evaluate the bucket policy for an anonymous GetObject from an exact IP and transport", params)
	op.RequestsPerRead = 2
	return OperationEvidence(op, "tos:ListBuckets tos:GetBucketPolicy", "attributes.policy_decision attributes.evidence")
}

func TosPublicNetworkParameter() map[string]any {
	return map[string]any{"type": "string", "description": "Optional public network context. The supported value is public"}
}

type TosAnonymousContext struct {
	Ip            netip.Addr
	Secure        bool
	HasTransport  bool
	PublicNetwork bool
}

func TosAnonymousRequestContext(req provider.NativeRequest, op string) (TosAnonymousContext, error) {
	_, hasIP := req.Params["client_ip"]
	_, hasTransport := req.Params["transport"]
	_, hasNetwork := req.Params["network_plane"]
	if !hasIP && !hasTransport && !hasNetwork {
		return TosAnonymousContext{}, nil
	}
	ipText, _ := NativeLiteral(req.Params, "client_ip")
	transport, _ := NativeLiteral(req.Params, "transport")
	network, _ := NativeLiteral(req.Params, "network_plane")
	ip, err := netip.ParseAddr(ipText)
	if err != nil || ip.Zone() != "" || (transport != "http" && transport != "https") || (hasNetwork && network != "public") {
		return TosAnonymousContext{}, &provider.Error{Code: "invalid_parameter", Operation: op, Message: "expected a client IP, http or https, and optionally the public network plane"}
	}
	return TosAnonymousContext{Ip: ip.Unmap(), Secure: transport == "https", HasTransport: true, PublicNetwork: network == "public"}, nil
}

type TosPolicyMatch uint8

const (
	TosNoMatch TosPolicyMatch = iota
	TosMatch
	TosUnknown
)

func EvaluateStoragePolicy(statements []StoragePolicyStatement, matchStatement func(StoragePolicyStatement) TosPolicyMatch) string {
	allow, unknownAllow, unknownDeny := false, false, false
	for _, statement := range statements {
		match := matchStatement(statement)
		if match == TosNoMatch {
			continue
		}
		switch strings.ToLower(statement.Effect) {
		case "deny":
			if match == TosMatch {
				return "explicit_deny"
			}
			unknownDeny = true
		case "allow":
			allow = allow || match == TosMatch
			unknownAllow = unknownAllow || match == TosUnknown
		default:
			unknownDeny = true
		}
	}
	if unknownDeny {
		return "unknown"
	}
	if allow {
		return "allows"
	}
	if unknownAllow {
		return "unknown"
	}
	return "no_match"
}

func MatchTOSStatement(statement StoragePolicyStatement, resource string, access TosAnonymousContext) TosPolicyMatch {
	raw := statement.Principal
	excludesPrincipal := HasRawJSONValue(statement.NotPrincipal)
	if excludesPrincipal {
		if HasRawJSONValue(raw) {
			return TosUnknown
		}
		raw = statement.NotPrincipal
	}
	principals, err := StoragePolicyPrincipals(raw)
	principalMatch := TosNoMatch
	if err != nil || len(principals) == 0 {
		principalMatch = TosUnknown
	}
	for _, principal := range principals {
		if principal == "*" {
			principalMatch = TosMatch
			break
		}
		if principal != "service" {
			account, _ := StoragePrincipalAccount(model.ProviderVolcengine, principal)
			if account == "" {
				principalMatch = TosUnknown
			}
		}
	}
	lowerSlice := func(values []string) []string {
		if len(values) == 0 {
			return nil
		}
		out := make([]string, len(values))
		for i, v := range values {
			out[i] = strings.ToLower(v)
		}
		return out
	}
	matches := []TosPolicyMatch{
		TosPolicyNegate(principalMatch, excludesPrincipal),
		MatchTOSPolicyPattern(lowerSlice(statement.Action), lowerSlice(statement.NotAction), "tos:getobject"),
		MatchTOSPolicyPattern(statement.Resource, statement.NotResource, resource),
	}
	for operator, terms := range statement.Condition {
		if len(terms) == 0 {
			matches = append(matches, TosUnknown)
		}
		for name, value := range terms {
			match := MatchTOSPolicyCondition(operator, name, value, access.Ip, access.Secure, access.HasTransport)
			if access.PublicNetwork && (strings.EqualFold(name, "tos:NetPlane") || strings.EqualFold(name, "NetPlane")) {
				match = MatchTOSPublicNetwork(operator, value)
			}
			matches = append(matches, match)
		}
	}
	state := TosMatch
	for _, match := range matches {
		if match == TosNoMatch {
			return TosNoMatch
		}
		if match == TosUnknown {
			state = TosUnknown
		}
	}
	return state
}

func MatchTOSPublicNetwork(operator string, value any) TosPolicyMatch {
	values, ok := value.([]any)
	if !ok {
		values = []any{value}
	}
	if len(values) != 1 || values[0] != "public" {
		return TosUnknown
	}
	switch strings.ToLower(operator) {
	case "stringequals":
		return TosMatch
	case "stringnotequals":
		return TosNoMatch
	default:
		return TosUnknown
	}
}

func TosPolicyNegate(match TosPolicyMatch, negate bool) TosPolicyMatch {
	if !negate || match == TosUnknown {
		return match
	}
	if match == TosMatch {
		return TosNoMatch
	}
	return TosMatch
}

func MatchTOSPolicyPattern(includes, excludes []string, value string) TosPolicyMatch {
	if len(includes) > 0 && len(excludes) > 0 || len(includes) == 0 && len(excludes) == 0 {
		return TosUnknown
	}
	patterns, negate := includes, len(excludes) > 0
	if negate {
		patterns = excludes
	}
	state := TosNoMatch
	for _, pattern := range patterns {
		prefix, wildcard := strings.CutSuffix(pattern, "*")
		if strings.ContainsAny(prefix, "*?") || strings.Contains(prefix, "${") || pattern == "" {
			state = TosUnknown
		} else if wildcard && strings.HasPrefix(value, prefix) || !wildcard && value == pattern {
			return TosPolicyNegate(TosMatch, negate)
		}
	}
	return TosPolicyNegate(state, negate)
}

func MatchTOSPolicyCondition(operator, name string, value any, ip netip.Addr, secure, hasTransport bool) TosPolicyMatch {
	operator, name = strings.ToLower(operator), strings.ToLower(name)
	values, ok := value.([]any)
	if !ok {
		values = []any{value}
	}
	state := TosNoMatch
	if len(values) == 0 {
		return TosUnknown
	}
	for _, term := range values {
		var matched bool
		switch {
		case operator == "bool" && (name == "securetransport" || name == "tos:securetransport"):
			if !hasTransport {
				return TosUnknown
			}
			switch v := term.(type) {
			case bool:
				matched = secure == v
			case string:
				if v != "true" && v != "false" {
					return TosUnknown
				}
				matched = secure == (v == "true")
			default:
				return TosUnknown
			}
		case (operator == "ipaddress" || operator == "notipaddress") && (name == "sourceip" || name == "tos:sourceip" || name == "volc:sourceip"):
			if !ip.IsValid() {
				return TosUnknown
			}
			text, ok := term.(string)
			if !ok {
				return TosUnknown
			}
			if address, err := netip.ParseAddr(text); err == nil && address.Zone() == "" {
				matched = address.Unmap() == ip.Unmap()
			} else if prefix, err := netip.ParsePrefix(text); err == nil {
				if prefix.Addr().Is4In6() {
					return TosUnknown
				}
				matched = prefix.Contains(ip.Unmap())
			} else {
				return TosUnknown
			}
		default:
			return TosUnknown
		}
		if matched {
			state = TosMatch
		}
	}
	return TosPolicyNegate(state, operator == "notipaddress")
}
