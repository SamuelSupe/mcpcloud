package providers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"

	"github.com/volcengine/ve-tos-golang-sdk/v2/tos"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

func tosAnonymousPolicySpec() provider.Operation {
	params := detailParameters("bucket_name", "object_key", "client_ip", "transport")
	params["network_plane"] = tosPublicNetworkParameter()
	op := operation(provider.VolcengineAnonymousPolicyOperation, model.ProviderVolcengine, "tos", "Evaluate the bucket policy for an anonymous GetObject from an exact IP and transport", params)
	op.RequestsPerRead = 2
	return operationEvidence(op, "tos:ListBuckets tos:GetBucketPolicy", "attributes.policy_decision attributes.evidence")
}

func tosPublicNetworkParameter() map[string]any {
	return map[string]any{"type": "string", "description": "Optional public network context. The supported value is public"}
}

type tosAnonymousContext struct {
	ip            netip.Addr
	secure        bool
	publicNetwork bool
}

func tosAnonymousRequestContext(req provider.NativeRequest, op string) (tosAnonymousContext, error) {
	_, hasIP := req.Params["client_ip"]
	_, hasTransport := req.Params["transport"]
	_, hasNetwork := req.Params["network_plane"]
	if !hasIP && !hasTransport && !hasNetwork {
		return tosAnonymousContext{}, nil
	}
	ipText, _ := nativeLiteral(req.Params, "client_ip")
	transport, _ := nativeLiteral(req.Params, "transport")
	network, _ := nativeLiteral(req.Params, "network_plane")
	ip, err := netip.ParseAddr(ipText)
	if err != nil || ip.Zone() != "" || (transport != "http" && transport != "https") || (hasNetwork && network != "public") {
		return tosAnonymousContext{}, &provider.Error{Code: "invalid_parameter", Operation: op, Message: "expected a client IP, http or https, and optionally the public network plane"}
	}
	return tosAnonymousContext{ip: ip.Unmap(), secure: transport == "https", publicNetwork: network == "public"}, nil
}

func (a *volcengineAdapter) evaluateTOSAnonymousPolicy(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := tosAnonymousPolicySpec()
	key, err := objectACLKey(req, op)
	if err != nil {
		return provider.Page{}, err
	}
	name, _ := nativeLiteral(req.Params, "bucket_name")
	if !storageBucketName.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected an exact bucket name"}
	}
	access, err := tosAnonymousRequestContext(req, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	account, err := storageBucketAccount(a.profile, op.Service, op.Name, nil)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	buckets, err := a.ownedTOSBuckets(ctx, account, req.Region, op.Name)
	if err != nil {
		return page, err
	}
	bucket, err := ownedStorageBucket(buckets, a.profile.Regions, name, req.Region, op.Name)
	if err != nil {
		return page, err
	}
	if !storageEndpointRegion.MatchString(bucket.Region) {
		return page, &provider.Error{Code: "invalid_provider_response", Operation: op.Name, Message: "TOS bucket region could not be verified"}
	}
	client, err := openVolcengineTOSClient(a.profile, bucket.Region, op.Name, tos.WithHTTPTransport(http.DefaultTransport))
	if err != nil {
		return page, err
	}
	defer client.Close()
	page.Requests++
	decision, policyState, err := readTOSPolicyDecision(ctx, client, op.Name, name, key, access)
	if err != nil {
		return page, err
	}
	row := newDeepDetailRow(a.Provider(), a.name, "tos://"+name+"/"+key, key, op.Service, "TOS::Object", "storage", "object", bucket.Region, account)
	attrs := row["attributes"].(map[string]any)
	attrs["policy_decision"] = decision
	attrs["evidence"] = map[string]any{"policy": policyState, "effective_access": "not_collected", "public_access_block": "not_collected"}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	return page, nil
}

func readTOSPolicyDecision(ctx context.Context, client *tos.ClientV2, op, name, key string, access tosAnonymousContext) (decision, state string, err error) {
	result, err := client.GetBucketPolicyV2(ctx, &tos.GetBucketPolicyV2Input{Bucket: name})
	var api *tos.TosServerError
	var document struct{ Statement *[]storagePolicyStatement }
	switch {
	case errors.As(err, &api) && api.StatusCode == http.StatusNotFound && api.Code == "NoSuchBucketPolicy":
		return "no_match", "not_configured", nil
	case err != nil:
		err = tosStorageError(ctx, op, err)
		return "unknown", storageEvidenceState(err), err
	case result == nil || len(result.Policy) > 64<<10 || json.Unmarshal([]byte(result.Policy), &document) != nil || document.Statement == nil:
		return "unknown", "unavailable", &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "TOS bucket policy was missing or malformed"}
	}
	decision = evaluateStoragePolicy(*document.Statement, func(statement storagePolicyStatement) tosPolicyMatch {
		return matchTOSStatement(statement, "trn:tos:::"+name+"/"+key, access)
	})
	return decision, "collected", nil
}

func collectTOSObjectAccess(ctx context.Context, page *provider.Page, req provider.NativeRequest, row map[string]any, client *tos.ClientV2, bucket, key string, access tosAnonymousContext) {
	id := stringValue(row["id"])
	attrs := row["attributes"].(map[string]any)
	evidence := attrs["evidence"].(map[string]any)
	evidence["policy"], evidence["public_access_block"], attrs["policy_decision"] = "not_collected", "not_collected", "unknown"
	if err := ctx.Err(); err != nil {
		if page.Incomplete == nil {
			page.Incomplete = storageAccessIssue(req.Operation, id, "TOS access evidence was interrupted", err)
		}
		return
	}
	if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
		if page.Incomplete == nil {
			page.Incomplete = &provider.Error{Code: "query_budget_exceeded", Operation: req.Operation, ResourceID: id, Message: "request budget prevented TOS bucket policy evidence"}
		}
		return
	}
	page.Requests++
	decision, state, err := readTOSPolicyDecision(ctx, client, req.Operation, bucket, key, access)
	attrs["policy_decision"], evidence["policy"] = decision, state
	if err != nil {
		if page.Incomplete == nil {
			page.Incomplete = storageAccessIssue(req.Operation, id, "could not evaluate the TOS bucket policy", err)
		}
		return
	}
	reason := ""
	switch {
	case decision == "explicit_deny":
		reason = "bucket_policy_explicit_deny"
	case decision == "no_match" && attrs["acl_anonymous_read"] == false:
		reason = "no_applicable_policy_or_acl_grant"
	case decision == "allows" || decision == "no_match" && attrs["acl_anonymous_read"] == true:
		attrs["bucket_configuration_allows_anonymous_read"] = true
	}
	if reason != "" {
		attrs["bucket_configuration_allows_anonymous_read"], attrs["anonymous_read"] = false, false
		attrs["anonymous_read_denial_reason"], evidence["effective_access"] = reason, "collected"
	}
}

type tosPolicyMatch uint8

const (
	tosNoMatch tosPolicyMatch = iota
	tosMatch
	tosUnknown
)

func evaluateStoragePolicy(statements []storagePolicyStatement, matchStatement func(storagePolicyStatement) tosPolicyMatch) string {
	allow, unknownAllow, unknownDeny := false, false, false
	for _, statement := range statements {
		match := matchStatement(statement)
		if match == tosNoMatch {
			continue
		}
		switch strings.ToLower(statement.Effect) {
		case "deny":
			if match == tosMatch {
				return "explicit_deny"
			}
			unknownDeny = true
		case "allow":
			allow = allow || match == tosMatch
			unknownAllow = unknownAllow || match == tosUnknown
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

func matchTOSStatement(statement storagePolicyStatement, resource string, access tosAnonymousContext) tosPolicyMatch {
	raw := statement.Principal
	excludesPrincipal := len(statement.NotPrincipal) != 0
	if excludesPrincipal {
		if len(raw) != 0 {
			return tosUnknown
		}
		raw = statement.NotPrincipal
	}
	principals, err := storagePolicyPrincipals(raw)
	principalMatch := tosNoMatch
	if err != nil || len(principals) == 0 {
		principalMatch = tosUnknown
	}
	for _, principal := range principals {
		if principal == "*" {
			principalMatch = tosMatch
			break
		}
		if principal != "service" {
			account, _ := storagePrincipalAccount(model.ProviderVolcengine, principal)
			if account == "" {
				principalMatch = tosUnknown
			}
		}
	}
	matches := []tosPolicyMatch{
		tosPolicyNegate(principalMatch, excludesPrincipal),
		matchTOSPolicyPattern(statement.Action, statement.NotAction, "tos:GetObject"),
		matchTOSPolicyPattern(statement.Resource, statement.NotResource, resource),
	}
	for operator, terms := range statement.Condition {
		if len(terms) == 0 {
			matches = append(matches, tosUnknown)
		}
		for name, value := range terms {
			match := matchTOSPolicyCondition(operator, name, value, access.ip, access.secure)
			if access.publicNetwork && (strings.EqualFold(name, "tos:NetPlane") || strings.EqualFold(name, "NetPlane")) {
				match = matchTOSPublicNetwork(operator, value)
			}
			matches = append(matches, match)
		}
	}
	state := tosMatch
	for _, match := range matches {
		if match == tosNoMatch {
			return tosNoMatch
		}
		if match == tosUnknown {
			state = tosUnknown
		}
	}
	return state
}

func matchTOSPublicNetwork(operator string, value any) tosPolicyMatch {
	values, ok := value.([]any)
	if !ok {
		values = []any{value}
	}
	if len(values) != 1 || values[0] != "public" {
		return tosUnknown
	}
	switch strings.ToLower(operator) {
	case "stringequals":
		return tosMatch
	case "stringnotequals":
		return tosNoMatch
	default:
		return tosUnknown
	}
}

func tosPolicyNegate(match tosPolicyMatch, negate bool) tosPolicyMatch {
	if !negate || match == tosUnknown {
		return match
	}
	if match == tosMatch {
		return tosNoMatch
	}
	return tosMatch
}

func matchTOSPolicyPattern(includes, excludes []string, value string) tosPolicyMatch {
	if len(includes) > 0 && len(excludes) > 0 || len(includes) == 0 && len(excludes) == 0 {
		return tosUnknown
	}
	patterns, negate := includes, len(excludes) > 0
	if negate {
		patterns = excludes
	}
	state := tosNoMatch
	for _, pattern := range patterns {
		prefix, wildcard := strings.CutSuffix(pattern, "*")
		if strings.ContainsAny(prefix, "*?") || strings.Contains(prefix, "${") || pattern == "" {
			state = tosUnknown
		} else if wildcard && strings.HasPrefix(value, prefix) || !wildcard && value == pattern {
			return tosPolicyNegate(tosMatch, negate)
		}
	}
	return tosPolicyNegate(state, negate)
}

func matchTOSPolicyCondition(operator, name string, value any, ip netip.Addr, secure bool) tosPolicyMatch {
	operator, name = strings.ToLower(operator), strings.ToLower(name)
	values, ok := value.([]any)
	if !ok {
		values = []any{value}
	}
	state := tosNoMatch
	if len(values) == 0 {
		return tosUnknown
	}
	for _, term := range values {
		var matched bool
		switch {
		case operator == "bool" && (name == "securetransport" || name == "tos:securetransport"):
			switch v := term.(type) {
			case bool:
				matched = secure == v
			case string:
				if v != "true" && v != "false" {
					return tosUnknown
				}
				matched = secure == (v == "true")
			default:
				return tosUnknown
			}
		case (operator == "ipaddress" || operator == "notipaddress") && (name == "sourceip" || name == "tos:sourceip" || name == "volc:sourceip"):
			text, ok := term.(string)
			if !ok {
				return tosUnknown
			}
			if address, err := netip.ParseAddr(text); err == nil && address.Zone() == "" {
				matched = address.Unmap() == ip
			} else if prefix, err := netip.ParsePrefix(text); err == nil {
				if prefix.Addr().Is4In6() {
					return tosUnknown
				}
				matched = prefix.Contains(ip)
			} else {
				return tosUnknown
			}
		default:
			return tosUnknown
		}
		if matched {
			state = tosMatch
		}
	}
	return tosPolicyNegate(state, operator == "notipaddress")
}
