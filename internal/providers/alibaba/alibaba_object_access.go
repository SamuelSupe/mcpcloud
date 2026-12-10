package alibaba

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
)

var ossSourceVPC = regexp.MustCompile(`^vpc-[a-z0-9]{1,64}$`)

type ossAnonymousContext struct {
	ip           netip.Addr
	secure       bool
	hasTransport bool
	sourceVPC    string
}

func ossAnonymousRequestContext(req provider.NativeRequest, operation string) (ossAnonymousContext, error) {
	_, hasIP := req.Params["client_ip"]
	_, hasTransport := req.Params["transport"]
	_, hasVPC := req.Params["source_vpc"]
	if !hasIP && !hasTransport && !hasVPC {
		return ossAnonymousContext{}, nil
	}
	address, _ := shared.NativeLiteral(req.Params, "client_ip")
	transport, _ := shared.NativeLiteral(req.Params, "transport")
	sourceVPC, _ := shared.NativeLiteral(req.Params, "source_vpc")
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Zone() != "" || (transport != "http" && transport != "https") ||
		(hasVPC && sourceVPC != "public" && !ossSourceVPC.MatchString(sourceVPC)) {
		return ossAnonymousContext{}, &provider.Error{Code: "invalid_parameter", Operation: operation, Message: "expected a client IP, http or https, and optionally public or one exact source VPC ID"}
	}
	return ossAnonymousContext{ip: ip.Unmap(), secure: transport == "https", hasTransport: true, sourceVPC: sourceVPC}, nil
}

func collectOSSObjectAccess(ctx context.Context, page *provider.Page, req provider.NativeRequest, row map[string]any, client *oss.Client, account, bucket, key string, access ossAnonymousContext) {
	op, id := req.Operation, shared.StringValue(row["id"])
	attrs := row["attributes"].(map[string]any)
	state := attrs["evidence"].(map[string]any)
	state["policy"], state["public_access_block"], state["account_public_access_block"] = "not_collected", "not_collected", "not_collected"
	// Resource Directory control policies bound member RAM identities. This request has no identity.
	state["resource_directory_control_policy"] = "not_applicable"
	record := func(field, message string, err error) {
		state[field] = shared.StorageEvidenceState(err)
		if page.Incomplete == nil {
			page.Incomplete = shared.StorageAccessIssue(op, id, message, err)
		}
	}
	canRead := func() bool {
		if err := ctx.Err(); err != nil {
			if page.Incomplete == nil {
				page.Incomplete = shared.StorageAccessIssue(op, id, "OSS anonymous access evidence was interrupted", err)
			}
			return false
		}
		if req.RequestBudget == 0 || page.Requests < req.RequestBudget {
			page.Requests++
			return true
		}
		if page.Incomplete == nil {
			page.Incomplete = &provider.Error{Code: "query_budget_exceeded", Operation: op, ResourceID: id, Message: "request budget prevented full OSS anonymous access evidence"}
		}
		return false
	}

	decision := "unknown"
	var document struct {
		Version   string
		Statement []shared.StoragePolicyStatement
	}
	if canRead() {
		response, err := client.GetBucketPolicy(ctx, &oss.GetBucketPolicyRequest{Bucket: &bucket})
		var service *oss.ServiceError
		switch {
		case errors.As(err, &service) && service.Code == "NoSuchBucketPolicy" && service.StatusCode == http.StatusNotFound:
			state["policy"], decision = "not_configured", "no_match"
		case err != nil:
			record("policy", "could not read the OSS bucket policy", ossStorageError(ctx, op, err))
		case response == nil || len(response.Body) > 64<<10 || json.Unmarshal([]byte(response.Body), &document) != nil || document.Version != "1" || document.Statement == nil:
			record("policy", "OSS returned a missing or unsupported bucket policy", ossStorageError(ctx, op, nil))
		default:
			state["policy"] = "collected"
			decision = shared.EvaluateStoragePolicy(document.Statement, func(statement shared.StoragePolicyStatement) shared.TosPolicyMatch {
				return matchOSSAnonymousStatement(statement, account, bucket+"/"+key, access)
			})
		}
	}
	attrs["policy_decision"] = decision

	readBlock := func(field, evidence string, block ossBlockEvidence, issue *provider.Error) {
		state[evidence] = block.State
		if block.Value != nil {
			attrs[field] = *block.Value
		}
		if page.Incomplete == nil && issue != nil {
			page.Incomplete = issue
		}
	}
	if canRead() {
		response, err := client.GetBucketPublicAccessBlock(ctx, &oss.GetBucketPublicAccessBlockRequest{Bucket: &bucket})
		var cfg *oss.PublicAccessBlockConfiguration
		if response != nil {
			cfg = response.PublicAccessBlockConfiguration
		}
		block, issue := ossBlockState(ctx, op, bucket, cfg, err)
		readBlock("bucket_public_access_block", "public_access_block", block, issue)
	}
	if canRead() {
		block, issue := ossAccountBlock(ctx, client, account, op)
		readBlock("account_public_access_block", "account_public_access_block", block, issue)
	}

	bucketBlocked, accountBlocked := attrs["bucket_public_access_block"] == true, attrs["account_public_access_block"] == true
	blockedDecision := decision
	if (bucketBlocked || accountBlocked) && state["policy"] == "collected" && decision != "explicit_deny" {
		// Source-restricted grants can be classified as non-public by OSS and can survive Block Public Access.
		blockedDecision = shared.EvaluateStoragePolicy(document.Statement, func(statement shared.StoragePolicyStatement) shared.TosPolicyMatch {
			if ossUnrestrictedAllow(statement) {
				return shared.TosNoMatch
			}
			return matchOSSAnonymousStatement(statement, account, bucket+"/"+key, access)
		})
	}
	reason := ""
	switch {
	case decision == "explicit_deny":
		reason = "bucket_policy_explicit_deny"
	case bucketBlocked && blockedDecision == "no_match":
		reason = "bucket_public_access_block"
	case accountBlocked && blockedDecision == "no_match":
		reason = "account_public_access_block"
	case decision == "no_match" && attrs["acl_anonymous_read"] == false:
		reason = "no_applicable_policy_or_acl_grant"
	case attrs["bucket_public_access_block"] == false && attrs["account_public_access_block"] == false &&
		(decision == "allows" || decision == "no_match" && attrs["acl_anonymous_read"] == true):
		attrs["bucket_configuration_allows_anonymous_read"] = true
	}
	if reason != "" {
		attrs["bucket_configuration_allows_anonymous_read"], attrs["anonymous_read"] = false, false
		attrs["anonymous_read_denial_reason"], state["effective_access"] = reason, "collected"
	}
}

func ossUnrestrictedAllow(statement shared.StoragePolicyStatement) bool {
	if !strings.EqualFold(statement.Effect, "allow") || shared.HasRawJSONValue(statement.NotPrincipal) || len(statement.NotAction) != 0 || len(statement.NotResource) != 0 ||
		matchOSSAnonymousPrincipal(statement.Principal) != shared.TosMatch {
		return false
	}
	for operator, terms := range statement.Condition {
		if !strings.EqualFold(operator, "bool") || len(terms) != 1 {
			return false
		}
		for key := range terms {
			if !strings.EqualFold(key, "acs:SecureTransport") {
				return false
			}
		}
	}
	return true
}

func matchOSSAnonymousStatement(statement shared.StoragePolicyStatement, account, object string, access ossAnonymousContext) shared.TosPolicyMatch {
	if shared.HasRawJSONValue(statement.NotPrincipal) || len(statement.NotAction) != 0 || len(statement.NotResource) != 0 {
		return shared.TosUnknown
	}
	checks := []shared.TosPolicyMatch{
		matchOSSAnonymousPrincipal(statement.Principal),
		shared.MatchTOSPolicyPattern(statement.Action, nil, "oss:GetObject"),
		matchOSSObjectResource(statement.Resource, account, object),
	}
	for operator, terms := range statement.Condition {
		if len(terms) == 0 {
			checks = append(checks, shared.TosUnknown)
		}
		for key, value := range terms {
			checks = append(checks, matchOSSRequestCondition(operator, key, value, access))
		}
	}
	result := shared.TosMatch
	for _, check := range checks {
		if check == shared.TosNoMatch {
			return shared.TosNoMatch
		}
		if check == shared.TosUnknown {
			result = shared.TosUnknown
		}
	}
	return result
}

func matchOSSAnonymousPrincipal(raw json.RawMessage) shared.TosPolicyMatch {
	var principals shared.StoragePolicyValues
	if json.Unmarshal(raw, &principals) != nil || principals == nil {
		return shared.TosUnknown
	}
	// A literal empty principal list has the same meaning as a wildcard in OSS.
	if len(principals) == 0 {
		return shared.TosMatch
	}
	result := shared.TosNoMatch
	for _, principal := range principals {
		if principal == "*" {
			return shared.TosMatch
		}
		if shared.StoragePolicyAccountID.MatchString(principal) {
			continue
		}
		ram, ok := strings.CutPrefix(principal, "acs:ram::")
		account, identity, split := strings.Cut(ram, ":")
		if !ok || !split || !shared.StoragePolicyAccountID.MatchString(account) || identity == "" || strings.ContainsAny(identity, "*?") {
			result = shared.TosUnknown
		}
	}
	return result
}

func matchOSSObjectResource(resources []string, account, object string) shared.TosPolicyMatch {
	if len(resources) == 0 {
		return shared.TosUnknown
	}
	result := shared.TosNoMatch
	for _, resource := range resources {
		if resource == "*" {
			return shared.TosMatch
		}
		parts := strings.SplitN(resource, ":", 5)
		if len(parts) != 5 || parts[0] != "acs" || parts[1] != "oss" || parts[2] != "*" || (parts[3] != "*" && !shared.StoragePolicyAccountID.MatchString(parts[3])) {
			result = shared.TosUnknown
			continue
		}
		if parts[3] != "*" && parts[3] != account {
			continue
		}
		switch shared.MatchTOSPolicyPattern([]string{parts[4]}, nil, object) {
		case shared.TosMatch:
			return shared.TosMatch
		case shared.TosUnknown:
			result = shared.TosUnknown
		}
	}
	return result
}

func matchOSSRequestCondition(operator, key string, value any, access ossAnonymousContext) shared.TosPolicyMatch {
	switch strings.ToLower(key) {
	case "acs:securetransport":
		return shared.MatchTOSPolicyCondition(operator, "securetransport", value, access.ip, access.secure, access.hasTransport)
	case "acs:sourceip":
		if !access.ip.IsValid() {
			return shared.TosUnknown
		}
		values, ok := value.([]any)
		if !ok {
			values = []any{value}
		}
		sources := make([]any, 0, len(values))
		for _, term := range values {
			if s, ok := term.(string); ok && s == "*" {
				term = access.ip.String()
			}
			sources = append(sources, term)
		}
		return shared.MatchTOSPolicyCondition(operator, "sourceip", sources, access.ip, access.secure, access.hasTransport)
	case "acs:sourcevpc":
		return matchOSSRequestVPC(operator, value, access.sourceVPC)
	default:
		return shared.TosUnknown
	}
}

func matchOSSRequestVPC(operator string, value any, source string) shared.TosPolicyMatch {
	operator = strings.ToLower(operator)
	like := operator == "stringlike" || operator == "stringnotlike"
	if source == "" || (!like && operator != "stringequals" && operator != "stringnotequals") {
		return shared.TosUnknown
	}
	values, ok := value.([]any)
	if !ok {
		values = []any{value}
	}
	state := shared.TosNoMatch
	if len(values) == 0 {
		return shared.TosUnknown
	}
	for _, term := range values {
		text, ok := term.(string)
		if !ok || (!ossSourceVPC.MatchString(text) && !(like && text == "vpc-*")) {
			return shared.TosUnknown
		}
		if source != "public" && (text == "vpc-*" || text == source) {
			state = shared.TosMatch
		}
	}
	return shared.TosPolicyNegate(state, operator == "stringnotlike" || operator == "stringnotequals")
}
