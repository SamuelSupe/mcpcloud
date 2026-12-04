package providers

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"

	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"mcpcloud/internal/provider"
)

func collectAWSObjectPolicy(ctx context.Context, req provider.NativeRequest, page *provider.Page, row map[string]any, cfg awsbase.Config, caller, account, bucket, key string, source netip.Addr, secure bool) {
	attrs := row["attributes"].(map[string]any)
	state := attrs["evidence"].(map[string]any)
	op, id := req.Operation, stringValue(row["id"])
	fail := func(err error) {
		state["policy"] = storageEvidenceState(err)
		if page.Incomplete == nil {
			page.Incomplete = storageAccessIssue(op, id, "could not complete S3 object policy evidence", err)
		}
	}
	budget := func() bool {
		if req.RequestBudget == 0 || page.Requests < req.RequestBudget {
			return true
		}
		if page.Incomplete == nil {
			page.Incomplete = awsStorageBudgetError(op, id, "request budget prevented S3 object policy evidence")
		}
		return false
	}
	deny := func(reason string) {
		attrs["anonymous_read"] = false
		attrs["anonymous_read_denial_reason"] = reason
		state["effective_access"] = "collected"
	}
	identity, err := arn.Parse(caller)
	if err != nil || identity.AccountID != account || identity.Partition == "" {
		fail(invalidDatabaseResponse(op, "STS did not provide the verified AWS partition"))
		return
	}
	state["policy"] = "unavailable"
	if !budget() {
		return
	}
	client := s3.NewFromConfig(cfg)
	page.Requests++
	policy, err := client.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{Bucket: &bucket, ExpectedBucketOwner: &account})
	decision := "no_match"
	switch {
	case awsS3OptionalConfigurationError(err, "NoSuchBucketPolicy"):
		state["policy"] = "not_configured"
	case err != nil:
		fail(awsStorageError(ctx, op, err))
		return
	default:
		if policy == nil {
			fail(invalidDatabaseResponse(op, "S3 omitted the bucket policy response"))
			return
		}
		var doc struct{ Statement []storagePolicyStatement }
		raw := awsbase.ToString(policy.Policy)
		if len(raw) > 64<<10 || json.Unmarshal([]byte(raw), &doc) != nil || doc.Statement == nil {
			fail(invalidDatabaseResponse(op, "S3 returned a missing or malformed bucket policy"))
			return
		}
		resource := "arn:" + identity.Partition + ":s3:::" + bucket + "/" + key
		decision = evaluateStoragePolicy(doc.Statement, func(statement storagePolicyStatement) tosPolicyMatch {
			return awsAnonymousObjectStatement(statement, resource, source, secure)
		})
		state["policy"] = "collected"
	}
	attrs["policy_decision"] = decision
	if decision == "explicit_deny" {
		deny("bucket_policy_explicit_deny")
		return
	}
	if decision != "no_match" {
		return
	}
	if attrs["acl_anonymous_read"] == false || attrs["object_ownership"] == "BucketOwnerEnforced" {
		deny("no_applicable_policy_or_acl_grant")
		return
	}
	if !budget() {
		return
	}
	page.Requests++
	output, err := client.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: &bucket, ExpectedBucketOwner: &account})
	var flags map[string]bool
	if output != nil && output.PublicAccessBlockConfiguration != nil {
		b := output.PublicAccessBlockConfiguration
		flags = storageBlockFlags(b.BlockPublicAcls, b.IgnorePublicAcls, b.BlockPublicPolicy, b.RestrictPublicBuckets)
	}
	block, issue := awsBlockEvidence(ctx, op, bucket, flags, err)
	state["public_access_block"] = block.State
	if issue != nil && page.Incomplete == nil {
		page.Incomplete = issue
	}
	if block.Flags["ignore_public_acls"] {
		deny("bucket_ignores_public_acls")
		return
	}
	if !budget() {
		return
	}
	page.Requests++
	accountBlock, issue := awsAccountPublicAccessBlock(ctx, cfg, account, op)
	state["account_public_access_block"] = accountBlock.State
	if issue != nil && page.Incomplete == nil {
		page.Incomplete = issue
	}
	if accountBlock.Flags["ignore_public_acls"] {
		deny("account_ignores_public_acls")
	}
}

func awsAnonymousObjectStatement(statement storagePolicyStatement, resource string, source netip.Addr, secure bool) tosPolicyMatch {
	if len(statement.NotPrincipal) != 0 {
		return tosUnknown
	}
	principalMatch := tosNoMatch
	var grouped map[string]storagePolicyValues
	if raw := statement.Principal; len(raw) > 0 && raw[0] == '{' {
		if err := json.Unmarshal(raw, &grouped); err != nil || len(grouped) == 0 {
			principalMatch = tosUnknown
		}
		for kind, names := range grouped {
			switch kind {
			case "AWS":
				for _, name := range names {
					switch {
					case name == "*":
						principalMatch = tosMatch
					case principalMatch != tosMatch && !awsAccountPattern.MatchString(name) && !arn.IsARN(name):
						principalMatch = tosUnknown
					}
				}
			case "Service", "Federated", "CanonicalUser":
			default:
				if principalMatch != tosMatch {
					principalMatch = tosUnknown
				}
			}
		}
	} else {
		var literal string
		if json.Unmarshal(statement.Principal, &literal) == nil && literal == "*" {
			principalMatch = tosMatch
		} else {
			principalMatch = tosUnknown
		}
	}
	lower := func(actions []string) []string {
		result := make([]string, len(actions))
		for i, action := range actions {
			result[i] = strings.ToLower(action)
		}
		return result
	}
	checks := []tosPolicyMatch{
		principalMatch,
		matchTOSPolicyPattern(lower(statement.Action), lower(statement.NotAction), "s3:getobject"),
		matchTOSPolicyPattern(statement.Resource, statement.NotResource, resource),
	}
	for operator, fields := range statement.Condition {
		if len(fields) == 0 {
			checks = append(checks, tosUnknown)
		}
		for key, value := range fields {
			switch strings.ToLower(key) {
			case "aws:sourceip", "aws:securetransport":
				checks = append(checks, matchTOSPolicyCondition(operator, key[4:], value, source, secure))
			default:
				checks = append(checks, tosUnknown)
			}
		}
	}
	result := tosMatch
	for _, check := range checks {
		if check == tosNoMatch {
			return tosNoMatch
		}
		if check == tosUnknown {
			result = tosUnknown
		}
	}
	return result
}
