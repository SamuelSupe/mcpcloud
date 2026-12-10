package volcengine

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/volcengine/ve-tos-golang-sdk/v2/tos"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
)

func (a *volcengineAdapter) evaluateTOSAnonymousPolicy(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := shared.TosAnonymousPolicySpec()
	key, err := shared.ObjectACLKey(req, op)
	if err != nil {
		return provider.Page{}, err
	}
	name, _ := shared.NativeLiteral(req.Params, "bucket_name")
	if !shared.StorageBucketName.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected an exact bucket name"}
	}
	access, err := shared.TosAnonymousRequestContext(req, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	account, err := shared.StorageBucketAccount(a.profile, op.Service, op.Name, nil)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	buckets, err := a.ownedTOSBuckets(ctx, account, req.Region, op.Name)
	if err != nil {
		return page, err
	}
	bucket, err := shared.OwnedStorageBucket(buckets, a.profile.Regions, name, req.Region, op.Name)
	if err != nil {
		return page, err
	}
	if !shared.StorageEndpointRegion.MatchString(bucket.Region) {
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
	row := shared.NewDeepDetailRow(a.Provider(), a.name, "tos://"+name+"/"+key, key, op.Service, "TOS::Object", "storage", "object", bucket.Region, account)
	attrs := row["attributes"].(map[string]any)
	attrs["policy_decision"] = decision
	attrs["evidence"] = map[string]any{"policy": policyState, "effective_access": "not_collected", "public_access_block": "not_collected"}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	return page, nil
}

func readTOSPolicyDecision(ctx context.Context, client *tos.ClientV2, op, name, key string, access shared.TosAnonymousContext) (decision, state string, err error) {
	result, err := client.GetBucketPolicyV2(ctx, &tos.GetBucketPolicyV2Input{Bucket: name})
	var api *tos.TosServerError
	var document struct {
		Statement *[]shared.StoragePolicyStatement
	}
	switch {
	case errors.As(err, &api) && api.StatusCode == http.StatusNotFound && api.Code == "NoSuchBucketPolicy":
		return "no_match", "not_configured", nil
	case err != nil:
		err = tosStorageError(ctx, op, err)
		return "unknown", shared.StorageEvidenceState(err), err
	case result == nil || len(result.Policy) > 64<<10 || json.Unmarshal([]byte(result.Policy), &document) != nil || document.Statement == nil:
		return "unknown", "unavailable", &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "TOS bucket policy was missing or malformed"}
	}
	decision = shared.EvaluateStoragePolicy(*document.Statement, func(statement shared.StoragePolicyStatement) shared.TosPolicyMatch {
		return shared.MatchTOSStatement(statement, "trn:tos:::"+name+"/"+key, access)
	})
	return decision, "collected", nil
}

func collectTOSObjectAccess(ctx context.Context, page *provider.Page, req provider.NativeRequest, row map[string]any, client *tos.ClientV2, bucket, key string, access shared.TosAnonymousContext) {
	id := shared.StringValue(row["id"])
	attrs := row["attributes"].(map[string]any)
	evidence := attrs["evidence"].(map[string]any)
	evidence["policy"], evidence["public_access_block"], attrs["policy_decision"] = "not_collected", "not_collected", "unknown"
	if err := ctx.Err(); err != nil {
		if page.Incomplete == nil {
			page.Incomplete = shared.StorageAccessIssue(req.Operation, id, "TOS access evidence was interrupted", err)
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
			page.Incomplete = shared.StorageAccessIssue(req.Operation, id, "could not evaluate the TOS bucket policy", err)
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
