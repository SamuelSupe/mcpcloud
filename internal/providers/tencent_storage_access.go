package providers

import (
	"context"
	"encoding/json"
	"errors"

	cos "github.com/tencentyun/cos-go-sdk-v5"

	"mcpcloud/internal/provider"
)

func (a *tencentAdapter) scanCOSAccess(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.TencentStorageAccessOperation
	account, err := storageBucketAccount(a.profile, "cos", op, req.Accounts)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op)
	if err != nil {
		return provider.Page{}, err
	}
	if !tencentCOSRegionPattern.MatchString(region) {
		return provider.Page{}, &provider.Error{Code: "invalid_region", Operation: op, Message: "an exact COS region is required"}
	}
	return scanBucketEvidence(ctx, req, op, 2, func(cursor string) ([]storageBucket, string, error) {
		input := provider.NativeRequest{Operation: tencentCOSListOperation, Region: region, Limit: min(100, max(1, req.Limit)), PageToken: cursor}
		page, err := a.readCOSList(ctx, input)
		if err != nil {
			var upstream *provider.Error
			if errors.As(err, &upstream) {
				issue := *upstream
				issue.Operation = op
				if issue.Code == "AccessDenied" {
					issue.Code = "permission_denied"
				}
				err = &issue
			}
			return nil, "", err
		}
		buckets := make([]storageBucket, 0, len(page.Rows))
		for _, row := range page.Rows {
			buckets = append(buckets, storageBucket{stringValue(row["id"]), region})
		}
		return buckets, page.NextToken, nil
	}, func(bucket storageBucket) (provider.Page, error) {
		return a.cosBucketEvidence(ctx, bucket, account, op, false)
	})
}

func (a *tencentAdapter) readCOSAccess(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := req.Operation
	name, err := storageBucketParams(req, "bucket", tencentCOSBucketPattern, 3)
	if err != nil {
		return provider.Page{}, err
	}
	account, err := storageBucketAccount(a.profile, "cos", op, nil)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op)
	if err != nil {
		return provider.Page{}, err
	}
	page, err := a.cosBucketEvidence(ctx, storageBucket{name, region}, account, op, true)
	page.Scanned = len(page.Rows)
	return page, err
}

func (a *tencentAdapter) readCOSObjectACL(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := objectACLOperation(a.Provider())
	key, err := objectACLKey(req, op)
	if err != nil {
		return provider.Page{}, err
	}
	access, err := tosAnonymousRequestContext(req, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	verified, page, err := a.openCOSOwnedACLRead(ctx, req, op)
	if err != nil {
		return page, err
	}
	client, name, region, account, owner := verified.client, verified.name, verified.region, verified.account, verified.owner
	page.Requests++
	result, resp, err := client.Object.GetACL(ctx, key)
	if err != nil {
		return page, cosStorageError(ctx, op.Name, err)
	}
	if result == nil || result.Owner == nil || result.Owner.ID != owner {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "COS object ACL owner is outside the configured account"}
	}
	anonymous, authenticated := false, false
	for _, grant := range result.AccessControlList {
		if grant.Grantee == nil || grant.Permission == "" {
			return page, &provider.Error{Code: "invalid_provider_response", Operation: op.Name, Message: "COS returned an incomplete object ACL grant"}
		}
		if grant.Permission == "READ" || grant.Permission == "FULL_CONTROL" {
			anonymous = anonymous || cosPublicGrantee(grant.Grantee)
			authenticated = authenticated || grant.Grantee.URI == "http://cam.qcloud.com/groups/global/AuthenticatedUsers"
		}
	}
	id := "cos://" + name + "/" + key
	row := newDeepDetailRow(a.Provider(), a.name, id, key, "cos", "QCS::COS::Object", "storage", "object", region, account)
	attrs := row["attributes"].(map[string]any)
	attrs["acl_anonymous_read"], attrs["acl_authenticated_public_read"] = anonymous, authenticated
	attrs["evidence"] = map[string]any{"object_acl": "collected", "effective_access": "not_collected"}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	if access.ip.IsValid() {
		a.collectCOSAnonymous(ctx, req, &page, attrs, verified, key, access, result, resp)
	}
	return page, nil
}

type cosOwnedACLRead struct {
	client                       *cos.Client
	name, region, account, owner string
	bucketACL                    *cos.BucketGetACLResult
}

func (a *tencentAdapter) openCOSOwnedACLRead(ctx context.Context, req provider.NativeRequest, op provider.Operation) (cosOwnedACLRead, provider.Page, error) {
	var result cosOwnedACLRead
	name, _ := nativeLiteral(req.Params, "bucket")
	if !tencentCOSBucketPattern.MatchString(name) || len(name) > 63 {
		return result, provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact COS bucket name with APPID"}
	}
	account, err := storageBucketAccount(a.profile, "cos", op.Name, nil)
	if err != nil {
		return result, provider.Page{}, err
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return result, provider.Page{}, err
	}
	if !tencentCOSRegionPattern.MatchString(region) {
		return result, provider.Page{}, &provider.Error{Code: "invalid_region", Operation: op.Name, Message: "an exact COS region is required"}
	}
	credential, err := a.credential()
	if err != nil {
		return result, provider.Page{}, err
	}
	client := newTencentCOSClient(name, region, credential)
	page := provider.Page{Requests: 1}
	owner := "qcs::cam::uin/" + account + ":uin/" + account
	bucket, _, err := client.Bucket.GetACL(ctx)
	if err != nil {
		return result, page, cosStorageError(ctx, op.Name, err)
	}
	if bucket == nil || bucket.Owner == nil || bucket.Owner.ID != owner {
		return result, page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, ResourceID: name, Message: "COS bucket ACL owner is outside the configured account"}
	}
	page.Requests++
	location, _, err := client.Bucket.GetLocation(ctx)
	if err != nil {
		return result, page, cosStorageError(ctx, op.Name, err)
	}
	if location == nil || storageRegion(location.Location) != region {
		return result, page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, ResourceID: name, Message: "COS bucket location does not match the requested region"}
	}
	return cosOwnedACLRead{client, name, region, account, owner, bucket}, page, nil
}

func (a *tencentAdapter) cosBucketEvidence(ctx context.Context, bucket storageBucket, account, op string, verifyLocation bool) (provider.Page, error) {
	if !tencentCOSBucketPattern.MatchString(bucket.Name) || len(bucket.Name) > 63 || !tencentCOSRegionPattern.MatchString(bucket.Region) || !storageRegionAllowed(bucket.Region, a.profile.Regions) {
		return provider.Page{}, &provider.Error{Code: "invalid_scope", Operation: op, ResourceID: bucket.Name, Message: "COS bucket name or region is invalid"}
	}
	credential, err := a.credential()
	if err != nil {
		return provider.Page{}, err
	}
	client := newTencentCOSClient(bucket.Name, bucket.Region, credential)
	page := provider.Page{Requests: 1}
	acl, _, err := client.Bucket.GetACL(ctx)
	if err == nil && (acl == nil || acl.Owner == nil || acl.Owner.ID != "qcs::cam::uin/"+account+":uin/"+account) {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op, ResourceID: bucket.Name, Message: "COS bucket ACL owner is outside the configured account"}
	}
	if verifyLocation {
		if err != nil {
			return page, cosStorageError(ctx, op, err)
		}
		page.Requests++
		location, _, err := client.Bucket.GetLocation(ctx)
		if err != nil {
			return page, cosStorageError(ctx, op, err)
		}
		if location == nil || storageRegion(location.Location) != bucket.Region {
			return page, &provider.Error{Code: "scope_not_allowed", Operation: op, ResourceID: bucket.Name, Message: "COS bucket location does not match the requested region"}
		}
	}
	row, attrs := bucketEvidenceRow(a.Provider(), a.name, account, "cos", "QCS::COS::Bucket", bucket)
	page.Rows = []map[string]any{row}
	if err == nil && a.addCOSBucketACL(attrs, acl, account) {
		attrs["evidence"].(map[string]any)["acl"] = "collected"
	} else {
		if err != nil {
			err = cosStorageError(ctx, op, err)
		}
		recordBucketEvidenceFailure(&page, attrs, "acl", op, bucket.Name, "could not read COS bucket ACL", err)
	}
	if ctx.Err() != nil {
		return page, ctx.Err()
	}
	policy, resp, err := client.Bucket.GetPolicy(ctx)
	page.Requests++
	var api *cos.ErrorResponse
	if errors.As(err, &api) && resp != nil && resp.StatusCode == 404 && api.Code == "NoSuchBucketPolicy" {
		_ = summarizeStoragePolicy(attrs, a.Provider(), account, nil, false)
	} else if err != nil {
		recordBucketEvidenceFailure(&page, attrs, "policy", op, bucket.Name, "could not read COS bucket policy", cosStorageError(ctx, op, err))
	} else {
		var statements []storagePolicyStatement
		for _, st := range policy.Statement {
			principal, _ := json.Marshal(st.Principal)
			statements = append(statements, storagePolicyStatement{Effect: st.Effect, Action: st.Action, Principal: principal, Condition: st.Condition})
		}
		if policy.Statement == nil || summarizeStoragePolicy(attrs, a.Provider(), account, statements, true) != nil {
			recordBucketEvidenceFailure(&page, attrs, "policy", op, bucket.Name, "COS bucket policy was missing or malformed", nil)
		}
	}
	return page, ctx.Err()
}

func (a *tencentAdapter) addCOSBucketACL(attrs map[string]any, acl *cos.BucketGetACLResult, account string) bool {
	public, auth, list, write, external := false, false, false, false, false
	for _, grant := range acl.AccessControlList {
		if grant.Grantee == nil || grant.Permission == "" {
			return false
		}
		id, _ := storagePrincipalAccount(a.Provider(), grant.Grantee.ID)
		external = external || id != "" && id != account
		switch {
		case cosPublicGrantee(grant.Grantee):
			public = true
			list = list || grant.Permission == "READ" || grant.Permission == "FULL_CONTROL"
			write = write || grant.Permission == "WRITE" || grant.Permission == "FULL_CONTROL"
		case grant.Grantee.URI == "http://cam.qcloud.com/groups/global/AuthenticatedUsers":
			auth = true
		}
	}
	attrs["acl_all_users_grant"], attrs["acl_authenticated_users_grant"] = public, auth
	attrs["acl_anonymous_list"], attrs["acl_anonymous_write"], attrs["acl_cross_account_grant"] = list, write, external
	return true
}

func cosStorageError(ctx context.Context, op string, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var api *cos.ErrorResponse
	status := 0
	if errors.As(err, &api) && api.Response != nil {
		status = api.Response.StatusCode
	}
	return storageHTTPError(op, "COS storage metadata request failed", status)
}

func cosPublicGrantee(g *cos.ACLGrantee) bool {
	return g.ID == "qcs::cam::anyone:anyone" || g.URI == "http://cam.qcloud.com/groups/global/AllUsers"
}
