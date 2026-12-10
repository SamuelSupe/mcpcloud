package volcengine

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	tos "github.com/volcengine/ve-tos-golang-sdk/v2/tos"
	"net/http"
	"strings"
)

const tosAccessRequests = 4

func (a *volcengineAdapter) scanTOSAccess(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.VolcengineStorageAccessOperation
	account, err := shared.StorageBucketAccount(a.profile, "tos", op, req.Accounts)
	if err != nil {
		return provider.Page{}, err
	}
	return shared.ScanBucketEvidence(ctx, req, op, 3, func(string) ([]shared.StorageBucket, string, error) {
		buckets, err := a.ownedTOSBuckets(ctx, account, "", op)
		return buckets, "", err
	}, func(bucket shared.StorageBucket) (provider.Page, error) {
		return a.tosBucketEvidence(ctx, bucket, account, op)
	})
}

func (a *volcengineAdapter) readTOSAccess(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := req.Operation
	name, err := shared.StorageBucketParams(req, "bucket_name", shared.StorageBucketName, tosAccessRequests)
	if err != nil {
		return provider.Page{}, err
	}
	account, err := shared.StorageBucketAccount(a.profile, "tos", op, nil)
	if err != nil {
		return provider.Page{}, err
	}
	buckets, err := a.ownedTOSBuckets(ctx, account, req.Region, op)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	bucket, err := shared.OwnedStorageBucket(buckets, a.profile.Regions, name, req.Region, op)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	page, err := a.tosBucketEvidence(ctx, bucket, account, op)
	page.Requests++
	page.Scanned = len(page.Rows)
	return page, err
}

func (a *volcengineAdapter) readTOSObjectACL(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := shared.ObjectACLOperation(a.Provider())
	op.RequestsPerRead = 3
	key, err := shared.ObjectACLKey(req, op)
	if err != nil {
		return provider.Page{}, err
	}
	access, err := shared.TosAnonymousRequestContext(req, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	name, _ := shared.NativeLiteral(req.Params, "bucket_name")
	if !shared.StorageBucketName.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact TOS bucket name"}
	}
	account, err := shared.StorageBucketAccount(a.profile, "tos", op.Name, nil)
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
	acl, err := client.GetObjectACL(ctx, &tos.GetObjectACLInput{Bucket: name, Key: key})
	if err != nil {
		return page, tosStorageError(ctx, op.Name, err)
	}
	if acl.Owner.ID != account {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "TOS object ACL owner is outside the configured account"}
	}
	id := "tos://" + name + "/" + key
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, key, "tos", "TOS::Object", "storage", "object", bucket.Region, account)
	attrs := row["attributes"].(map[string]any)
	evidence := map[string]any{"object_acl": "collected", "acl_grant": "unavailable", "effective_access": "not_collected"}
	attrs["evidence"] = evidence
	page.Rows, page.Scanned = []map[string]any{row}, 1
	source, grants := "object", acl.Grants
	if acl.IsDefault {
		source = "bucket"
		page.Requests++
		inherited, err := client.GetBucketACL(ctx, &tos.GetBucketACLInput{Bucket: name})
		if err != nil {
			page.Incomplete = shared.StorageAccessIssue(op.Name, id, "could not read the inherited TOS bucket ACL", tosStorageError(ctx, op.Name, err))
			evidence["acl_grant"] = shared.StorageEvidenceState(page.Incomplete)
			grants = nil
		} else if inherited.Owner.ID != account {
			return provider.Page{Requests: page.Requests}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "TOS bucket ACL owner is outside the configured account"}
		} else {
			grants = inherited.Grants
		}
	}
	if grants == nil && page.Incomplete == nil {
		page.Incomplete = shared.StorageAccessIssue(op.Name, id, "TOS did not return the object ACL grant list", nil)
	}
	if page.Incomplete == nil {
		anonymous := false
		for _, grant := range grants {
			switch string(grant.Permission) {
			case "READ", "READ_NON_LIST", "FULL_CONTROL":
				anonymous = anonymous || string(grant.GranteeV2.Canned) == "AllUsers"
			}
		}
		attrs["acl_source"], attrs["acl_anonymous_read"], evidence["acl_grant"] = source, anonymous, "collected"
	}
	if access.Ip.IsValid() {
		collectTOSObjectAccess(ctx, &page, req, row, client, name, key, access)
	}
	return page, nil
}

func (a *volcengineAdapter) ownedTOSBuckets(ctx context.Context, account, region, op string) ([]shared.StorageBucket, error) {
	if region == "" || region == "*" {
		region = "cn-beijing"
		for _, allowed := range a.profile.Regions {
			if allowed != "*" {
				region = allowed
				break
			}
		}
	}
	if !shared.StorageEndpointRegion.MatchString(region) {
		return nil, &provider.Error{Code: "invalid_region", Operation: op, Message: "TOS inventory region is invalid"}
	}
	client, err := openVolcengineTOSClient(a.profile, region, op, tos.WithHTTPTransport(http.DefaultTransport))
	if err != nil {
		return nil, err
	}
	defer client.Close()
	out, err := client.ListBuckets(ctx, &tos.ListBucketsInput{})
	if err != nil {
		return nil, tosStorageError(ctx, op, err)
	}
	if out.Owner.ID != account {
		return nil, &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "TOS inventory owner does not match the configured account"}
	}
	buckets := make([]shared.StorageBucket, 0, len(out.Buckets))
	for _, b := range out.Buckets {
		if b.Location == "" || shared.StorageRegionAllowed(b.Location, a.profile.Regions) {
			buckets = append(buckets, shared.StorageBucket{Name: b.Name, Region: shared.StorageRegion(b.Location)})
		}
	}
	return buckets, nil
}

func (a *volcengineAdapter) tosBucketEvidence(ctx context.Context, bucket shared.StorageBucket, account, op string) (provider.Page, error) {
	if !shared.StorageBucketName.MatchString(bucket.Name) || !shared.StorageEndpointRegion.MatchString(bucket.Region) || !shared.StorageRegionAllowed(bucket.Region, a.profile.Regions) {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: op, ResourceID: bucket.Name, Message: "TOS bucket name or region could not be verified"}
	}
	client, err := openVolcengineTOSClient(a.profile, bucket.Region, op, tos.WithHTTPTransport(http.DefaultTransport))
	if err != nil {
		return provider.Page{}, err
	}
	defer client.Close()
	row, attrs := shared.BucketEvidenceRow(a.Provider(), a.name, account, "tos", "TOS::Bucket", bucket)
	evidence := attrs["evidence"].(map[string]any)
	evidence["public_access_block"] = "not_collected"
	page := provider.Page{Rows: []map[string]any{row}, Requests: 1}
	acl, err := client.GetBucketACL(ctx, &tos.GetBucketACLInput{Bucket: bucket.Name})
	if err == nil && acl.Owner.ID != account {
		return provider.Page{Requests: 1}, &provider.Error{Code: "scope_not_allowed", Operation: op, ResourceID: bucket.Name, Message: "TOS bucket ACL owner does not match the configured account"}
	}
	if err == nil {
		public, auth, external, read, list, write := false, false, false, false, false, false
		for _, grant := range acl.Grants {
			grantee := grant.GranteeV2
			id, _ := shared.StoragePrincipalAccount(a.Provider(), grantee.ID)
			external = external || id != "" && id != account
			switch string(grantee.Canned) {
			case "AllUsers":
				public = true
				p := string(grant.Permission)
				list = list || p == "READ" || p == "FULL_CONTROL"
				read = read || p == "READ" || p == "READ_NON_LIST" || p == "FULL_CONTROL"
				write = write || p == "WRITE" || p == "FULL_CONTROL"
			case "AuthenticatedUsers":
				auth = true
			}
		}
		attrs["acl_anonymous_grant"], attrs["acl_authenticated_users_grant"], attrs["acl_cross_account_grant"] = public, auth, external
		attrs["acl_anonymous_read"], attrs["acl_anonymous_list"], attrs["acl_anonymous_write"] = read, list, write
		attrs["bucket_acl_delivered"], evidence["acl"] = acl.BucketAclDelivered, "collected"
	} else {
		shared.RecordBucketEvidenceFailure(&page, attrs, "acl", op, bucket.Name, "could not read TOS bucket ACL", tosStorageError(ctx, op, err))
	}
	if ctx.Err() != nil {
		return page, ctx.Err()
	}
	policy, err := client.GetBucketPolicyV2(ctx, &tos.GetBucketPolicyV2Input{Bucket: bucket.Name})
	page.Requests++
	var api *tos.TosServerError
	var document struct {
		Statement *[]shared.StoragePolicyStatement
	}
	switch {
	case errors.As(err, &api) && api.StatusCode == 404 && api.Code == "NoSuchBucketPolicy":
		_ = shared.SummarizeStoragePolicy(attrs, a.Provider(), account, nil, false)
	case err != nil:
		shared.RecordBucketEvidenceFailure(&page, attrs, "policy", op, bucket.Name, "could not read TOS bucket policy", tosStorageError(ctx, op, err))
	case len(policy.Policy) > 64<<10 || json.Unmarshal([]byte(policy.Policy), &document) != nil || document.Statement == nil ||
		shared.SummarizeStoragePolicy(attrs, a.Provider(), account, *document.Statement, true) != nil:
		shared.RecordBucketEvidenceFailure(&page, attrs, "policy", op, bucket.Name, "TOS bucket policy was missing or malformed", nil)
	}
	if ctx.Err() != nil {
		return page, ctx.Err()
	}
	settings, err := client.GetBucketEncryption(ctx, &tos.GetBucketEncryptionInput{Bucket: bucket.Name})
	page.Requests++
	api = nil
	switch {
	case err == nil:
		switch algorithm := strings.ToLower(settings.Rule.ApplyServerSideEncryptionByDefault.SSEAlgorithm); algorithm {
		case "aes256", "kms":
			attrs["server_side_encryption_algorithm"], evidence["default_encryption"] = algorithm, "collected"
		default:
			shared.RecordBucketEvidenceFailure(&page, attrs, "default_encryption", op, bucket.Name, "TOS did not report a recognized default encryption algorithm", nil)
		}
	case errors.As(err, &api) && api.StatusCode == 404 && api.Code != "NoSuchBucket":
		evidence["default_encryption"] = "not_configured"
	default:
		shared.RecordBucketEvidenceFailure(&page, attrs, "default_encryption", op, bucket.Name, "could not read TOS default encryption configuration", tosStorageError(ctx, op, err))
	}
	return page, ctx.Err()
}

func tosStorageError(ctx context.Context, op string, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var api *tos.TosServerError
	status := 0
	if errors.As(err, &api) {
		status = api.StatusCode
	}
	return shared.StorageHTTPError(op, "TOS storage metadata request failed", status)
}
