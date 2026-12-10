package alibaba

import (
	"context"
	"encoding/json"
	"errors"
	alicred "github.com/aliyun/alibaba-cloud-sdk-go/sdk/auth/credentials"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
	osscred "github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss/credentials"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"regexp"
	"strings"
)

const alibabaOSSReadRequests = 5

var ossRegionPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$`)

type ossBucketScope struct{ Name, Region string }

type ossBlockEvidence struct {
	Value *bool
	State string
}

type ossStorageWalk struct {
	Marker       string
	Buckets      []ossBucketScope
	AccountBlock ossBlockEvidence
}

func (a *alibabaAdapter) scanOSSAccess(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AlibabaStorageAccessOperation
	account, err := a.ossAccessAccount(op)
	if err != nil {
		return provider.Page{}, err
	}
	if _, err := shared.RestrictValues(a.profile.Scopes.Accounts, req.Accounts, op, "account"); err != nil {
		return provider.Page{}, err
	}
	var walk ossStorageWalk
	if req.PageToken != "" && json.Unmarshal([]byte(req.PageToken), &walk) != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "invalid OSS storage scan cursor"}
	}
	credentials, err := a.ossAccessCredentials(ctx, op)
	if err != nil {
		return provider.Page{}, err
	}
	var page provider.Page
	if len(walk.Buckets) == 0 {
		region := "cn-hangzhou"
		for _, allowed := range a.profile.Regions {
			if allowed != "*" {
				if !ossRegionPattern.MatchString(allowed) {
					return page, &provider.Error{Code: "invalid_region", Operation: op, Message: "profile contains an invalid OSS region"}
				}
				region = allowed
				break
			}
		}
		client := ossAccessClient(credentials, region)
		page.Requests = 1
		input := &oss.ListBucketsRequest{MaxKeys: int32(min(50, max(1, req.Limit)))}
		if walk.Marker != "" {
			input.Marker = &walk.Marker
		}
		out, err := ossListOwnedBuckets(ctx, client, account, op, input)
		if err != nil {
			return page, err
		}
		next := oss.ToString(out.NextMarker)
		switch {
		case out.IsTruncated && (next == "" || next == walk.Marker):
			page.Incomplete = &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "OSS omitted or repeated a bucket inventory marker"}
			walk.Marker = ""
		case out.IsTruncated:
			walk.Marker = next
		default:
			walk.Marker = ""
		}
		for _, bucket := range out.Buckets {
			scope := ossBucketScope{Name: oss.ToString(bucket.Name), Region: ossBucketRegion(bucket)}
			if !ossBucketPattern.MatchString(scope.Name) || !ossRegionPattern.MatchString(scope.Region) {
				page.Incomplete = &provider.Error{Code: "invalid_provider_response", Operation: op, ResourceID: scope.Name, Message: "OSS bucket inventory omitted a valid bucket name or region"}
				page.Scanned++
			} else if shared.StorageRegionAllowed(scope.Region, a.profile.Regions) {
				walk.Buckets = append(walk.Buckets, scope)
			} else {
				page.Scanned++
			}
		}
		if walk.AccountBlock.State == "" && len(walk.Buckets) > 0 && req.RequestBudget != 1 {
			page.Requests++
			var issue *provider.Error
			walk.AccountBlock, issue = ossAccountBlock(ctx, client, account, op)
			if page.Incomplete == nil {
				page.Incomplete = issue
			}
		}
	} else {
		scope := walk.Buckets[0]
		walk.Buckets = walk.Buckets[1:]
		if !ossBucketPattern.MatchString(scope.Name) || !ossRegionPattern.MatchString(scope.Region) || !shared.StorageRegionAllowed(scope.Region, a.profile.Regions) {
			return page, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "OSS scan cursor references an invalid bucket or region"}
		}
		if req.RequestBudget > 0 && req.RequestBudget < 3 {
			return page, &provider.Error{Code: "query_budget_exceeded", Operation: op, ResourceID: scope.Name, Message: "at least three provider requests are required to inspect an OSS bucket"}
		}
		page = a.ossBucketAccess(ctx, ossAccessClient(credentials, scope.Region), account, op, scope, walk.AccountBlock)
		page.Scanned = 1
	}
	if ctx.Err() != nil {
		return page, ctx.Err()
	}
	if walk.Marker != "" || len(walk.Buckets) != 0 {
		raw, err := json.Marshal(walk)
		page.NextToken = string(raw)
		return page, err
	}
	return page, nil
}

func (a *alibabaAdapter) readOSSAccess(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := req.Operation
	name, err := shared.NativeIdentifier(req.Params, "bucket_name")
	if err != nil || len(req.Params) != 1 || !ossBucketPattern.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op, Message: "bucket_name must identify one OSS bucket by name"}
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "cursor_not_supported", Operation: op, Message: "OSS bucket access detail returns one resource"}
	}
	account, err := a.ossAccessAccount(op)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := shared.ExactDetailRegion(req.Region, a.profile.Regions, op)
	if err != nil {
		return provider.Page{}, err
	}
	if !ossRegionPattern.MatchString(region) {
		return provider.Page{}, &provider.Error{Code: "invalid_region", Operation: op, Message: "an exact OSS region is required"}
	}
	if req.RequestBudget > 0 && req.RequestBudget < alibabaOSSReadRequests {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op, Message: "OSS ownership verification and access evidence require five provider requests"}
	}
	credentials, err := a.ossAccessCredentials(ctx, op)
	if err != nil {
		return provider.Page{}, err
	}
	client := ossAccessClient(credentials, region)
	out, err := ossListOwnedBuckets(ctx, client, account, op, &oss.ListBucketsRequest{Prefix: &name, MaxKeys: 1000})
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	for _, bucket := range out.Buckets {
		if oss.ToString(bucket.Name) != name || ossBucketRegion(bucket) != region {
			continue
		}
		block, issue := ossAccountBlock(ctx, client, account, op)
		if ctx.Err() != nil {
			return provider.Page{Requests: 2}, ctx.Err()
		}
		page := a.ossBucketAccess(ctx, client, account, op, ossBucketScope{Name: name, Region: region}, block)
		page.Requests += 2
		page.Scanned = len(page.Rows)
		if page.Incomplete == nil {
			page.Incomplete = issue
		}
		if len(page.Rows) == 0 && page.Incomplete != nil {
			return page, page.Incomplete
		}
		return page, ctx.Err()
	}
	return provider.Page{Requests: 1}, &provider.Error{Code: "scope_not_allowed", Operation: op, ResourceID: name, Message: "OSS did not confirm the bucket in the configured account and region"}
}

func (a *alibabaAdapter) ossAccessAccount(op string) (string, error) {
	if !shared.StorageAccessAllowed(a.profile, "oss") {
		return "", &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "profile services must allow storage or oss"}
	}
	return shared.SingleDetailAccount(a.profile, op)
}

func (a *alibabaAdapter) ossAccessCredentials(ctx context.Context, op string) (osscred.CredentialsProvider, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if a.profile.Credential.Source == "env" {
		id := shared.EnvValue(a.profile, "ALIBABA_CLOUD_ACCESS_KEY_ID", "ALIBABA_CLOUD_ACCESS_KEY_ID")
		secret := shared.EnvValue(a.profile, "ALIBABA_CLOUD_ACCESS_KEY_SECRET", "ALIBABA_CLOUD_ACCESS_KEY_SECRET")
		token := shared.EnvValue(a.profile, "ALIBABA_CLOUD_SECURITY_TOKEN", "ALIBABA_CLOUD_SECURITY_TOKEN")
		if id == "" || secret == "" {
			return nil, &provider.Error{Code: "missing_credentials", Operation: op, Message: "Alibaba Cloud credential environment variables are not set"}
		}
		return osscred.NewStaticCredentialsProvider(id, secret, token), nil
	}
	c, err := alicred.NewDefaultCredentialsProvider().GetCredentials()
	if err != nil {
		return nil, &provider.Error{Code: "authentication_error", Operation: op, Message: "could not load Alibaba Cloud credentials"}
	}
	return osscred.NewStaticCredentialsProvider(c.AccessKeyId, c.AccessKeySecret, c.SecurityToken), ctx.Err()
}

func ossAccessClient(credentials osscred.CredentialsProvider, region string) *oss.Client {
	httpClient := providerkit.SafeHTTPClient()
	return oss.NewClient((&oss.Config{}).WithRegion(region).WithCredentialsProvider(credentials).WithRetryMaxAttempts(1).WithHttpClient(httpClient))
}

func ossListOwnedBuckets(ctx context.Context, client *oss.Client, account, op string, req *oss.ListBucketsRequest) (*oss.ListBucketsResult, error) {
	out, err := client.ListBuckets(ctx, req)
	if err != nil {
		return nil, ossStorageError(ctx, op, err)
	}
	if out.Owner == nil || oss.ToString(out.Owner.ID) != account {
		return nil, &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "OSS list owner does not match the configured account"}
	}
	return out, nil
}

func ossBucketRegion(bucket oss.BucketProperties) string {
	if bucket.Region != nil && *bucket.Region != "" {
		return *bucket.Region
	}
	return strings.TrimPrefix(oss.ToString(bucket.Location), "oss-")
}

func ossAccountBlock(ctx context.Context, client *oss.Client, account, op string) (ossBlockEvidence, *provider.Error) {
	out, err := client.GetPublicAccessBlock(ctx, &oss.GetPublicAccessBlockRequest{})
	var block *oss.PublicAccessBlockConfiguration
	if err == nil {
		block = out.PublicAccessBlockConfiguration
	}
	return ossBlockState(ctx, op, account, block, err)
}

func ossBlockState(ctx context.Context, op, id string, block *oss.PublicAccessBlockConfiguration, err error) (ossBlockEvidence, *provider.Error) {
	if err == nil && block != nil && block.BlockPublicAccess != nil {
		return ossBlockEvidence{Value: block.BlockPublicAccess, State: "collected"}, nil
	}
	err = ossStorageError(ctx, op, err)
	return ossBlockEvidence{State: shared.StorageEvidenceState(err)}, shared.StorageAccessIssue(op, id, "could not read OSS public access block", err)
}

func (a *alibabaAdapter) ossBucketAccess(ctx context.Context, client *oss.Client, account, op string, scope ossBucketScope, accountBlock ossBlockEvidence) provider.Page {
	name := scope.Name
	page := provider.Page{Requests: 1}
	acl, err := client.GetBucketAcl(ctx, &oss.GetBucketAclRequest{Bucket: &name})
	if err == nil && (acl.Owner == nil || oss.ToString(acl.Owner.ID) != account) {
		page.Incomplete = &provider.Error{Code: "scope_not_allowed", Operation: op, ResourceID: name, Message: "OSS bucket ACL owner does not match the configured account"}
		return page
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, name, name, "oss", "ACS::OSS::Bucket", "storage", "bucket", scope.Region, account)
	page.Rows = []map[string]any{row}
	attrs := row["attributes"].(map[string]any)
	evidence := map[string]any{"acl": "unavailable", "policy": "unavailable", "public_access_block": "unavailable", "account_public_access_block": accountBlock.State, "object_acl": "not_collected"}
	attrs["evidence"], attrs["access_surface"] = evidence, "oss_bucket"
	if accountBlock.Value != nil {
		attrs["account_public_access_block"] = *accountBlock.Value
	}
	value := ""
	if err == nil {
		value = oss.ToString(acl.ACL)
	}
	switch value {
	case "private", "public-read", "public-read-write":
		attrs["bucket_acl"], evidence["acl"] = value, "collected"
		attrs["acl_anonymous_read"], attrs["acl_anonymous_write"] = value != "private", value == "public-read-write"
	default:
		err = ossStorageError(ctx, op, err)
		evidence["acl"] = shared.StorageEvidenceState(err)
		page.Incomplete = shared.StorageAccessIssue(op, name, "could not read OSS bucket ACL", err)
	}
	if ctx.Err() != nil {
		return page
	}
	page.Requests++
	local, err := client.GetBucketPublicAccessBlock(ctx, &oss.GetBucketPublicAccessBlockRequest{Bucket: &name})
	var config *oss.PublicAccessBlockConfiguration
	if err == nil {
		config = local.PublicAccessBlockConfiguration
	}
	block, issue := ossBlockState(ctx, op, name, config, err)
	evidence["public_access_block"] = block.State
	if block.Value != nil {
		attrs["bucket_public_access_block"] = *block.Value
	}
	if oss.ToBool(block.Value) || oss.ToBool(accountBlock.Value) {
		attrs["public_access_blocked"], attrs["anonymous_read"], attrs["anonymous_write"] = true, false, false
	} else if block.Value != nil && accountBlock.Value != nil {
		attrs["public_access_blocked"] = false
	}
	if page.Incomplete == nil {
		page.Incomplete = issue
	}
	if ctx.Err() != nil {
		return page
	}
	page.Requests++
	policy, err := client.GetBucketPolicyStatus(ctx, &oss.GetBucketPolicyStatusRequest{Bucket: &name})
	var service *oss.ServiceError
	switch {
	case err == nil && policy.PolicyStatus != nil && policy.PolicyStatus.IsPublic != nil:
		attrs["policy_is_public"], evidence["policy"] = *policy.PolicyStatus.IsPublic, "collected"
	case errors.As(err, &service) && service.Code == "NoSuchBucketPolicy":
		attrs["policy_is_public"], evidence["policy"] = false, "not_configured"
	default:
		err = ossStorageError(ctx, op, err)
		evidence["policy"] = shared.StorageEvidenceState(err)
		if page.Incomplete == nil {
			page.Incomplete = shared.StorageAccessIssue(op, name, "could not read OSS bucket policy public status", err)
		}
	}
	return page
}

func ossStorageError(ctx context.Context, op string, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		return &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "OSS response omitted required access evidence"}
	}
	result := &provider.Error{Code: "oss_api_error", Operation: op, Message: "OSS storage access request failed"}
	var service *oss.ServiceError
	if errors.As(err, &service) {
		switch status := service.StatusCode; {
		case status == http.StatusForbidden:
			result.Code, result.Message = "permission_denied", "OSS denied the storage access read"
		case status == http.StatusNotFound:
			result.Code, result.Message = "not_found", "OSS storage resource or configuration was not found"
		case status == http.StatusTooManyRequests || status >= 500:
			result.Retryable = true
		}
	}
	return result
}
