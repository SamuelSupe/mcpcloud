package aws

import (
	"context"
	"errors"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	controltypes "github.com/aws/aws-sdk-go-v2/service/s3control/types"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

type awsPublicAccessBlock struct {
	Flags map[string]bool
	State string
}

func awsControlBlockFlags(config *controltypes.PublicAccessBlockConfiguration) map[string]bool {
	if config == nil {
		return nil
	}
	return shared.StorageBlockFlags(config.BlockPublicAcls, config.IgnorePublicAcls, config.BlockPublicPolicy, config.RestrictPublicBuckets)
}

func awsBlockEvidence(ctx context.Context, op, id string, flags map[string]bool, err error) (awsPublicAccessBlock, *provider.Error) {
	if awsS3OptionalConfigurationError(err, "NoSuchPublicAccessBlockConfiguration") {
		return awsPublicAccessBlock{
			Flags: shared.StorageBlockFlags(awsbase.Bool(false), awsbase.Bool(false), awsbase.Bool(false), awsbase.Bool(false)),
			State: "not_configured",
		}, nil
	}
	if err == nil && len(flags) == 4 {
		return awsPublicAccessBlock{Flags: flags, State: "collected"}, nil
	}
	err = awsStorageError(ctx, op, err)
	return awsPublicAccessBlock{Flags: flags, State: shared.StorageEvidenceState(err)}, shared.StorageAccessIssue(op, id, "could not read all public access block settings", err)
}

func awsAccountPublicAccessBlock(ctx context.Context, cfg awsbase.Config, account, op string) (awsPublicAccessBlock, *provider.Error) {
	out, err := s3control.NewFromConfig(cfg).GetPublicAccessBlock(ctx, &s3control.GetPublicAccessBlockInput{AccountId: &account})
	var flags map[string]bool
	if err == nil {
		flags = awsControlBlockFlags(out.PublicAccessBlockConfiguration)
	}
	return awsBlockEvidence(ctx, op, account, flags, err)
}

func (a *awsAdapter) awsBucketAccessEvidence(ctx context.Context, cfg awsbase.Config, account, op, name string, accountBlock awsPublicAccessBlock) provider.Page {
	row := shared.NewDeepDetailRow(a.Provider(), a.name, name, name, "s3", "AWS::S3::Bucket", "storage", "bucket", cfg.Region, account)
	attrs := row["attributes"].(map[string]any)
	evidence := map[string]any{"acl": "unavailable", "policy": "unavailable", "public_access_block": "unavailable", "account_public_access_block": accountBlock.State, "object_acl": "not_collected"}
	attrs["evidence"], attrs["access_surface"] = evidence, "s3_bucket"
	shared.SetStorageBlockAttributes(attrs, "account_public_access_block", accountBlock.Flags)
	page := provider.Page{Rows: []map[string]any{row}, Requests: 1}
	client := s3.NewFromConfig(cfg)
	acl, err := client.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: &name, ExpectedBucketOwner: &account})
	if err == nil && acl.Owner != nil {
		evidence["acl"] = "collected"
		awsS3PublicACL(attrs, acl.Grants)
		if owner := awsbase.ToString(acl.Owner.ID); owner != "" {
			for _, grant := range acl.Grants {
				if grantee := grant.Grantee; grantee != nil && grantee.Type == "CanonicalUser" && awsbase.ToString(grantee.ID) != "" && awsbase.ToString(grantee.ID) != owner {
					attrs["acl_cross_account_grant"] = true
					break
				}
			}
		}
	} else {
		err = awsStorageError(ctx, op, err)
		evidence["acl"] = shared.StorageEvidenceState(err)
		page.Incomplete = shared.StorageAccessIssue(op, name, "could not read the bucket ACL", err)
	}
	if ctx.Err() != nil {
		return page
	}
	page.Requests++
	block, err := client.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: &name, ExpectedBucketOwner: &account})
	var flags map[string]bool
	if block != nil && block.PublicAccessBlockConfiguration != nil {
		b := block.PublicAccessBlockConfiguration
		flags = shared.StorageBlockFlags(b.BlockPublicAcls, b.IgnorePublicAcls, b.BlockPublicPolicy, b.RestrictPublicBuckets)
	}
	bucketBlock, issue := awsBlockEvidence(ctx, op, name, flags, err)
	evidence["public_access_block"] = bucketBlock.State
	shared.SetStorageBlockAttributes(attrs, "bucket_public_access_block", bucketBlock.Flags)
	effective := make(map[string]bool, 4)
	for _, key := range []string{"block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"} {
		bucket, hasBucket := bucketBlock.Flags[key]
		account, hasAccount := accountBlock.Flags[key]
		if bucket || account || hasBucket && hasAccount {
			effective[key] = bucket || account
		}
	}
	shared.SetStorageBlockAttributes(attrs, "effective_public_access_block", effective)
	if page.Incomplete == nil {
		page.Incomplete = issue
	}
	if ctx.Err() != nil {
		return page
	}
	page.Requests++
	policy, err := client.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{Bucket: &name, ExpectedBucketOwner: &account})
	var public *bool
	if policy != nil && policy.PolicyStatus != nil {
		public = policy.PolicyStatus.IsPublic
	}
	awsPolicyEvidence(ctx, &page, attrs, evidence, op, name, "NoSuchBucketPolicy", public, err)
	// IsPublic=false can include network-conditioned grants. Only absence of a
	// policy or a known public policy blocked by RestrictPublicBuckets proves denial here.
	if effective["ignore_public_acls"] && (evidence["policy"] == "not_configured" || effective["restrict_public_buckets"] && attrs["policy_is_public"] == true) {
		attrs["public_access_blocked"], attrs["anonymous_read"], attrs["anonymous_write"] = true, false, false
	}
	return page
}

func awsS3PublicACL(attrs map[string]any, grants []s3types.Grant) {
	for _, group := range []struct{ uri, prefix string }{
		{"http://acs.amazonaws.com/groups/global/AllUsers", "acl_anonymous_"},
		{"http://acs.amazonaws.com/groups/global/AuthenticatedUsers", "acl_authenticated_public_"},
	} {
		list, write, granted := false, false, false
		for _, grant := range grants {
			if grant.Grantee == nil || awsbase.ToString(grant.Grantee.URI) != group.uri {
				continue
			}
			granted = true
			list = list || grant.Permission == s3types.PermissionRead || grant.Permission == s3types.PermissionFullControl
			write = write || grant.Permission == s3types.PermissionWrite || grant.Permission == s3types.PermissionFullControl
		}
		attrs[group.prefix+"list"], attrs[group.prefix+"write"], attrs[group.prefix+"grant"] = list, write, granted
	}
}

func (a *awsAdapter) awsAccessPointEvidence(ctx context.Context, cfg awsbase.Config, account, op, name string, accountBlock awsPublicAccessBlock) provider.Page {
	page := provider.Page{Requests: 1}
	client := s3control.NewFromConfig(cfg)
	detail, err := client.GetAccessPoint(ctx, &s3control.GetAccessPointInput{AccountId: &account, Name: &name})
	if err != nil {
		page.Incomplete = shared.StorageAccessIssue(op, name, "could not read the access point configuration", awsStorageError(ctx, op, err))
		return page
	}
	id := awsbase.ToString(detail.AccessPointArn)
	identity, err := arn.Parse(id)
	if err != nil || identity.Service != "s3" || identity.Region != cfg.Region || identity.AccountID != account || identity.Resource != "accesspoint/"+name ||
		awsbase.ToString(detail.Name) != name || !awsStorageBucketName.MatchString(awsbase.ToString(detail.Bucket)) {
		page.Incomplete = &provider.Error{Code: "invalid_provider_response", Operation: op, ResourceID: name, Message: "S3 did not confirm the requested regional bucket access point"}
		return page
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, name, "s3", "AWS::S3::AccessPoint", "storage", "access_point", cfg.Region, account)
	page.Rows = []map[string]any{row}
	attrs := row["attributes"].(map[string]any)
	evidence := map[string]any{"acl": "not_applicable", "policy": "unavailable", "public_access_block": "unavailable", "account_public_access_block": accountBlock.State, "bucket_public_access_block": "not_collected", "object_acl": "not_collected"}
	attrs["evidence"], attrs["access_surface"] = evidence, "s3_access_point"
	attrs["anonymous_read"], attrs["anonymous_write"] = false, false
	attrs["bucket_name"] = *detail.Bucket
	if owner := awsbase.ToString(detail.BucketAccountId); awsAccountPattern.MatchString(owner) {
		attrs["bucket_account_id"], attrs["cross_account_bucket"] = owner, owner != account
	}
	if detail.NetworkOrigin != "" {
		attrs["network_origin"] = string(detail.NetworkOrigin)
	}
	shared.SetStorageBlockAttributes(attrs, "account_public_access_block", accountBlock.Flags)
	accessBlock, issue := awsBlockEvidence(ctx, op, id, awsControlBlockFlags(detail.PublicAccessBlockConfiguration), nil)
	evidence["public_access_block"] = accessBlock.State
	shared.SetStorageBlockAttributes(attrs, "access_point_public_access_block", accessBlock.Flags)
	page.Incomplete = issue
	if ctx.Err() != nil {
		return page
	}
	page.Requests++
	policy, err := client.GetAccessPointPolicyStatus(ctx, &s3control.GetAccessPointPolicyStatusInput{AccountId: &account, Name: &name})
	var public *bool
	if policy != nil && policy.PolicyStatus != nil {
		public = &policy.PolicyStatus.IsPublic
	}
	awsPolicyEvidence(ctx, &page, attrs, evidence, op, id, "NoSuchAccessPointPolicy", public, err)
	return page
}

func awsPolicyEvidence(ctx context.Context, page *provider.Page, attrs, evidence map[string]any, op, id, missingCode string, public *bool, err error) {
	switch {
	case err == nil && public != nil:
		attrs["policy_is_public"], evidence["policy"] = *public, "collected"
	case awsS3OptionalConfigurationError(err, missingCode):
		attrs["policy_is_public"], evidence["policy"] = false, "not_configured"
	default:
		err = awsStorageError(ctx, op, err)
		evidence["policy"] = shared.StorageEvidenceState(err)
		if page.Incomplete == nil {
			page.Incomplete = shared.StorageAccessIssue(op, id, "could not read the resource policy public status", err)
		}
	}
}

func awsStorageError(ctx context.Context, op string, err error) error {
	return awsReadError(ctx, op, "storage access", err)
}

func awsReadError(ctx context.Context, op, subject string, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		return &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "AWS " + subject + " response omitted required evidence"}
	}
	var api smithy.APIError
	if errors.As(err, &api) {
		switch api.ErrorCode() {
		case "AccessDenied", "AccessDeniedException", "Forbidden":
			return &provider.Error{Code: "permission_denied", Operation: op, Message: "AWS denied the " + subject + " read"}
		case "NoSuchBucket", "NoSuchAccessPoint":
			return &provider.Error{Code: "not_found", Operation: op, Message: "AWS " + subject + " resource was not found"}
		case "SlowDown", "Throttling", "ThrottlingException", "ServiceUnavailable":
			return &provider.Error{Code: "aws_api_error", Operation: op, Retryable: true, Message: "AWS could not serve the " + subject + " read"}
		}
	}
	var response *smithyhttp.ResponseError
	if errors.As(err, &response) {
		switch status := response.HTTPStatusCode(); {
		case status == 403:
			return &provider.Error{Code: "permission_denied", Operation: op, Message: "AWS denied the " + subject + " read"}
		case status == 404:
			return &provider.Error{Code: "not_found", Operation: op, Message: "AWS " + subject + " resource or configuration was not found"}
		case status == 429 || status >= 500:
			return &provider.Error{Code: "aws_api_error", Operation: op, Retryable: true, Message: "AWS could not serve the " + subject + " read"}
		}
	}
	return &provider.Error{Code: "aws_api_error", Operation: op, Message: "AWS " + subject + " request failed"}
}
