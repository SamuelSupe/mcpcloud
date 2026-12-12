package aws

import (
	"context"
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/lazyregexp"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

var awsStorageBucketName = lazyregexp.New(`^[A-Za-z0-9][A-Za-z0-9._-]{2,254}$`)

var awsStoragePointName = lazyregexp.New(`^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$`)

const awsBucketReadRequests = 6

const awsAccessPointReadRequests = 4

func awsStorageOperations() []provider.Operation {
	bucket := shared.Operation(provider.AWSBucketAccessOperation, model.ProviderAWS, "s3", "Verify one owned regional bucket and read ACL, policy status and effective account/bucket public access block", shared.DetailParameters("bucket_name"))
	bucket.RequestsPerRead = awsBucketReadRequests
	point := shared.Operation(provider.AWSAccessPointOperation, model.ProviderAWS, "s3", "Read one regional S3 access point's network origin, backing bucket, policy status and access block", shared.DetailParameters("access_point_name"))
	point.RequestsPerRead = awsAccessPointReadRequests
	return []provider.Operation{bucket, point, shared.ObjectACLOperation(model.ProviderAWS)}
}

type awsStorageWalk struct {
	AccessPoints bool
	AccountBlock awsPublicAccessBlock
	Token        string
	Names        []string
}

func (a *awsAdapter) scanAWSStorageAccess(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AWSStorageAccessOperation
	region, account, err := a.awsStorageScope(req.Region, op)
	if err != nil {
		return provider.Page{}, err
	}
	if _, err := shared.RestrictValues(a.profile.Scopes.Accounts, req.Accounts, op, "account"); err != nil {
		return provider.Page{}, err
	}
	var walk awsStorageWalk
	if req.PageToken != "" && json.Unmarshal([]byte(req.PageToken), &walk) != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "invalid AWS storage scan cursor"}
	}
	cfg, err := a.sdkConfig(ctx, region, op)
	if err != nil {
		return provider.Page{}, err
	}
	var page provider.Page
	switch {
	case req.PageToken == "":
		if req.RequestBudget == 1 {
			return page, awsStorageBudgetError(op, "", "caller verification and account public access block require two provider requests")
		}
		_, stsReqs, err := a.verifyCallerAccount(ctx, cfg, account, op)
		page.Requests = stsReqs
		if err != nil {
			return page, err
		}
		page.Requests++
		walk.AccountBlock, page.Incomplete = awsAccountPublicAccessBlock(ctx, cfg, account, op)
	case len(walk.Names) == 0:
		if req.RequestBudget == 1 {
			return page, awsStorageBudgetError(op, "", "caller verification and one inventory page require two provider requests")
		}
		_, stsReqs, err := a.verifyCallerAccount(ctx, cfg, account, op)
		page.Requests = stsReqs
		if err != nil {
			return page, err
		}
		limit := int32(min(50, max(1, req.Limit)))
		token := awsOptionalString(walk.Token)
		page.Requests++
		if walk.AccessPoints {
			out, err := s3control.NewFromConfig(cfg).ListAccessPoints(ctx, &s3control.ListAccessPointsInput{AccountId: &account, MaxResults: limit, NextToken: token})
			if err != nil {
				page.Incomplete = shared.StorageAccessIssue(op, account, "could not list regional S3 access points", awsStorageError(ctx, op, err))
				walk.Token = ""
				break
			}
			walk.Token = awsbase.ToString(out.NextToken)
			for _, point := range out.AccessPointList {
				walk.Names = append(walk.Names, awsbase.ToString(point.Name))
			}
		} else {
			out, err := s3.NewFromConfig(cfg).ListBuckets(ctx, &s3.ListBucketsInput{BucketRegion: &region, MaxBuckets: &limit, ContinuationToken: token})
			if err != nil {
				page.Incomplete = shared.StorageAccessIssue(op, account, "could not list regional S3 buckets", awsStorageError(ctx, op, err))
				walk.Token = ""
				break
			}
			walk.Token = awsbase.ToString(out.ContinuationToken)
			for _, bucket := range out.Buckets {
				name := awsbase.ToString(bucket.Name)
				if bucket.BucketRegion == nil || *bucket.BucketRegion != region {
					page.Incomplete = &provider.Error{Code: "invalid_provider_response", Operation: op, ResourceID: name, Message: "S3 did not confirm the bucket is in the requested region"}
					page.Scanned++
					continue
				}
				walk.Names = append(walk.Names, name)
			}
		}
		if walk.Token != "" && walk.Token == awsbase.ToString(token) {
			walk.Token = ""
			page.Incomplete = &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "AWS repeated a storage inventory continuation token"}
		}
	default:
		name := walk.Names[0]
		walk.Names = walk.Names[1:]
		switch {
		case walk.AccessPoints && !awsStoragePointName.MatchString(name), !walk.AccessPoints && !awsStorageBucketName.MatchString(name):
			page.Incomplete = &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "AWS inventory returned an invalid bucket or access point name"}
		case req.RequestBudget == 1 || !walk.AccessPoints && req.RequestBudget == 2:
			return page, awsStorageBudgetError(op, name, "the remaining request budget cannot read all access evidence for this resource")
		case walk.AccessPoints:
			page = a.awsAccessPointEvidence(ctx, cfg, account, op, name, walk.AccountBlock)
		default:
			page = a.awsBucketAccessEvidence(ctx, cfg, account, op, name, walk.AccountBlock)
		}
		page.Scanned = 1
	}
	if ctx.Err() != nil {
		return page, ctx.Err()
	}
	if req.PageToken != "" && len(walk.Names) == 0 && walk.Token == "" {
		if walk.AccessPoints {
			return page, nil
		}
		walk.AccessPoints = true
	}
	raw, err := json.Marshal(walk)
	page.NextToken = string(raw)
	return page, err
}

func (a *awsAdapter) readAWSStorageAccess(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := req.Operation
	key, validName, requests := "bucket_name", awsStorageBucketName, awsBucketReadRequests
	if op == provider.AWSAccessPointOperation {
		key, validName, requests = "access_point_name", awsStoragePointName, awsAccessPointReadRequests
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "cursor_not_supported", Operation: op, Message: "storage access detail reads return one resource"}
	}
	name, err := shared.AwsDirectIdentifier(req, key)
	if err != nil {
		return provider.Page{}, err
	}
	if len(req.Params) != 1 || !validName.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op, Message: key + " must identify one S3 resource by name"}
	}
	region, account, err := a.awsStorageScope(req.Region, op)
	if err != nil {
		return provider.Page{}, err
	}
	if req.RequestBudget > 0 && req.RequestBudget < requests {
		return provider.Page{}, awsStorageBudgetError(op, name, "the request budget cannot verify scope and collect this resource's storage evidence")
	}
	cfg, err := a.sdkConfig(ctx, region, op)
	if err != nil {
		return provider.Page{}, err
	}
	_, stsReqs, err := a.verifyCallerAccount(ctx, cfg, account, op)
	page := provider.Page{Requests: stsReqs}
	if err != nil {
		return page, err
	}
	if op == provider.AWSBucketAccessOperation {
		page.Requests++
		location, err := s3.NewFromConfig(cfg).GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: &name, ExpectedBucketOwner: &account})
		if err != nil {
			return page, awsStorageError(ctx, op, err)
		}
		actual := string(location.LocationConstraint)
		switch actual {
		case "":
			actual = "us-east-1"
		case "EU":
			actual = "eu-west-1"
		}
		if actual != region {
			return page, &provider.Error{Code: "scope_not_allowed", Operation: op, ResourceID: name, Message: "bucket region does not match the requested region"}
		}
	}
	page.Requests++
	accountBlock, issue := awsAccountPublicAccessBlock(ctx, cfg, account, op)
	if ctx.Err() != nil {
		return page, ctx.Err()
	}
	var detail provider.Page
	if op == provider.AWSBucketAccessOperation {
		detail = a.awsBucketAccessEvidence(ctx, cfg, account, op, name, accountBlock)
	} else {
		detail = a.awsAccessPointEvidence(ctx, cfg, account, op, name, accountBlock)
	}
	detail.Requests += page.Requests
	detail.Scanned = len(detail.Rows)
	if detail.Incomplete == nil {
		detail.Incomplete = issue
	}
	if len(detail.Rows) == 0 && detail.Incomplete != nil {
		return detail, detail.Incomplete
	}
	return detail, ctx.Err()
}

func (a *awsAdapter) awsStorageScope(region, op string) (string, string, error) {
	if !shared.StorageAccessAllowed(a.profile, "s3") {
		return "", "", &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "profile services must allow storage or s3"}
	}
	account, err := shared.SingleDetailAccount(a.profile, op)
	if err != nil {
		return "", "", err
	}
	region, err = shared.ExactDetailRegion(region, a.profile.Regions, op)
	if err == nil && (!awsRegionPattern.MatchString(region) || region == "global") {
		err = &provider.Error{Code: "invalid_region", Operation: op, Message: "an exact AWS region is required"}
	}
	return region, account, err
}

func verifyAWSCallerAccount(ctx context.Context, cfg awsbase.Config, account, op string) error {
	_, err := awsCallerIdentity(ctx, cfg, account, op)
	return err
}

func awsCallerIdentity(ctx context.Context, cfg awsbase.Config, account, op string) (*sts.GetCallerIdentityOutput, error) {
	identity, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, awsReadError(ctx, op, "caller identity", err)
	}
	if awsbase.ToString(identity.Account) != account {
		return nil, &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "AWS caller account does not match the configured account"}
	}
	return identity, nil
}

func awsOptionalString(text string) *string {
	if text == "" {
		return nil
	}
	return &text
}

func awsStorageBudgetError(op, id, message string) *provider.Error {
	return &provider.Error{Code: "query_budget_exceeded", Operation: op, ResourceID: id, Message: message}
}
