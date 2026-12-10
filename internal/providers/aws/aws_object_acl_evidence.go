package aws

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"net/netip"
	"strings"
)

func (a *awsAdapter) readObjectACL(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := shared.ObjectACLOperation(a.Provider())
	op.RequestsPerRead = 4
	key, err := shared.ObjectACLKey(req, op)
	if err != nil {
		return provider.Page{}, err
	}
	var source netip.Addr
	var secure bool
	_, hasIP := req.Params["client_ip"]
	_, hasTransport := req.Params["transport"]
	if hasIP || hasTransport {
		address, _ := shared.NativeLiteral(req.Params, "client_ip")
		transport, _ := shared.NativeLiteral(req.Params, "transport")
		source, err = netip.ParseAddr(address)
		if err != nil || source.Zone() != "" || (transport != "https" && transport != "http") {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "client_ip and http or https transport are required together"}
		}
		source, secure = source.Unmap(), transport == "https"
	}
	bucket, _ := shared.NativeLiteral(req.Params, "bucket_name")
	if !awsStorageBucketName.MatchString(bucket) || strings.HasSuffix(bucket, "-s3alias") || strings.HasSuffix(bucket, "--x-s3") || strings.HasSuffix(bucket, "--ol-s3") || strings.HasSuffix(bucket, ".mrap") || strings.HasSuffix(bucket, "--table-s3") {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected a general-purpose S3 bucket name"}
	}
	region, account, err := a.awsStorageScope(req.Region, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	cfg, err := a.sdkConfig(ctx, region, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	identity, stsReqs, err := a.verifyCallerAccount(ctx, cfg, account, op.Name)
	page := provider.Page{Requests: stsReqs}
	if err != nil {
		return page, err
	}
	client := s3.NewFromConfig(cfg)
	page.Requests++
	location, err := client.GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: &bucket, ExpectedBucketOwner: &account})
	if err != nil {
		return page, awsReadError(ctx, op.Name, "S3 bucket location", err)
	}
	actual := string(location.LocationConstraint)
	switch actual {
	case "":
		actual = "us-east-1"
	case "EU":
		actual = "eu-west-1"
	}
	if actual != region {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "bucket region does not match the requested region"}
	}
	page.Requests++
	acl, err := client.GetObjectAcl(ctx, &s3.GetObjectAclInput{Bucket: &bucket, Key: &key, ExpectedBucketOwner: &account})
	if err != nil {
		return page, awsReadError(ctx, op.Name, "S3 object ACL", err)
	}
	if acl.Owner == nil {
		return page, &provider.Error{Code: "invalid_provider_response", Operation: op.Name, Message: "S3 did not report the object ACL owner"}
	}
	id := "s3://" + bucket + "/" + key
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, key, "s3", "AWS::S3::Object", "storage", "object", region, account)
	attrs := row["attributes"].(map[string]any)
	anonymous, authenticated := false, false
	for _, grant := range acl.Grants {
		if grant.Grantee == nil || grant.Grantee.URI == nil || (grant.Permission != types.PermissionRead && grant.Permission != types.PermissionFullControl) {
			continue
		}
		switch *grant.Grantee.URI {
		case "http://acs.amazonaws.com/groups/global/AllUsers":
			anonymous = true
		case "http://acs.amazonaws.com/groups/global/AuthenticatedUsers":
			authenticated = true
		}
	}
	attrs["acl_anonymous_read"], attrs["acl_authenticated_public_read"] = anonymous, authenticated
	evidence := map[string]any{"object_acl": "collected", "object_ownership": "unavailable", "effective_access": "not_collected"}
	attrs["evidence"] = evidence
	page.Rows, page.Scanned = []map[string]any{row}, 1
	page.Requests++
	ownership, err := client.GetBucketOwnershipControls(ctx, &s3.GetBucketOwnershipControlsInput{Bucket: &bucket, ExpectedBucketOwner: &account})
	if err != nil {
		if awsS3OptionalConfigurationError(err, "OwnershipControlsNotFoundError") {
			evidence["object_ownership"] = "not_configured"
		} else {
			upstream := awsReadError(ctx, op.Name, "S3 Object Ownership", err)
			evidence["object_ownership"] = shared.StorageEvidenceState(upstream)
			page.Incomplete = shared.StorageAccessIssue(op.Name, id, "could not read object ownership settings", upstream)
		}
	} else if ownership.OwnershipControls != nil && len(ownership.OwnershipControls.Rules) == 1 {
		mode := ownership.OwnershipControls.Rules[0].ObjectOwnership
		switch mode {
		case types.ObjectOwnershipBucketOwnerEnforced, types.ObjectOwnershipBucketOwnerPreferred, types.ObjectOwnershipObjectWriter:
			attrs["object_ownership"], evidence["object_ownership"] = string(mode), "collected"
			if mode == types.ObjectOwnershipBucketOwnerEnforced {
				evidence["object_acl_applicability"] = "not_applicable"
			}
		}
	}
	if source.IsValid() {
		collectAWSObjectPolicy(ctx, req, &page, row, cfg, shared.Deref(identity.Arn), account, bucket, key, source, secure)
	}
	return page, nil
}
