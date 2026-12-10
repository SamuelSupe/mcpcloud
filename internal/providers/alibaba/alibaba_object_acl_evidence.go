package alibaba

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
)

func (a *alibabaAdapter) readOSSObjectACL(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := shared.ObjectACLOperation(a.Provider())
	op.RequestsPerRead = 3
	key, err := shared.ObjectACLKey(req, op)
	if err != nil {
		return provider.Page{}, err
	}
	access, err := ossAnonymousRequestContext(req, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	name, _ := shared.NativeLiteral(req.Params, "bucket_name")
	if !ossBucketPattern.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact OSS bucket name"}
	}
	account, err := a.ossAccessAccount(op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := shared.ExactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	if !ossRegionPattern.MatchString(region) {
		return provider.Page{}, &provider.Error{Code: "invalid_region", Operation: op.Name, Message: "expected one exact OSS region"}
	}
	credentials, err := a.ossAccessCredentials(ctx, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	client := ossAccessClient(credentials, region)
	page := provider.Page{Requests: 1}
	buckets, err := ossListOwnedBuckets(ctx, client, account, op.Name, &oss.ListBucketsRequest{Prefix: &name, MaxKeys: 1000})
	if err != nil {
		return page, err
	}
	owned := false
	for _, bucket := range buckets.Buckets {
		if oss.ToString(bucket.Name) == name && ossBucketRegion(bucket) == region {
			owned = true
			break
		}
	}
	if !owned {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, ResourceID: name, Message: "OSS did not confirm the bucket in the configured account and region"}
	}
	page.Requests++
	result, err := client.GetObjectAcl(ctx, &oss.GetObjectAclRequest{Bucket: &name, Key: &key})
	if err != nil {
		return page, ossStorageError(ctx, op.Name, err)
	}
	if result.Owner == nil || oss.ToString(result.Owner.ID) != account {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "OSS object ACL owner does not match the configured account"}
	}
	mode := oss.ToString(result.ACL)
	if mode != "default" && mode != "private" && mode != "public-read" && mode != "public-read-write" {
		return page, &provider.Error{Code: "invalid_provider_response", Operation: op.Name, Message: "OSS did not return a supported object ACL"}
	}
	id := "oss://" + name + "/" + key
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, key, "oss", "ACS::OSS::Object", "storage", "object", region, account)
	attrs := row["attributes"].(map[string]any)
	evidence := map[string]any{"object_acl": "collected", "acl_grant": "unavailable", "effective_access": "not_collected"}
	attrs["object_acl"], attrs["evidence"] = mode, evidence
	page.Rows, page.Scanned = []map[string]any{row}, 1
	source := "object"
	if mode == "default" {
		source = "bucket"
		page.Requests++
		acl, err := client.GetBucketAcl(ctx, &oss.GetBucketAclRequest{Bucket: &name})
		if err != nil {
			page.Incomplete = shared.StorageAccessIssue(op.Name, id, "could not read the inherited OSS bucket ACL", ossStorageError(ctx, op.Name, err))
			evidence["acl_grant"] = shared.StorageEvidenceState(page.Incomplete)
		} else if acl.Owner == nil || oss.ToString(acl.Owner.ID) != account {
			return provider.Page{Requests: page.Requests}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "OSS bucket ACL owner does not match the configured account"}
		} else {
			mode = oss.ToString(acl.ACL)
			if mode != "private" && mode != "public-read" && mode != "public-read-write" {
				page.Incomplete = shared.StorageAccessIssue(op.Name, id, "OSS did not return a supported bucket ACL", nil)
			}
		}
	}
	if page.Incomplete == nil {
		attrs["acl_source"], evidence["acl_grant"] = source, "collected"
		attrs["acl_anonymous_read"], attrs["acl_anonymous_write"] = mode != "private", mode == "public-read-write"
	}
	if access.ip.IsValid() {
		collectOSSObjectAccess(ctx, &page, req, row, client, account, name, key, access)
	}
	return page, nil
}
