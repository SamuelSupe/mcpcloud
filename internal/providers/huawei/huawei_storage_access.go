package huawei

import (
	"context"
	"encoding/xml"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"io"
	"regexp"
	"strings"
)

var obsBucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

const obsAccessRequests = 4

func (a *huaweiAdapter) scanOBSAccess(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.HuaweiStorageAccessOperation
	account, err := shared.StorageBucketAccount(a.profile, "obs", op, req.Accounts)
	if err != nil {
		return provider.Page{}, err
	}
	return shared.ScanBucketEvidence(ctx, req, op, 3, func(string) ([]shared.StorageBucket, string, error) {
		buckets, err := a.ownedOBSBuckets(ctx, account, op)
		return buckets, "", err
	}, func(bucket shared.StorageBucket) (provider.Page, error) {
		return a.obsBucketEvidence(ctx, bucket, account, op)
	})
}

func (a *huaweiAdapter) readOBSAccess(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := req.Operation
	name, err := shared.StorageBucketParams(req, "bucket_name", obsBucketName, obsAccessRequests)
	if err != nil {
		return provider.Page{}, err
	}
	account, err := shared.StorageBucketAccount(a.profile, "obs", op, nil)
	if err != nil {
		return provider.Page{}, err
	}
	buckets, err := a.ownedOBSBuckets(ctx, account, op)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	bucket, err := shared.OwnedStorageBucket(buckets, a.profile.Regions, name, req.Region, op)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	page, err := a.obsBucketEvidence(ctx, bucket, account, op)
	page.Requests++
	page.Scanned = len(page.Rows)
	return page, err
}

func (a *huaweiAdapter) ownedOBSBuckets(ctx context.Context, account, op string) ([]shared.StorageBucket, error) {
	body, _, err := a.readOBSMetadata(ctx, op, shared.StorageBucket{}, "", "", "OBJECT")
	if err != nil {
		return nil, err
	}
	var result struct {
		XMLName xml.Name          `xml:"ListAllMyBucketsResult"`
		Owner   string            `xml:"Owner>ID"`
		Buckets []huaweiOBSBucket `xml:"Buckets>Bucket"`
	}
	if xml.Unmarshal(body, &result) != nil {
		return nil, &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "OBS did not return a valid bucket inventory"}
	}
	if result.Owner != account {
		return nil, &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "OBS inventory owner does not match the configured account"}
	}
	buckets := make([]shared.StorageBucket, 0, len(result.Buckets))
	for _, b := range result.Buckets {
		if (b.BucketType == "" || strings.EqualFold(b.BucketType, "OBJECT")) && (b.Location == "" || shared.StorageRegionAllowed(b.Location, a.profile.Regions)) {
			buckets = append(buckets, shared.StorageBucket{Name: b.Name, Region: shared.StorageRegion(b.Location)})
		}
	}
	return buckets, nil
}

func (a *huaweiAdapter) obsBucketEvidence(ctx context.Context, bucket shared.StorageBucket, account, op string) (provider.Page, error) {
	if !obsBucketName.MatchString(bucket.Name) || !shared.StorageEndpointRegion.MatchString(bucket.Region) || !shared.StorageRegionAllowed(bucket.Region, a.profile.Regions) {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: op, ResourceID: bucket.Name, Message: "OBS bucket name or region could not be verified"}
	}
	if strings.Contains(bucket.Name, ".") {
		return provider.Page{}, &provider.Error{Code: "capability_unavailable", Operation: op, ResourceID: bucket.Name, Message: "dotted OBS bucket names cannot be verified using the regional HTTPS bucket endpoint"}
	}
	row, attrs := shared.BucketEvidenceRow(a.Provider(), a.name, account, "obs", "OBS::Bucket", bucket)
	row["scope"] = map[string]any{"account_id": account}
	evidence := attrs["evidence"].(map[string]any)
	page := provider.Page{Rows: []map[string]any{row}}
	body, _, err := a.readOBSMetadata(ctx, op, bucket, "", "acl", "")
	page.Requests++
	var acl struct {
		XMLName xml.Name `xml:"AccessControlPolicy"`
		Owner   string   `xml:"Owner>ID"`
		Grants  []struct {
			Account    string `xml:"Grantee>ID"`
			Group      string `xml:"Grantee>Canned"`
			Permission string
			Delivered  *bool
		} `xml:"AccessControlList>Grant"`
	}
	if err == nil && xml.Unmarshal(body, &acl) == nil && acl.Owner != "" {
		if acl.Owner != account {
			return provider.Page{Requests: page.Requests}, &provider.Error{Code: "scope_not_allowed", Operation: op, ResourceID: bucket.Name, Message: "OBS bucket ACL owner does not match the configured account"}
		}
		public, read, write, delivered, external := false, false, false, false, false
		deliveryKnown := true
		for _, grant := range acl.Grants {
			external = external || grant.Account != "" && grant.Account != account
			if grant.Group == "Everyone" {
				public = true
				read = read || grant.Permission == "READ" || grant.Permission == "FULL_CONTROL"
				write = write || grant.Permission == "WRITE" || grant.Permission == "FULL_CONTROL"
				deliveryKnown = deliveryKnown && grant.Delivered != nil
				delivered = delivered || grant.Delivered != nil && *grant.Delivered
			}
		}
		attrs["acl_anonymous_grant"], attrs["acl_anonymous_read"], attrs["acl_anonymous_write"] = public, read, write
		attrs["acl_cross_account_grant"] = external
		if deliveryKnown || delivered {
			attrs["acl_public_grant_delivered"] = delivered
		}
		evidence["acl"] = "collected"
	} else {
		shared.RecordBucketEvidenceFailure(&page, attrs, "acl", op, bucket.Name, "could not read OBS bucket ACL", err)
	}
	if ctx.Err() != nil {
		return page, ctx.Err()
	}
	body, code, err := a.readOBSMetadata(ctx, op, bucket, "", "publicAccessBlock", "")
	page.Requests++
	var block struct {
		XMLName                                                                     xml.Name `xml:"PublicAccessBlockConfiguration"`
		BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets *bool
	}
	var flags map[string]bool
	switch {
	case code == "NoSuchPublicAccessBlockConfiguration":
		f := false
		flags = shared.StorageBlockFlags(&f, &f, &f, &f)
		shared.SetStorageBlockAttributes(attrs, "bucket_public_access_block", flags)
		evidence["public_access_block"] = "not_configured"
	case err == nil && xml.Unmarshal(body, &block) == nil:
		flags = shared.StorageBlockFlags(block.BlockPublicAcls, block.IgnorePublicAcls, block.BlockPublicPolicy, block.RestrictPublicBuckets)
		shared.SetStorageBlockAttributes(attrs, "bucket_public_access_block", flags)
		if len(flags) == 4 {
			evidence["public_access_block"] = "collected"
		} else {
			shared.RecordBucketEvidenceFailure(&page, attrs, "public_access_block", op, bucket.Name, "could not read all OBS bucket public access block settings", err)
		}
	default:
		shared.RecordBucketEvidenceFailure(&page, attrs, "public_access_block", op, bucket.Name, "could not read all OBS bucket public access block settings", err)
	}
	if ctx.Err() != nil {
		return page, ctx.Err()
	}
	body, code, err = a.readOBSMetadata(ctx, op, bucket, "", "policyStatus", "")
	page.Requests++
	var policy struct {
		XMLName  xml.Name `xml:"PolicyStatus"`
		IsPublic *bool
	}
	switch {
	case err == nil && xml.Unmarshal(body, &policy) == nil && policy.IsPublic != nil:
		attrs["policy_is_public"], evidence["policy"] = *policy.IsPublic, "collected"
	case code == "NoSuchBucketPolicy":
		attrs["policy_is_public"], evidence["policy"] = false, "not_configured"
	default:
		shared.RecordBucketEvidenceFailure(&page, attrs, "policy", op, bucket.Name, "could not read the OBS bucket policy public status", err)
	}
	if flags["ignore_public_acls"] && (evidence["policy"] == "not_configured" || flags["restrict_public_buckets"] && attrs["policy_is_public"] == true) {
		attrs["public_access_blocked"], attrs["anonymous_read"], attrs["anonymous_write"] = true, false, false
	}
	return page, ctx.Err()
}

func (a *huaweiAdapter) readOBSMetadata(ctx context.Context, op string, bucket shared.StorageBucket, object, subresource, kind string) ([]byte, string, error) {
	req, err := a.newHuaweiOBSRequest(ctx, op, bucket.Name, bucket.Region, object, subresource, kind)
	if err != nil {
		return nil, "", err
	}
	resp, err := huaweiOBSHTTPClient(ctx).Do(req)
	if err != nil {
		return nil, "", huaweiDeepError(op, err)
	}
	defer resp.Body.Close()
	const maxBody = 4 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		return nil, "", &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "OBS metadata response was unreadable or oversized"}
	}
	if resp.StatusCode != 200 {
		var failure struct{ Code string }
		_ = xml.Unmarshal(body, &failure)
		if resp.StatusCode != 404 {
			failure.Code = ""
		}
		return nil, failure.Code, shared.StorageHTTPError(op, "OBS metadata request failed", resp.StatusCode)
	}
	return body, "", nil
}
