package gcp

import (
	"context"
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/lazyregexp"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/url"
	"slices"
	"strconv"
)

const gcpStorageBucketsURL = "https://storage.googleapis.com/storage/v1/b"

const gcpAccessBucketFields = "name,location,projectNumber,iamConfiguration"

var gcpStorageBucketName = lazyregexp.New(`^[a-z0-9][a-z0-9_.-]{1,220}[a-z0-9]$`)

type gcpStorageACL struct {
	Entity, Role string
}

type gcpAccessBucket struct {
	Name, Location, ProjectNumber string
	IAMConfiguration              struct {
		UniformBucketLevelAccess struct{ Enabled *bool }
		PublicAccessPrevention   string
	}
	ACL *[]gcpStorageACL
}

type gcpStorageIAMPolicy struct {
	ResourceID string
	Bindings   []struct {
		Role      string
		Members   []string
		Condition *struct{}
	}
}

type gcpParentPrevention struct {
	Enforced *bool
	State    string
	Issue    *provider.Error
}

type gcpStorageWalk struct {
	Parent     gcpParentPrevention
	BucketPage string
	Buckets    []gcpAccessBucket
}

func (a *gcpAdapter) listGCPStorageAccess(ctx context.Context, scope string, req provider.QueryRequest) (provider.Page, error) {
	op := provider.GCPStorageAccessOperation
	if !shared.StorageAccessAllowed(a.profile, "storage") {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "profile services must allow storage"}
	}
	var walk gcpStorageWalk
	if req.PageToken != "" && json.Unmarshal([]byte(req.PageToken), &walk) != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "invalid GCP storage scan cursor"}
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	switch {
	case walk.Parent.State == "":
		walk.Parent = gcpProjectPrevention(ctx, client, shared.ScopeTail(scope), op)
		if ctx.Err() != nil {
			return page, ctx.Err()
		}
	case len(walk.Buckets) == 0:
		size := 25
		if req.Limit > 0 {
			size = min(size, req.Limit)
		}
		params := url.Values{"project": {shared.ScopeTail(scope)}, "maxResults": {strconv.Itoa(size)}, "projection": {"noAcl"}, "fields": {"nextPageToken,items(" + gcpAccessBucketFields + ")"}}
		if walk.BucketPage != "" {
			params.Set("pageToken", walk.BucketPage)
		}
		var response struct {
			Items         []gcpAccessBucket
			NextPageToken string
		}
		if err := gcpJSONRequest(ctx, client, http.MethodGet, gcpStorageBucketsURL+"?"+params.Encode(), nil, op, &response); err != nil {
			return page, err
		}
		if response.NextPageToken != "" && response.NextPageToken == walk.BucketPage {
			return page, &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "Cloud Storage returned a repeated bucket page token"}
		}
		walk.BucketPage = response.NextPageToken
		for _, bucket := range response.Items {
			if !gcpStorageBucketName.MatchString(bucket.Name) || bucket.Location == "" {
				return page, &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "Cloud Storage did not return a valid bucket name and location"}
			}
			if shared.StorageRegionAllowed(bucket.Location, a.profile.Regions) {
				walk.Buckets = append(walk.Buckets, bucket)
			} else {
				page.Scanned++
			}
		}
		if len(walk.Buckets) == 0 && walk.BucketPage == "" {
			return page, nil
		}
	default:
		bucket := walk.Buckets[0]
		walk.Buckets = walk.Buckets[1:]
		if !gcpStorageBucketName.MatchString(bucket.Name) {
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "invalid bucket in GCP storage scan cursor"}
		}
		page = a.gcpBucketAccessPage(ctx, client, scope, op, bucket, walk.Parent, req.RequestBudget != 1)
		if ctx.Err() != nil {
			return page, ctx.Err()
		}
		if len(walk.Buckets) == 0 && walk.BucketPage == "" {
			return page, nil
		}
	}
	cursor, _ := json.Marshal(walk)
	page.NextToken = string(cursor)
	return page, nil
}

func gcpProjectPrevention(ctx context.Context, client *http.Client, project, op string) gcpParentPrevention {
	var policy struct {
		Spec struct {
			Rules []struct {
				Enforce   *bool
				Condition *struct{}
			}
		}
	}
	endpoint := "https://orgpolicy.googleapis.com/v2/projects/" + url.PathEscape(project) + "/policies/storage.publicAccessPrevention:getEffectivePolicy"
	err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, op, &policy)
	if err != nil {
		issue := shared.StorageAccessIssue(op, "projects/"+project, "could not read the effective parent public access prevention setting", err)
		return gcpParentPrevention{State: shared.StorageEvidenceState(err), Issue: issue}
	}
	if len(policy.Spec.Rules) != 1 || policy.Spec.Rules[0].Enforce == nil || policy.Spec.Rules[0].Condition != nil {
		return gcpParentPrevention{State: "unavailable"}
	}
	return gcpParentPrevention{Enforced: policy.Spec.Rules[0].Enforce, State: "collected"}
}

func (a *gcpAdapter) gcpBucketAccessPage(ctx context.Context, client *http.Client, scope, op string, bucket gcpAccessBucket, parent gcpParentPrevention, canReadACL bool) provider.Page {
	id := "//storage.googleapis.com/" + bucket.Name
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, bucket.Name, "storage", "storage.googleapis.com/Bucket", "storage", "bucket", shared.StorageRegion(bucket.Location), shared.ScopeTail(scope))
	page := provider.Page{Rows: []map[string]any{row}, Requests: 1}
	attrs := row["attributes"].(map[string]any)
	evidence := map[string]any{"acl": "unavailable", "policy": "unavailable", "inherited_policy": "not_collected", "public_access_block": "unavailable", "object_acl": "not_collected", "parent_public_access_prevention": "not_applicable"}
	attrs["access_surface"], attrs["evidence"] = "gcs_bucket", evidence
	var blocked *bool
	prevention := bucket.IAMConfiguration.PublicAccessPrevention
	// The Bucket resource defaults to inherited when the PAP property is absent.
	switch prevention {
	case "enforced":
		value := true
		blocked = &value
		attrs["public_access_prevention"] = prevention
	case "", "inherited":
		attrs["public_access_prevention"] = "inherited"
		evidence["parent_public_access_prevention"] = parent.State
		if parent.Enforced != nil {
			blocked = parent.Enforced
			attrs["parent_public_access_prevention"] = *parent.Enforced
		}
	}
	if blocked != nil {
		attrs["public_access_blocked"] = *blocked
		evidence["public_access_block"] = "collected"
		if *blocked {
			attrs["anonymous_read"], attrs["anonymous_write"] = false, false
		}
	} else if prevention == "" || prevention == "inherited" {
		page.Incomplete = parent.Issue
		if page.Incomplete == nil && parent.State != "not_collected" {
			page.Incomplete = shared.StorageAccessIssue(op, scope, "could not determine the effective parent public access prevention setting", nil)
		}
	} else {
		page.Incomplete = shared.StorageAccessIssue(op, id, "Cloud Storage returned an unrecognized public access prevention setting", nil)
	}
	var policy gcpStorageIAMPolicy
	endpoint := gcpStorageBucketsURL + "/" + url.PathEscape(bucket.Name)
	err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint+"/iam?optionsRequestedPolicyVersion=3", nil, op, &policy)
	evidence["policy"] = shared.StorageEvidenceState(err)
	if err == nil {
		anonymous, authenticated := []string{}, []string{}
		conditional := false
		for _, binding := range policy.Bindings {
			public := slices.Contains(binding.Members, "allUsers")
			auth := slices.Contains(binding.Members, "allAuthenticatedUsers")
			if public {
				anonymous = append(anonymous, binding.Role)
			}
			if auth {
				authenticated = append(authenticated, binding.Role)
			}
			conditional = conditional || (public || auth) && binding.Condition != nil
		}
		slices.Sort(anonymous)
		slices.Sort(authenticated)
		attrs["policy_anonymous_roles"], attrs["policy_authenticated_public_roles"] = slices.Compact(anonymous), slices.Compact(authenticated)
		attrs["policy_grants_anonymous"], attrs["policy_grants_authenticated_public"] = len(anonymous) != 0, len(authenticated) != 0
		attrs["policy_conditional_public"], evidence["policy"] = conditional, "collected"
	} else {
		page.Incomplete = shared.StorageAccessIssue(op, id, "could not read the bucket IAM policy", err)
	}
	if ctx.Err() != nil {
		return page
	}
	uniform := bucket.IAMConfiguration.UniformBucketLevelAccess.Enabled
	if uniform == nil {
		if page.Incomplete == nil {
			page.Incomplete = shared.StorageAccessIssue(op, id, "Cloud Storage did not report the bucket access mode", nil)
		}
		return page
	}
	attrs["uniform_bucket_level_access"] = *uniform
	if *uniform {
		evidence["acl"], evidence["object_acl"] = "not_applicable", "not_applicable"
		return page
	}
	if bucket.ACL == nil && canReadACL {
		page.Requests++
		var acl struct {
			Items []gcpStorageACL
		}
		err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint+"/acl?fields=items(entity,role)", nil, op, &acl)
		if err == nil {
			bucket.ACL = &acl.Items
		} else {
			evidence["acl"] = shared.StorageEvidenceState(err)
			if page.Incomplete == nil {
				page.Incomplete = shared.StorageAccessIssue(op, id, "could not read the bucket ACL", err)
			}
		}
	}
	if bucket.ACL != nil {
		list, write := false, false
		for _, entry := range *bucket.ACL {
			if entry.Entity == "allUsers" {
				list = list || entry.Role == "READER" || entry.Role == "WRITER" || entry.Role == "OWNER"
				write = write || entry.Role == "WRITER" || entry.Role == "OWNER"
			}
		}
		attrs["acl_anonymous_list"], attrs["acl_anonymous_write"], evidence["acl"] = list, write, "collected"
	} else if page.Incomplete == nil && !canReadACL {
		page.Incomplete = shared.StorageAccessIssue(op, id, "bucket ACL evidence was unavailable within the request budget", nil)
		if op == provider.GCPStorageAccessOperation {
			page.Incomplete.Code = "query_budget_exceeded"
		}
	}
	return page
}

func (a *gcpAdapter) readGCPBucketAccess(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := req.Operation
	if !shared.StorageAccessAllowed(a.profile, "storage") {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "profile services must allow storage"}
	}
	project, err := shared.NativeIdentifier(req.Params, "project_id")
	if err != nil {
		return provider.Page{}, shared.DeepParameterError(op, err)
	}
	scope, err := a.scope("projects/" + project)
	if err != nil {
		return provider.Page{}, err
	}
	name, _ := shared.NativeString(req.Params, "bucket")
	if !gcpStorageBucketName.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op, Message: "bucket must be a valid Cloud Storage bucket name"}
	}
	if req.RequestBudget > 0 && req.RequestBudget < 3 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op, Message: "verifying the project and reading bucket metadata and IAM requires three provider requests"}
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, err
	}
	var projectData struct{ ProjectNumber string }
	projectURL := "https://cloudresourcemanager.googleapis.com/v1/projects/" + url.PathEscape(project)
	if err := gcpJSONRequest(ctx, client, http.MethodGet, projectURL, nil, op, &projectData); err != nil {
		return provider.Page{Requests: 1}, err
	}
	var bucket gcpAccessBucket
	params := url.Values{"projection": {"full"}, "fields": {gcpAccessBucketFields + ",acl(entity,role)"}}
	if err := gcpJSONRequest(ctx, client, http.MethodGet, gcpStorageBucketsURL+"/"+url.PathEscape(name)+"?"+params.Encode(), nil, op, &bucket); err != nil {
		return provider.Page{Requests: 2}, err
	}
	if projectData.ProjectNumber == "" || bucket.ProjectNumber != projectData.ProjectNumber || bucket.Name != name {
		return provider.Page{Requests: 2}, &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "bucket does not belong to the configured project"}
	}
	if _, err := shared.VerifyDetailRegion(shared.StorageRegion(bucket.Location), req.Region, a.profile.Regions, op); err != nil {
		return provider.Page{Requests: 2}, err
	}
	page := a.gcpBucketAccessPage(ctx, client, scope, op, bucket, gcpParentPrevention{State: "not_collected"}, false)
	page.Requests += 2
	page.Scanned = 1
	if ctx.Err() != nil {
		return page, ctx.Err()
	}
	return page, nil
}
