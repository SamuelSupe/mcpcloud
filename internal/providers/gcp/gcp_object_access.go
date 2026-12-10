package gcp

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/url"
	"slices"
)

func collectGCPObjectPublicRead(ctx context.Context, client *http.Client, req provider.NativeRequest, project, endpoint, key, id string, bucket gcpAccessBucket, page *provider.Page, attrs, evidence map[string]any) {
	op := req.Operation
	evidence["effective_access"] = "unavailable"
	fail := func(field string, err error) {
		evidence[field] = shared.StorageEvidenceState(err)
		if page.Incomplete == nil {
			page.Incomplete = shared.StorageAccessIssue(op, id, "could not verify "+field, err)
		}
	}
	hasBudget := func(field string) bool {
		if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
			fail(field, &provider.Error{Code: "query_budget_exceeded", Operation: op})
			return false
		}
		return true
	}
	var blocked *bool
	switch bucket.IAMConfiguration.PublicAccessPrevention {
	case "enforced":
		value := true
		blocked = &value
	case "", "inherited":
		if hasBudget("public_access_block") {
			page.Requests++
			parent := gcpProjectPrevention(ctx, client, project, op)
			blocked = parent.Enforced
			if parent.Issue != nil {
				fail("public_access_block", parent.Issue)
			} else if blocked == nil {
				fail("public_access_block", shared.InvalidDatabaseResponse(op, "conditional or missing effective project prevention setting"))
			}
		}
	default:
		fail("public_access_block", shared.InvalidDatabaseResponse(op, "unknown bucket public access prevention setting"))
	}
	if blocked == nil {
		return
	}
	attrs["public_access_blocked"], evidence["public_access_block"] = *blocked, "collected"
	if *blocked {
		attrs["anonymous_read"], attrs["anonymous_read_denial_reason"], evidence["effective_access"] = false, "public_access_prevention", "collected"
		return
	}
	if attrs["acl_anonymous_read"] == true {
		attrs["bucket_configuration_allows_anonymous_read"] = true
		return
	}
	if !hasBudget("policy") {
		return
	}
	var policy *gcpStorageIAMPolicy
	page.Requests++
	if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint+"/iam?optionsRequestedPolicyVersion=3", nil, op, &policy); err != nil {
		fail("policy", err)
	} else if policy == nil {
		fail("policy", shared.InvalidDatabaseResponse(op, "missing bucket IAM policy"))
	} else {
		evidence["policy"] = "collected"
		if policy.grantsAnonymousObjectRead() {
			attrs["bucket_configuration_allows_anonymous_read"] = true
			return
		}
	}
	if enabled := bucket.IAMConfiguration.UniformBucketLevelAccess.Enabled; enabled == nil || !*enabled {
		return
	}
	// Managed folders are optional at every level, even when a child folder exists.
	depth := 0
	policies := 0
	complete := true
	for i := 0; i < len(key) && depth < 15; i++ {
		if key[i] != '/' {
			continue
		}
		depth++
		if !hasBudget("managed_folder_policy") {
			complete = false
			break
		}
		folder := key[:i+1]
		var folderPolicy *gcpStorageIAMPolicy
		page.Requests++
		status, err := gcpJSONRequestStatus(ctx, client, http.MethodGet, endpoint+"/managedFolders/"+url.PathEscape(folder)+"/iam?optionsRequestedPolicyVersion=3", nil, op, &folderPolicy)
		if status == http.StatusNotFound {
			continue
		}
		if err == nil && (folderPolicy == nil || folderPolicy.ResourceID != "projects/_/buckets/"+bucket.Name+"/managedFolders/"+folder) {
			err = shared.InvalidDatabaseResponse(op, "managed folder policy did not confirm the requested resource")
		}
		if err != nil {
			if complete {
				fail("managed_folder_policy", err)
			}
			complete = false
			if ctx.Err() != nil {
				break
			}
			continue
		}
		policies++
		if folderPolicy.grantsAnonymousObjectRead() {
			attrs["managed_folder_configuration_allows_anonymous_read"] = true
		}
	}
	attrs["managed_folder_policies_observed"] = policies
	if complete {
		evidence["managed_folder_policy"] = "collected"
	}
}

func (policy *gcpStorageIAMPolicy) grantsAnonymousObjectRead() bool {
	for _, binding := range policy.Bindings {
		if binding.Condition != nil || !slices.Contains(binding.Members, "allUsers") {
			continue
		}
		switch binding.Role {
		case "roles/storage.admin", "roles/storage.objectAdmin", "roles/storage.objectUser", "roles/storage.objectViewer", "roles/storage.legacyObjectOwner", "roles/storage.legacyObjectReader":
			return true
		}
	}
	return false
}
