package gcp

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/url"
)

func (a *gcpAdapter) readObjectACL(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := shared.ObjectACLOperation(a.Provider())
	key, err := shared.ObjectACLKey(req, op)
	if err != nil {
		return provider.Page{}, err
	}
	check, requested := req.Params["access_check"]
	if requested && check != "anonymous_read" && check != "anonymous_read_with_deny" && check != "anonymous_read_with_hierarchy" {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "access_check must be anonymous_read, anonymous_read_with_deny or anonymous_read_with_hierarchy"}
	}
	if !shared.StorageAccessAllowed(a.profile, "storage") {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow storage"}
	}
	project, _ := shared.NativeLiteral(req.Params, "project_id")
	name, _ := shared.NativeLiteral(req.Params, "bucket")
	if !validGCPIdentifier(project) || !gcpStorageBucketName.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected an exact project and bucket"}
	}
	if _, err := a.scope("projects/" + project); err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, op.Name)
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, op.Name)
	}
	var owner struct{ ProjectID, ProjectNumber string }
	page := provider.Page{Requests: 1}
	if err := gcpJSONRequest(ctx, client, http.MethodGet, "https://cloudresourcemanager.googleapis.com/v1/projects/"+url.PathEscape(project), nil, op.Name, &owner); err != nil {
		return page, err
	}
	page.Requests++
	endpoint := gcpStorageBucketsURL + "/" + url.PathEscape(name)
	var bucket gcpAccessBucket
	if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint+"?"+url.Values{"fields": {gcpAccessBucketFields}}.Encode(), nil, op.Name, &bucket); err != nil {
		return page, err
	}
	if !gcpAuditNumericID(owner.ProjectNumber) || (owner.ProjectID != "" && owner.ProjectID != project && owner.ProjectNumber != project) || bucket.ProjectNumber != owner.ProjectNumber || bucket.Name != name {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "bucket is outside the configured project"}
	}
	region, err := shared.VerifyDetailRegion(shared.StorageRegion(bucket.Location), req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return page, err
	}
	id := "gs://" + name + "/" + key
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, key, "storage", "storage.googleapis.com/Object", "storage", "object", region, project)
	attrs := row["attributes"].(map[string]any)
	evidence := map[string]any{"object_acl": "unavailable", "effective_access": "not_collected"}
	attrs["evidence"] = evidence
	page.Rows, page.Scanned = []map[string]any{row}, 1
	collectGCPObjectACL(ctx, client, op.Name, endpoint, key, id, bucket, &page, attrs, evidence)
	if requested {
		collectGCPObjectPublicRead(ctx, client, req, project, endpoint, key, id, bucket, &page, attrs, evidence)
		if (check == "anonymous_read_with_deny" || check == "anonymous_read_with_hierarchy") && attrs["anonymous_read"] != false {
			a.collectObjectDeny(ctx, client, req, project, bucket.ProjectNumber, id, bucket.Name, region, &page, attrs, evidence)
		}
	}
	return page, nil
}

func collectGCPObjectACL(ctx context.Context, client *http.Client, op, endpoint, key, id string, bucket gcpAccessBucket, page *provider.Page, attrs, evidence map[string]any) {
	if enabled := bucket.IAMConfiguration.UniformBucketLevelAccess.Enabled; enabled != nil {
		attrs["uniform_bucket_level_access"] = *enabled
		if *enabled {
			evidence["object_acl"] = "not_applicable"
			return
		}
	}
	page.Requests++
	var acl struct {
		Kind  string
		Items []gcpStorageACL
	}
	if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint+"/o/"+url.PathEscape(key)+"/acl?"+url.Values{"fields": {"kind,items(entity,role)"}}.Encode(), nil, op, &acl); err != nil {
		page.Incomplete = shared.StorageAccessIssue(op, id, "could not read object ACL", err)
		evidence["object_acl"] = shared.StorageEvidenceState(page.Incomplete)
		return
	}
	if acl.Items == nil && acl.Kind != "storage#objectAccessControls" {
		page.Incomplete = shared.StorageAccessIssue(op, id, "Cloud Storage omitted the object ACL list", nil)
		return
	}
	anonymous, authenticated := false, false
	for _, entry := range acl.Items {
		if entry.Role != "READER" && entry.Role != "OWNER" {
			continue
		}
		anonymous = anonymous || entry.Entity == "allUsers"
		authenticated = authenticated || entry.Entity == "allAuthenticatedUsers"
	}
	attrs["acl_anonymous_read"], attrs["acl_authenticated_public_read"], evidence["object_acl"] = anonymous, authenticated, "collected"
}
