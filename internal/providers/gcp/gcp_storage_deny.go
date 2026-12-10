package gcp

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

type gcpObjectDenyRule struct {
	DeniedPrincipals, ExceptionPrincipals, DeniedPermissions, ExceptionPermissions []string
	DenialCondition                                                                *struct{ Expression string }
}

func includesGCPObjectGet(permissions []string) bool {
	for _, permission := range permissions {
		switch permission {
		case "storage.googleapis.com/objects.get", "storage.googleapis.com/objects.*", "storage.googleapis.com/*.get", "storage.googleapis.com/*.*":
			return true
		}
	}
	return false
}

func (a *gcpAdapter) collectObjectDeny(ctx context.Context, client *http.Client, req provider.NativeRequest, project, number, id, bucket, region string, page *provider.Page, attrs, evidence map[string]any) {
	op := req.Operation
	issue := func(err error) {
		evidence["iam_deny"] = shared.StorageEvidenceState(err)
		if page.Incomplete == nil {
			page.Incomplete = shared.StorageAccessIssue(op, id, "could not verify all applicable IAM deny policies", err)
		}
	}
	if !gcpAuditNumericID(number) {
		issue(shared.InvalidDatabaseResponse(op, "invalid project number for IAM attachment"))
		return
	}
	call := func(method, endpoint string, response any) error {
		if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
			return &provider.Error{Operation: op, Code: "query_budget_exceeded"}
		}
		page.Requests++
		var body []byte
		if method == http.MethodPost && strings.HasSuffix(endpoint, ":getIamPolicy") {
			body = []byte(`{"options":{"requestedPolicyVersion":3}}`)
		}
		return gcpJSONRequest(ctx, client, method, endpoint, body, op, response)
	}
	var tags map[string]string
	var tagsErr error
	evalTag := func(expression string) shared.TosPolicyMatch {
		return evaluateGCPTagCondition(expression, func() (map[string]string, error) {
			if tags == nil && tagsErr == nil {
				tags, tagsErr = gcpBucketEffectiveTags(bucket, region, op, call)
				if tagsErr != nil {
					issue(tagsErr)
					evidence["bucket_effective_tags"] = shared.StorageEvidenceState(tagsErr)
				} else {
					evidence["bucket_effective_tags"] = "collected"
				}
			}
			return tags, tagsErr
		})
	}
	conditional := false
	withAllow := req.Params["access_check"] == "anonymous_read_with_hierarchy"
	roles := map[string]bool{}
	if withAllow {
		evidence["inherited_iam_allow"] = "not_collected"
	}
	observeAllow := func(scope string) {
		if !withAllow || attrs["inherited_iam_allows_anonymous_read"] == true {
			return
		}
		grant, err := a.readInheritedObjectGrant(scope, op, roles, call)
		if err != nil {
			evidence["inherited_iam_allow"] = shared.StorageEvidenceState(err)
			if page.Incomplete == nil {
				page.Incomplete = shared.StorageAccessIssue(op, id, "could not verify inherited IAM grants", err)
			}
		} else if grant {
			attrs["inherited_iam_allows_anonymous_read"], attrs["inherited_iam_allow_scope"], evidence["inherited_iam_allow"] = true, scope, "collected"
		}
	}
	check := func(scope string) bool {
		match, unresolved, err := gcpObjectDenyAt(scope, op, call, evalTag)
		if err != nil {
			issue(err)
		}
		conditional = conditional || unresolved
		if match {
			attrs["anonymous_read"], attrs["anonymous_read_denial_reason"] = false, "iam_deny"
			level, _, _ := strings.Cut(scope, "/")
			attrs["iam_deny_scope"] = level
			evidence["effective_access"], evidence["iam_deny"] = "collected", "collected"
		}
		return match
	}
	if check("projects/" + number) {
		return
	}
	if withAllow {
		// Resource Manager rejects allUsers in project-level allow policies.
		evidence["project_iam_public_binding"] = "not_applicable"
	}
	var hierarchy struct {
		Ancestor []struct{ ResourceID struct{ Type, ID string } }
	}
	if err := call(http.MethodPost, "https://cloudresourcemanager.googleapis.com/v1/projects/"+url.PathEscape(project)+":getAncestry", &hierarchy); err != nil {
		issue(err)
		return
	}
	chain := hierarchy.Ancestor
	if len(chain) == 0 || chain[0].ResourceID.Type != "project" || (chain[0].ResourceID.ID != number && chain[0].ResourceID.ID != project) {
		issue(shared.InvalidDatabaseResponse(op, "ancestry did not confirm the bucket project"))
		return
	}
	seen := map[string]bool{}
	for i, ancestor := range chain[1:] {
		r := ancestor.ResourceID
		scope := r.Type + "s/" + r.ID
		if !gcpAuditNumericID(r.ID) || (r.Type != "folder" && r.Type != "organization") || (r.Type == "organization" && i != len(chain)-2) || seen[scope] {
			issue(shared.InvalidDatabaseResponse(op, "invalid or repeated ancestor"))
			return
		}
		seen[scope] = true
		if _, err := a.scope(scope); err != nil {
			issue(err)
			continue
		}
		if check(scope) {
			return
		}
		observeAllow(scope)
	}
	if withAllow && page.Incomplete == nil && evidence["inherited_iam_allow"] == "not_collected" {
		attrs["inherited_iam_allows_anonymous_read"], evidence["inherited_iam_allow"] = false, "collected"
	}
	if _, incomplete := evidence["iam_deny"]; !incomplete {
		evidence["iam_deny"] = "collected"
		if conditional {
			evidence["iam_deny"] = "insufficient_information"
		}
	}
}

func gcpObjectDenyAt(scope, op string, call func(string, string, any) error, evalTag func(string) shared.TosPolicyMatch) (bool, bool, error) {
	parent := "policies/" + url.PathEscape("cloudresourcemanager.googleapis.com/"+scope) + "/denypolicies"
	endpoint := "https://iam.googleapis.com/v2/" + parent
	token := ""
	seen := map[string]bool{}
	conditional := false
	for {
		q := url.Values{"pageSize": {"100"}}
		if token != "" {
			q.Set("pageToken", token)
		}
		var list *struct {
			Policies      []struct{ Name string }
			NextPageToken string
		}
		if err := call(http.MethodGet, endpoint+"?"+q.Encode(), &list); err != nil {
			return false, conditional, err
		}
		if list == nil || len(list.Policies) > 100 {
			return false, conditional, shared.InvalidDatabaseResponse(op, "invalid deny policy list")
		}
		for _, item := range list.Policies {
			key, ok := strings.CutPrefix(item.Name, parent+"/")
			if !ok || !validGCPIdentifier(key) {
				return false, conditional, shared.InvalidDatabaseResponse(op, "deny policy belongs to a different attachment")
			}
			var policy *struct {
				Name  string
				Rules []struct{ DenyRule *gcpObjectDenyRule }
			}
			if err := call(http.MethodGet, endpoint+"/"+key, &policy); err != nil {
				return false, conditional, err
			}
			if policy == nil || policy.Name != item.Name {
				return false, conditional, shared.InvalidDatabaseResponse(op, "deny policy identity did not match")
			}
			for _, rule := range policy.Rules {
				r := rule.DenyRule
				if r == nil {
					return false, conditional, shared.InvalidDatabaseResponse(op, "missing IAM deny rule")
				}
				const public = "principalSet://goog/public:all"
				if !slices.Contains(r.DeniedPrincipals, public) || slices.Contains(r.ExceptionPrincipals, public) || !includesGCPObjectGet(r.DeniedPermissions) || includesGCPObjectGet(r.ExceptionPermissions) {
					continue
				}
				if r.DenialCondition != nil {
					switch evalTag(r.DenialCondition.Expression) {
					case shared.TosNoMatch:
						continue
					case shared.TosUnknown:
						conditional = true
						continue
					}
				}
				if len(r.ExceptionPrincipals) > 0 {
					conditional = true
					continue
				}
				return true, conditional, nil
			}
		}
		token = list.NextPageToken
		if token == "" {
			return false, conditional, nil
		}
		if len(token) > 4096 || seen[token] {
			return false, conditional, shared.InvalidDatabaseResponse(op, "invalid IAM deny policy continuation")
		}
		seen[token] = true
	}
}

func (a *gcpAdapter) readInheritedObjectGrant(scope, op string, roles map[string]bool, call func(string, string, any) error) (bool, error) {
	var policy *gcpStorageIAMPolicy
	if err := call(http.MethodPost, "https://cloudresourcemanager.googleapis.com/v3/"+scope+":getIamPolicy", &policy); err != nil {
		return false, err
	}
	if policy == nil {
		return false, shared.InvalidDatabaseResponse(op, "missing hierarchy allow policy")
	}
	var unresolved error
	for _, b := range policy.Bindings {
		if !slices.Contains(b.Members, "allUsers") {
			continue
		}
		if b.Condition != nil {
			unresolved = shared.InvalidDatabaseResponse(op, "unexpected conditional public role binding")
			continue
		}
		name := b.Role
		grants, known := roles[name]
		if !known {
			parts := strings.Split(name, "/")
			if len(parts) == 4 && (parts[0] == "projects" || parts[0] == "organizations") && parts[2] == "roles" && gcpPredefinedRoleID.MatchString(parts[3]) {
				if _, err := a.scope(strings.Join(parts[:2], "/")); err != nil {
					unresolved = err
					continue
				}
			} else if len(parts) != 2 || parts[0] != "roles" || !gcpPredefinedRoleID.MatchString(parts[1]) {
				unresolved = shared.InvalidDatabaseResponse(op, "invalid bound role name")
				continue
			}
			var def *struct {
				Name, Stage         string
				IncludedPermissions []string
				Deleted             bool
			}
			if err := call(http.MethodGet, "https://iam.googleapis.com/v1/"+name, &def); err != nil {
				unresolved = err
				continue
			}
			if def == nil || def.Name != name || def.Stage == "" {
				unresolved = shared.InvalidDatabaseResponse(op, "missing or mismatched bound role")
				continue
			}
			grants = !def.Deleted && def.Stage != "DISABLED" && slices.Contains(def.IncludedPermissions, "storage.objects.get")
			roles[name] = grants
		}
		if grants {
			return true, nil
		}
	}
	return false, unresolved
}
