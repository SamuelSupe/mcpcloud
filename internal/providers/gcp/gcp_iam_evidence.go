package gcp

import (
	"context"
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/lazyregexp"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"time"
)

const gcpCustomRoleOperation = "gcp.iam.get_custom_role"

const gcpProjectPermissionOperation = "gcp.iam.troubleshoot_project_permission"

const gcpResourcePermissionOperation = "gcp.iam.troubleshoot_resource_permission"

var gcpPredefinedRoleID = lazyregexp.New(`^[A-Za-z][A-Za-z0-9_.]{0,127}$`)

var gcpPermissionName = regexp.MustCompile(`^[a-z][a-z0-9]+\.[A-Za-z][A-Za-z0-9]+\.[A-Za-z][A-Za-z0-9]+$`)

const gcpPermissionEvidenceFields = "attributes.permission attributes.policy_decision attributes.allow_policy_evaluations_by_scope attributes.deny_resource_evaluations_by_scope attributes.evidence"

func gcpProjectPermissionSpec() provider.Operation {
	params := shared.DetailParameters("project_id", "principal_email", "permission")
	params["request_time"] = map[string]any{"type": "string", "description": "Optional RFC3339 time for policy conditions"}
	op := shared.Operation(gcpProjectPermissionOperation, model.ProviderGCP, "iam", "Evaluate IAM allow and deny policies for one principal and permission on an allowed project", params)
	return shared.OperationEvidence(op, "resourcemanager.projects.getIamPolicy iam.roles.get", gcpPermissionEvidenceFields)
}

func gcpResourcePermissionSpec() provider.Operation {
	params := shared.DetailParameters("full_resource_name", "principal_email", "permission")
	params["full_resource_name"].(map[string]any)["description"] = "Full IAM resource name for a Compute Engine instance, VPC network, subnetwork, Cloud Run service, or Pub/Sub topic"
	params["request_time"] = map[string]any{"type": "string", "description": "Optional RFC3339 time for policy conditions"}
	op := shared.Operation(gcpResourcePermissionOperation, model.ProviderGCP, "iam", "Evaluate a principal and permission on an exact resource in an allowed project", params)
	return shared.OperationEvidence(op, "resourcemanager.projects.getIamPolicy iam.roles.get", "resource_id "+gcpPermissionEvidenceFields)
}

func (a *gcpAdapter) troubleshootIAMPermission(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := gcpProjectPermissionSpec()
	if req.Operation == gcpResourcePermissionOperation {
		op = gcpResourcePermissionSpec()
	}
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "one IAM permission check returns one row"}
	}
	if len(a.profile.Services) > 0 && !shared.StringIn(a.profile.Services, "*") && !shared.StringIn(a.profile.Services, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow iam"}
	}
	project, _ := shared.NativeLiteral(req.Params, "project_id")
	principal, _ := shared.NativeLiteral(req.Params, "principal_email")
	permission, _ := shared.NativeLiteral(req.Params, "permission")
	email, emailErr := mail.ParseAddress(principal)
	if emailErr != nil || email.Address != principal || !gcpPermissionName.MatchString(permission) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact principal email and IAM permission name"}
	}
	resource := "//cloudresourcemanager.googleapis.com/projects/" + project
	name, nativeType, region := project, "cloudresourcemanager.googleapis.com/Project", "global"
	if op.Name == gcpResourcePermissionOperation {
		resource, _ = shared.NativeLiteral(req.Params, "full_resource_name")
		var valid bool
		project, name, nativeType, region, valid = gcpIAMResourceTarget(resource)
		if !valid {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected a supported full resource name in one project"}
		}
		if region != "global" {
			if _, err := shared.VerifyDetailRegion(region, req.Region, a.profile.Regions, op.Name); err != nil {
				return provider.Page{}, err
			}
		}
	}
	if !validGCPIdentifier(project) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact project"}
	}
	scope := "projects/" + project
	if _, err := a.scope(scope); err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, op.Name)
	}
	tuple := map[string]any{"principal": principal, "fullResourceName": resource, "permission": permission}
	if raw, present := req.Params["request_time"]; present {
		at, err := time.Parse(time.RFC3339Nano, raw.(string))
		if err != nil {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "request_time must be RFC3339"}
		}
		tuple["conditionContext"] = map[string]any{"request": map[string]string{"receiveTime": at.UTC().Format(time.RFC3339Nano)}}
	}
	body, _ := json.Marshal(map[string]any{"accessTuple": tuple})
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, op.Name)
	}
	var result struct {
		OverallAccessState     string
		AccessTuple            struct{ Principal, FullResourceName, Permission string }
		AllowPolicyExplanation struct{ ExplainedPolicies *[]gcpPolicyExplanationScope }
		DenyPolicyExplanation  struct{ ExplainedResources *[]gcpPolicyExplanationScope }
	}
	page := provider.Page{Requests: 1}
	if err := gcpJSONRequest(ctx, client, http.MethodPost, "https://policytroubleshooter.googleapis.com/v3/iam:troubleshoot", body, op.Name, &result); err != nil {
		issue := shared.AuditReadIssue(op.Name, resource, "could not evaluate the IAM policies for the selected resource", err)
		return page, issue
	}
	if result.AccessTuple.FullResourceName != resource || result.AccessTuple.Permission != permission || !strings.EqualFold(result.AccessTuple.Principal, principal) {
		return page, shared.InvalidDatabaseResponse(op.Name, "Google Cloud did not confirm the requested resource, permission, and principal")
	}
	status, evidence := "unknown", "unavailable"
	switch result.OverallAccessState {
	case "CAN_ACCESS":
		status, evidence = "allows", "collected"
	case "CANNOT_ACCESS":
		status, evidence = "denies", "collected"
	case "UNKNOWN_INFO":
		evidence = "insufficient_information"
	case "UNKNOWN_CONDITIONAL":
		evidence = "missing_condition_context"
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, resource, name, op.Service, nativeType, "iam", "permission_evaluation", region, project)
	row["principal"], row["resource_id"] = principal, resource
	attrs := row["attributes"].(map[string]any)
	attrs["permission"], attrs["policy_decision"] = permission, status
	if scopes := result.AllowPolicyExplanation.ExplainedPolicies; scopes != nil {
		attrs["allow_policy_evaluations_by_scope"] = gcpPolicyExplanationCounts(resource, *scopes)
	}
	if scopes := result.DenyPolicyExplanation.ExplainedResources; scopes != nil {
		attrs["deny_resource_evaluations_by_scope"] = gcpPolicyExplanationCounts(resource, *scopes)
	}
	attrs["evidence"] = map[string]any{"allow_deny_policies": evidence, "principal_access_boundary": "not_collected", "effective_access": "not_collected"}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	return page, nil
}

type gcpPolicyExplanationScope struct{ FullResourceName string }

func gcpPolicyExplanationCounts(target string, rows []gcpPolicyExplanationScope) map[string]int {
	counts := map[string]int{}
	for _, row := range rows {
		switch resource := row.FullResourceName; {
		case resource == "":
			counts["unreported"]++
		case resource == target:
			counts["target"]++
		case strings.HasPrefix(resource, "//cloudresourcemanager.googleapis.com/projects/"):
			counts["project"]++
		case strings.HasPrefix(resource, "//cloudresourcemanager.googleapis.com/folders/"):
			counts["folder"]++
		case strings.HasPrefix(resource, "//cloudresourcemanager.googleapis.com/organizations/"):
			counts["organization"]++
		default:
			counts["other"]++
		}
	}
	return counts
}

func gcpIAMResourceTarget(fullName string) (project, name, nativeType, region string, valid bool) {
	value, ok := strings.CutPrefix(fullName, "//")
	if !ok {
		return
	}
	parts := strings.Split(value, "/")
	if len(parts) < 5 || parts[1] != "projects" {
		return
	}
	for _, part := range parts[2:] {
		if !validGCPIdentifier(part) {
			return
		}
	}
	project, name, region = parts[2], parts[len(parts)-1], "global"
	switch parts[0] {
	case "compute.googleapis.com":
		switch {
		case len(parts) == 7 && parts[3] == "zones" && parts[5] == "instances" && gcpRegionForLocation(parts[4]) != parts[4]:
			nativeType, region = "compute.googleapis.com/Instance", gcpRegionForLocation(parts[4])
		case len(parts) == 7 && parts[3] == "regions" && parts[5] == "subnetworks" && parts[4] != "global":
			nativeType, region = "compute.googleapis.com/Subnetwork", parts[4]
		case len(parts) == 6 && parts[3] == "global" && parts[4] == "networks":
			nativeType = "compute.googleapis.com/Network"
		}
	case "run.googleapis.com":
		if len(parts) == 7 && parts[3] == "locations" && parts[5] == "services" && parts[4] != "global" {
			nativeType, region = "run.googleapis.com/Service", parts[4]
		}
	case "pubsub.googleapis.com":
		if len(parts) == 5 && parts[3] == "topics" {
			nativeType = "pubsub.googleapis.com/Topic"
		}
	}
	return project, name, nativeType, region, nativeType != ""
}

func gcpCustomRoleEvidenceOperation() provider.Operation {
	return shared.OperationEvidence(shared.Operation(gcpCustomRoleOperation, model.ProviderGCP, "iam", "Read the permission definitions of one custom role in an allowed project or organization", shared.DetailParameters("role_name")),
		"iam.roles.get", "attributes.included_permissions attributes.launch_stage attributes.deleted attributes.evidence")
}

func gcpPredefinedRoleEvidenceOperation() provider.Operation {
	return shared.OperationEvidence(shared.Operation(provider.GCPPredefinedRoleOperation, model.ProviderGCP, "iam", "Read the permission definitions of one Google-managed role", shared.DetailParameters("role_name")),
		"iam.roles.get", "attributes.included_permissions attributes.launch_stage attributes.deleted attributes.evidence")
}

func (a *gcpAdapter) readRoleDefinition(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := gcpCustomRoleEvidenceOperation()
	predefined := req.Operation == provider.GCPPredefinedRoleOperation
	if predefined {
		op = gcpPredefinedRoleEvidenceOperation()
	}
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "role definition returns one row"}
	}
	if services := a.profile.Services; len(services) > 0 && !shared.StringIn(services, "*") && !shared.StringIn(services, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow iam"}
	}
	name, _ := shared.NativeLiteral(req.Params, "role_name")
	parts := strings.Split(name, "/")
	if predefined {
		if len(parts) != 2 || parts[0] != "roles" || !gcpPredefinedRoleID.MatchString(parts[1]) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected a Google-managed role name such as roles/storage.objectViewer"}
		}
	} else if len(parts) != 4 || (parts[0] != "projects" && parts[0] != "organizations") || parts[2] != "roles" ||
		!validGCPIdentifier(parts[1]) || !validGCPIdentifier(parts[3]) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected a full project or organization custom role name"}
	} else if _, err := a.scope(strings.Join(parts[:2], "/")); err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, op.Name)
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, op.Name)
	}
	var definition struct {
		Name, Stage         string
		IncludedPermissions []string
		Deleted             bool
	}
	page := provider.Page{Requests: 1}
	if err := gcpJSONRequest(ctx, client, http.MethodGet, "https://iam.googleapis.com/v1/"+name, nil, op.Name, &definition); err != nil {
		return page, err
	}
	if definition.Name != name {
		return page, shared.InvalidDatabaseResponse(op.Name, "Google Cloud did not return the selected role")
	}
	account := ""
	if !predefined && parts[0] == "projects" {
		account = parts[1]
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, name, parts[len(parts)-1], "iam", "iam.googleapis.com/Role", "iam", "role", "global", account)
	if parts[0] == "organizations" {
		row["scope"] = map[string]any{"organization_id": parts[1]}
	}
	attrs := row["attributes"].(map[string]any)
	permissions := definition.IncludedPermissions
	if permissions == nil {
		permissions = []string{}
	}
	attrs["included_permissions"], attrs["deleted"] = permissions, definition.Deleted
	if definition.Stage != "" {
		attrs["launch_stage"] = definition.Stage
	}
	attrs["evidence"] = map[string]any{"included_permissions": "collected", "effective_permissions": "not_collected"}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	return page, nil
}
