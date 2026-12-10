package gcp

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

func (a *gcpAdapter) gcpEffectiveProjectAuditOperation() provider.Operation {
	op := shared.Operation(shared.GcpEffectiveAuditOperation, model.ProviderGCP, "cloudresourcemanager", "Resolve audit log configuration for one service across the project's authorized ancestry", shared.DetailParameters("project_id", "service"))
	folders := len(gcpAuditFolderIDs(a.profile.Options["audit_folder_ids"]))
	if strings.HasPrefix(a.profile.Options["asset_scope"], "folders/") {
		folders++
	}
	// One project read, one policy at each level, and one parent read per folder.
	op.RequestsPerRead = 3 + 2*min(10, folders)
	return shared.OperationEvidence(op, "resourcemanager.projects.get resourcemanager.folders.get resourcemanager.projects.getIamPolicy resourcemanager.folders.getIamPolicy resourcemanager.organizations.getIamPolicy", "attributes.posture.service attributes.posture.collected_policy_scopes attributes.posture.observed_audit_log_types attributes.posture.effective_audit_log_types attributes.evidence.inherited_audit_config")
}

var gcpAuditServicePattern = regexp.MustCompile(`^[a-z][a-z0-9-]*\.googleapis\.com$`)

type gcpAuditProjectIdentity struct {
	ProjectId, ProjectNumber string
	Parent                   *struct{ Type, Id string }
}

func (a *gcpAdapter) readEffectiveProjectAudit(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := a.gcpEffectiveProjectAuditOperation()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "effective audit evidence returns one row"}
	}
	if services := a.profile.Services; len(services) > 0 && !shared.StringIn(services, "*") && !shared.StringIn(services, "logging") && !shared.StringIn(services, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow logging or cloudresourcemanager"}
	}
	project, _ := shared.NativeLiteral(req.Params, "project_id")
	service, _ := shared.NativeLiteral(req.Params, "service")
	if !validGCPIdentifier(project) || (service != "allServices" && service != "k8s.io" && !gcpAuditServicePattern.MatchString(service)) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact project and service such as storage.googleapis.com or allServices"}
	}
	scope := "projects/" + project
	if _, err := a.scope(scope); err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, op.Name)
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, op.Name)
	}
	page := provider.Page{}
	request := func(method, path string, body []byte, out any) error {
		if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
			return &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "request budget prevented completion of the audit policy hierarchy"}
		}
		page.Requests++
		return gcpJSONRequest(ctx, client, method, "https://cloudresourcemanager.googleapis.com/"+path, body, op.Name, out)
	}
	projectName, projectParent := scope, ""
	if gcpAuditNumericID(project) {
		var resource struct{ Name, Parent string }
		if err := request(http.MethodGet, "v3/"+scope, nil, &resource); err != nil {
			return page, err
		}
		if resource.Name != scope {
			return page, shared.InvalidDatabaseResponse(op.Name, "Google Cloud did not confirm the project number")
		}
		projectParent = resource.Parent
	} else {
		var resource gcpAuditProjectIdentity
		if err := request(http.MethodGet, "v1/"+scope, nil, &resource); err != nil {
			return page, err
		}
		if resource.ProjectId != project || !gcpAuditNumericID(resource.ProjectNumber) {
			return page, shared.InvalidDatabaseResponse(op.Name, "Google Cloud did not confirm the project ID")
		}
		projectName = "projects/" + resource.ProjectNumber
		if resource.Parent != nil {
			projectParent = resource.Parent.Type + "s/" + resource.Parent.Id
		}
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, scope, project, "cloudresourcemanager", "cloudresourcemanager.googleapis.com/project", "logging", "log_group", "global", project)
	page.Rows, page.Scanned = []map[string]any{row}, 1
	state := map[string]any{"inherited_audit_config": "collected", "delivery_status": "not_collected"}
	row["attributes"].(map[string]any)["evidence"] = state
	shared.SetPosture(row, "service", service)
	collected := []string{}
	logs := map[string]map[string]bool{}
	issue := func(message string, cause error) {
		page.Incomplete = shared.AuditReadIssue(op.Name, scope, message, cause)
		state["inherited_audit_config"] = shared.StorageEvidenceState(page.Incomplete)
	}
	readPolicy := func(identity string) error {
		var policy *struct {
			AuditConfigs []struct {
				Service         string
				AuditLogConfigs []struct {
					LogType         string
					ExemptedMembers []string
				}
			}
		}
		if err := request(http.MethodPost, "v3/"+identity+":getIamPolicy", []byte(`{"options":{"requestedPolicyVersion":3}}`), &policy); err != nil {
			return err
		}
		if policy == nil {
			return shared.InvalidDatabaseResponse(op.Name, "Google Cloud omitted the audit policy response")
		}
		for _, config := range policy.AuditConfigs {
			if config.Service != "allServices" && config.Service != service {
				continue
			}
			for _, log := range config.AuditLogConfigs {
				if log.LogType == "" {
					continue
				}
				if logs[log.LogType] == nil {
					logs[log.LogType] = map[string]bool{}
				}
				for _, principal := range log.ExemptedMembers {
					logs[log.LogType][principal] = true
				}
			}
		}
		return nil
	}
	if err := readPolicy(projectName); err != nil {
		issue("could not read the project audit policy", err)
	} else {
		collected = append(collected, scope)
	}
	const maxFolderDepth = 10
	seen := map[string]bool{}
	allowedFolders := gcpAuditFolderIDs(a.profile.Options["audit_folder_ids"])
	folderDepth := 0
	for parent := projectParent; page.Incomplete == nil && parent != ""; {
		kind, id, _ := strings.Cut(parent, "/")
		if (kind != "folders" && kind != "organizations") || !gcpAuditNumericID(id) || seen[parent] {
			issue("Google Cloud returned an invalid audit policy ancestry", shared.InvalidDatabaseResponse(op.Name, "invalid parent identity"))
			break
		}
		if kind == "folders" {
			folderDepth++
			if folderDepth > maxFolderDepth {
				issue("Google Cloud audit policy folder ancestry exceeded maximum depth", shared.InvalidDatabaseResponse(op.Name, "folder ancestry exceeded maximum depth"))
				break
			}
		}
		seen[parent] = true
		if _, err := a.scope(parent); err != nil && !(kind == "folders" && shared.StringIn(allowedFolders, id)) {
			issue("a project ancestor is outside the profile allowlist", err)
			break
		}
		if err := readPolicy(parent); err != nil {
			issue("could not read an ancestor audit policy", err)
			break
		}
		collected = append(collected, parent)
		if kind == "organizations" {
			break
		}
		var folder struct{ Name, Parent string }
		if err := request(http.MethodGet, "v3/"+parent, nil, &folder); err != nil {
			issue("could not resolve the parent folder", err)
			break
		}
		if folder.Name != parent || folder.Parent == "" {
			issue("Google Cloud did not confirm the parent folder identity and ancestry", shared.InvalidDatabaseResponse(op.Name, "invalid folder ancestry"))
			break
		}
		parent = folder.Parent
	}
	shared.SetPosture(row, "collected_policy_scopes", collected)
	if len(collected) > 0 {
		results := make([]map[string]any, 0, len(logs))
		for logType, exemptions := range logs {
			results = append(results, map[string]any{"log_type": logType, "exempted_principal_count": len(exemptions)})
		}
		sort.Slice(results, func(i, j int) bool { return results[i]["log_type"].(string) < results[j]["log_type"].(string) })
		shared.SetPosture(row, "observed_audit_log_types", results)
		if page.Incomplete == nil {
			shared.SetPosture(row, "effective_audit_log_types", results)
		}
	}
	return page, nil
}

func gcpAuditNumericID(id string) bool {
	return id != "" && strings.Trim(id, "0123456789") == ""
}

func gcpAuditFolderIDs(value string) []string {
	if value == "" {
		return nil
	}
	ids := strings.Split(value, ",")
	for i := range ids {
		ids[i] = strings.TrimSpace(ids[i])
	}
	return ids
}
