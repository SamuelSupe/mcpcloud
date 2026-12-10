package gcp

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func (a *gcpAdapter) readSQLBackupPlans(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := shared.GcpSQLBackupPlansSpec()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	projectRaw, err := shared.NativeLiteral(req.Params, "project_id")
	if err != nil || !validGCPIdentifier(projectRaw) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "an exact project ID is required"}
	}
	configured := append([]string(nil), a.profile.Scopes.Projects...)
	if scope := a.profile.Options["asset_scope"]; strings.HasPrefix(scope, "projects/") {
		configured = append(configured, shared.ScopeTail(scope))
	}
	project, err := shared.ExactDetailScope(configured, projectRaw, op.Name, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	name, err := shared.NativeLiteral(req.Params, "instance")
	if err != nil || !validGCPIdentifier(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "an exact Cloud SQL instance name is required"}
	}
	region, err := shared.ExactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	size := max(1, min(req.Limit, 100))
	cursor := shared.NetworkRuleCursor{Profile: a.name, Scope: project + "/" + name + "/" + strconv.Itoa(size), Region: region, Operation: op.Name}
	token, err := cursor.Decode(req.PageToken)
	if err != nil {
		return provider.Page{}, err
	}
	items, next, err := a.fetchSQLBackupPlans(ctx, project, region, name, token, size)
	page := provider.Page{Requests: 1, Scanned: len(items), NextToken: cursor.Encode(next)}
	if err != nil {
		return page, err
	}
	for _, item := range items {
		row := shared.NewDeepDetailRow(a.Provider(), a.name, item.Name, shared.LastName(item.Name), "sqladmin", "backupdr.googleapis.com/BackupPlanAssociation", "database", "database", region, project)
		attrs := row["attributes"].(map[string]any)
		attrs["database_id"], attrs["backup_plan"], attrs["backup_data_source"], attrs["association_state"] = item.Resource, item.BackupPlan, item.DataSource, item.State
		attrs["backup_rules"] = item.RulesConfigInfo
		page.Rows = append(page.Rows, row)
	}
	return page, nil
}

type gcpSQLBackupPlanAssociation struct {
	Name, Resource, BackupPlan, State, DataSource string
	RulesConfigInfo                               []struct {
		RuleID                              string     `json:"ruleId"`
		LastBackupState                     string     `json:"lastBackupState"`
		LastSuccessfulBackupConsistencyTime *time.Time `json:"lastSuccessfulBackupConsistencyTime,omitempty"`
	}
}

func (a *gcpAdapter) fetchSQLBackupPlans(ctx context.Context, project, region, name, token string, pageSize int) ([]gcpSQLBackupPlanAssociation, string, error) {
	const op = provider.GCPSQLBackupPlansOperation
	if !validGCPIdentifier(project) || !validGCPIdentifier(name) || !validGCPIdentifier(region) || region == "global" {
		return nil, "", shared.InvalidDatabaseResponse(op, "Cloud SQL backup plan requires an exact project, instance and region")
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return nil, "", shared.AttributeInstanceDetailError(err, op)
	}
	instance := "projects/" + project + "/instances/" + name
	parent := "projects/" + project + "/locations/" + region
	params := url.Values{"resourceType": {"sqladmin.googleapis.com/Instance"}, "pageSize": {strconv.Itoa(pageSize)}, "filter": {"resource = " + strconv.Quote(instance)}}
	if token != "" {
		params.Set("pageToken", token)
	}
	var response struct {
		NextPageToken          string
		BackupPlanAssociations []gcpSQLBackupPlanAssociation
	}
	endpoint := "https://backupdr.googleapis.com/v1/" + parent + "/backupPlanAssociations:fetchForResourceType?" + params.Encode()
	if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, op, &response); err != nil {
		return nil, "", err
	}
	for _, item := range response.BackupPlanAssociations {
		id, ok := strings.CutPrefix(item.Name, parent+"/backupPlanAssociations/")
		if !ok || !validGCPIdentifier(id) || item.Resource != instance {
			return nil, "", shared.InvalidDatabaseResponse(op, "Backup and DR returned an association outside the selected instance and region")
		}
	}
	return response.BackupPlanAssociations, response.NextPageToken, nil
}
