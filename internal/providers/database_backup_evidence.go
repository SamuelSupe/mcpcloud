package providers

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/rds/types"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

const awsRDSBackupEventsOperation = "aws.rds.list_database_backup_completion_events"

func awsRDSBackupEventsSpec() provider.Operation {
	op := operation(awsRDSBackupEventsOperation, model.ProviderAWS, "rds", "List recognized RDS DB instance backup completion events in the last 14 days; follow the cursor across all pages", detailParameters("db_instance_identifier"))
	op.RequestsPerRead = 2
	return op
}

func (a *awsAdapter) readRDSBackupEvents(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := awsRDSBackupEventsSpec()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, deepParameterError(op.Name, err)
	}
	name, err := nativeLiteral(req.Params, "db_instance_identifier")
	if err != nil || !cloudRegionPattern.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "an exact DB instance identifier is required"}
	}
	if req.RequestBudget == 1 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "RDS backup events require two requests"}
	}
	account, err := singleDetailAccount(a.profile, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	cursor := networkRuleCursor{Profile: a.name, Scope: account + "/" + name, Region: region, Operation: op.Name}
	marker, err := cursor.decode(req.PageToken)
	if err != nil {
		return provider.Page{}, err
	}
	cfg, err := a.sdkConfig(ctx, region, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	if err := verifyAWSCallerAccount(ctx, cfg, account, op.Name); err != nil {
		return page, err
	}
	page.Requests++
	out, err := rds.NewFromConfig(cfg).DescribeEvents(ctx, &rds.DescribeEventsInput{
		SourceIdentifier: &name, SourceType: types.SourceTypeDbInstance, EventCategories: []string{"backup"},
		Duration: awsbase.Int32(14 * 24 * 60), Marker: awsOptionalString(marker), MaxRecords: awsbase.Int32(int32(max(20, min(req.Limit, 100)))),
	})
	if err != nil {
		return page, awsReadError(ctx, op.Name, "RDS backup events", err)
	}
	page.Scanned = len(out.Events)
	page.NextToken = cursor.encode(awsbase.ToString(out.Marker))
	for _, event := range out.Events {
		arn := awsbase.ToString(event.SourceArn)
		parts := strings.SplitN(arn, ":", 6)
		if awsbase.ToString(event.SourceIdentifier) != name || event.SourceType != types.SourceTypeDbInstance || len(parts) != 6 || parts[0] != "arn" || parts[2] != "rds" || parts[3] != region || parts[4] != account || parts[5] != "db:"+name {
			return provider.Page{Requests: page.Requests}, invalidDatabaseResponse(op.Name, "RDS returned an event outside the selected instance")
		}
		// RDS DescribeEvents has no event ID. The documented completion text is the only positive evidence here.
		if !strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(awsbase.ToString(event.Message)), "."), "Finished DB instance backup") {
			continue
		}
		if event.Date == nil || event.Date.IsZero() {
			page.Incomplete = invalidDatabaseResponse(op.Name, "RDS omitted the backup completion event timestamp")
			page.Incomplete.ResourceID = arn
			continue
		}
		timestamp := event.Date.UTC().Format(time.RFC3339Nano)
		row := newDeepDetailRow(a.Provider(), a.name, arn+"/"+timestamp, name, "rds", "AWS::RDS::Event", "database", "database", region, account)
		attrs := row["attributes"].(map[string]any)
		attrs["database_id"], attrs["backup_completed_at"], attrs["event_window_days"] = arn, timestamp, 14
		page.Rows = append(page.Rows, row)
	}
	return page, nil
}

func gcpSQLBackupPlansSpec() provider.Operation {
	return operation(provider.GCPSQLBackupPlansOperation, model.ProviderGCP, "sqladmin", "List Backup and DR plan associations and backup consistency timestamps for one Cloud SQL instance", detailParameters("project_id", "instance"))
}

func (a *gcpAdapter) readSQLBackupPlans(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := gcpSQLBackupPlansSpec()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, deepParameterError(op.Name, err)
	}
	projectRaw, err := nativeLiteral(req.Params, "project_id")
	if err != nil || !validGCPIdentifier(projectRaw) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "an exact project ID is required"}
	}
	configured := append([]string(nil), a.profile.Scopes.Projects...)
	if scope := a.profile.Options["asset_scope"]; strings.HasPrefix(scope, "projects/") {
		configured = append(configured, scopeTail(scope))
	}
	project, err := exactDetailScope(configured, projectRaw, op.Name, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	name, err := nativeLiteral(req.Params, "instance")
	if err != nil || !validGCPIdentifier(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "an exact Cloud SQL instance name is required"}
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	size := max(1, min(req.Limit, 100))
	cursor := networkRuleCursor{Profile: a.name, Scope: project + "/" + name + "/" + strconv.Itoa(size), Region: region, Operation: op.Name}
	token, err := cursor.decode(req.PageToken)
	if err != nil {
		return provider.Page{}, err
	}
	items, next, err := a.fetchSQLBackupPlans(ctx, project, region, name, token, size)
	page := provider.Page{Requests: 1, Scanned: len(items), NextToken: cursor.encode(next)}
	if err != nil {
		return page, err
	}
	for _, item := range items {
		row := newDeepDetailRow(a.Provider(), a.name, item.Name, lastName(item.Name), "sqladmin", "backupdr.googleapis.com/BackupPlanAssociation", "database", "database", region, project)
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
		return nil, "", invalidDatabaseResponse(op, "Cloud SQL backup plan requires an exact project, instance and region")
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return nil, "", attributeInstanceDetailError(err, op)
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
			return nil, "", invalidDatabaseResponse(op, "Backup and DR returned an association outside the selected instance and region")
		}
	}
	return response.BackupPlanAssociations, response.NextPageToken, nil
}
