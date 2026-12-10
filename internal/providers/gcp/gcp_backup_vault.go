package gcp

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const gcpGetBackupPlanOperation = "gcp.backupdr.get_backup_plan"

const gcpListVaultBackupsOperation = "gcp.backupdr.list_cloud_sql_vault_backups"

func gcpVaultOperations() []provider.Operation {
	return []provider.Operation{
		shared.Operation(gcpGetBackupPlanOperation, model.ProviderGCP, "sqladmin", "Read the retention policy and schedule of one Backup and DR plan in a configured project", shared.DetailParameters("resource_id")),
		shared.Operation(gcpListVaultBackupsOperation, model.ProviderGCP, "sqladmin", "List Cloud SQL backup records in one exact vault data source in a configured project", shared.DetailParameters("resource_id")),
	}
}

func (a *gcpAdapter) readBackupVaultEvidence(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	id, err := shared.NativeLiteral(req.Params, "resource_id")
	parts := strings.Split(id, "/")
	list := op.Name == gcpListVaultBackupsOperation
	if err != nil || (list && len(parts) != 8) || (!list && len(parts) != 6) || parts[0] != "projects" || parts[2] != "locations" ||
		(list && (parts[4] != "backupVaults" || parts[6] != "dataSources")) || (!list && parts[4] != "backupPlans") {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "resource_id must identify an exact backup plan or vault data source"}
	}
	for _, part := range parts {
		if !validGCPIdentifier(part) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "invalid Backup and DR resource identifier"}
		}
	}
	project, region, name := parts[1], parts[3], parts[len(parts)-1]
	if _, err := a.scope("projects/" + project); err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, op.Name)
	}
	if _, err := shared.VerifyDetailRegion(region, req.Region, a.profile.Regions, op.Name); err != nil {
		return provider.Page{}, err
	}
	endpoint := "https://backupdr.googleapis.com/v1/" + id
	size := max(1, min(req.Limit, 100))
	cursor := shared.NetworkRuleCursor{Profile: a.name, Scope: id + "/" + strconv.Itoa(size), Region: region, Operation: op.Name}
	if list {
		next, err := cursor.Decode(req.PageToken)
		if err != nil {
			return provider.Page{}, err
		}
		params := url.Values{"resourceType": {"sqladmin.googleapis.com/Instance"}, "pageSize": {strconv.Itoa(size)}}
		if next != "" {
			params.Set("pageToken", next)
		}
		endpoint += "/backups:fetchForResourceType?" + params.Encode()
	} else if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "backup plan configuration returns one resource"}
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, op.Name)
	}
	page := provider.Page{Requests: 1}
	if list {
		var response struct {
			NextPageToken string
			Backups       []struct {
				Name, State, BackupType                                           string
				CreateTime, ConsistencyTime, ExpireTime, EnforcedRetentionEndTime *time.Time
			}
		}
		if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, op.Name, &response); err != nil {
			return page, err
		}
		page.Scanned, page.NextToken = len(response.Backups), cursor.Encode(response.NextPageToken)
		for _, backup := range response.Backups {
			backupName, ok := strings.CutPrefix(backup.Name, id+"/backups/")
			if !ok || !validGCPIdentifier(backupName) {
				return provider.Page{Requests: 1}, shared.InvalidDatabaseResponse(op.Name, "Backup and DR returned a backup outside the selected data source")
			}
			row := shared.NewDeepDetailRow(a.Provider(), a.name, backup.Name, backupName, "sqladmin", "backupdr.googleapis.com/Backup", "database", "database", region, project)
			row["state"] = backup.State
			attrs := row["attributes"].(map[string]any)
			attrs["backup_type"] = backup.BackupType
			for field, timestamp := range map[string]*time.Time{"backup_created_at": backup.CreateTime, "backup_consistency_at": backup.ConsistencyTime, "backup_expires_at": backup.ExpireTime, "enforced_retention_end_at": backup.EnforcedRetentionEndTime} {
				if timestamp != nil {
					attrs[field] = timestamp.UTC().Format(time.RFC3339Nano)
				}
			}
			page.Rows = append(page.Rows, row)
		}
		return page, nil
	}
	var plan struct {
		Name, State, BackupVault string
		LogRetentionDays         *int64 `json:"logRetentionDays,string"`
		BackupRules              []struct {
			RuleID              string
			BackupRetentionDays *int
			StandardSchedule    *struct{ RecurrenceType, TimeZone string }
		}
	}
	if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, op.Name, &plan); err != nil {
		return page, err
	}
	if plan.Name != id {
		return page, shared.InvalidDatabaseResponse(op.Name, "Backup and DR returned a different plan")
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, plan.Name, name, "sqladmin", "backupdr.googleapis.com/BackupPlan", "database", "database", region, project)
	row["state"] = plan.State
	attrs := row["attributes"].(map[string]any)
	attrs["backup_vault"], attrs["log_retention_days"] = plan.BackupVault, shared.DatabaseField(plan.LogRetentionDays)
	rules := make([]map[string]any, 0, len(plan.BackupRules))
	for _, rule := range plan.BackupRules {
		exposed := map[string]any{"rule_id": rule.RuleID, "retention_days": shared.DatabaseField(rule.BackupRetentionDays)}
		if rule.StandardSchedule != nil {
			exposed["recurrence"], exposed["time_zone"] = rule.StandardSchedule.RecurrenceType, rule.StandardSchedule.TimeZone
		}
		rules = append(rules, exposed)
	}
	attrs["backup_rules"] = rules
	return shared.OneDeepDetailPage(row), nil
}
