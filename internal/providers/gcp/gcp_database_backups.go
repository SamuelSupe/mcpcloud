package gcp

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

func (a *gcpAdapter) ReadDatabaseBackupPage(ctx context.Context, req provider.DatabaseBackupRequest) (provider.DatabaseBackupPage, error) {
	op := provider.GCPDatabaseBackupsOperation
	if err := shared.DatabasePostureScope(a.profile, "sqladmin", op, []string{req.Scope}); err != nil {
		return provider.DatabaseBackupPage{}, err
	}
	scope, err := a.scope("projects/" + shared.ScopeTail(req.Scope))
	if err != nil {
		return provider.DatabaseBackupPage{}, shared.AttributeInstanceDetailError(err, op)
	}
	if req.ConsistencyOnly {
		// A fixed page size keeps the association cursor valid as the scan budget shrinks.
		items, next, err := a.fetchSQLBackupPlans(ctx, shared.ScopeTail(scope), req.Region, req.DatabaseID, req.PageToken, 1)
		page := provider.DatabaseBackupPage{Scanned: len(items), NextToken: next}
		for _, item := range items {
			for _, rule := range item.RulesConfigInfo {
				if value := rule.LastSuccessfulBackupConsistencyTime; value != nil && value.After(page.LatestConsistencyAt) {
					page.LatestConsistencyAt = *value
				}
			}
		}
		return page, err
	}
	if !shared.CloudRegionPattern.MatchString(req.DatabaseID) {
		return provider.DatabaseBackupPage{}, shared.InvalidDatabaseResponse(op, "Cloud SQL returned an invalid instance name for backup collection")
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.DatabaseBackupPage{}, shared.AttributeInstanceDetailError(err, op)
	}
	params := url.Values{"maxResults": {strconv.Itoa(max(1, min(req.Limit, 100)))}}
	if req.PageToken != "" {
		params.Set("pageToken", req.PageToken)
	}
	endpoint := "https://sqladmin.googleapis.com/sql/v1beta4/" + scope + "/instances/" + url.PathEscape(req.DatabaseID) + "/backupRuns?" + params.Encode()
	var response struct {
		Kind, NextPageToken string
		Items               []struct{ Instance, Status, EndTime string }
	}
	if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, op, &response); err != nil {
		return provider.DatabaseBackupPage{}, err
	}
	if (response.Kind != "" && response.Kind != "sql#backupRunsList") || (response.Kind == "" && response.Items == nil) {
		return provider.DatabaseBackupPage{}, shared.InvalidDatabaseResponse(op, "Cloud SQL omitted the backup run list")
	}
	page := provider.DatabaseBackupPage{Scanned: len(response.Items), NextToken: response.NextPageToken}
	for _, backup := range response.Items {
		if backup.Instance != "" && backup.Instance != req.DatabaseID {
			return page, shared.InvalidDatabaseResponse(op, "Cloud SQL returned a backup for a different instance")
		}
		switch backup.Status {
		case "SUCCESSFUL":
			if err := shared.RecordBackupCompletion(&page, op, backup.EndTime, time.RFC3339); err != nil {
				return page, err
			}
		case "ENQUEUED", "OVERDUE", "RUNNING", "FAILED", "SKIPPED", "DELETION_PENDING", "DELETION_FAILED", "DELETED":
		default:
			return page, shared.InvalidDatabaseResponse(op, "Cloud SQL returned a backup run with unknown status")
		}
	}
	return page, nil
}
