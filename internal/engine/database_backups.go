package engine

import (
	"context"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

const lastSuccessfulBackup = "last_successful_backup_at"

func (e *Engine) collectDatabaseBackups(ctx context.Context, reader provider.DatabaseBackupReader, target Target, operation, queryID string, row map[string]any, reqBudget, scanBudget *targetBudget) (requests, scanned int, issue *model.QueryError) {
	attrs, _ := row["attributes"].(map[string]any)
	posture, _ := attrs["posture"].(map[string]any)
	evidence, _ := attrs["evidence"].(map[string]any)
	databaseID, _ := row["id"].(string)
	target.Region, _ = row["region"].(string)
	field := lastSuccessfulBackup
	consistency := target.Provider == model.ProviderGCP && posture["backup_tier"] == "enhanced"
	if consistency {
		field = "last_successful_backup_consistency_at"
		operation = provider.GCPSQLBackupPlansOperation
	}
	var latest time.Time
	makeIssue := func(err error) *model.QueryError {
		result := toQueryError(target, err)
		result.Operation, result.ResourceID = operation, databaseID
		if result.Code == "permission_denied" && evidence != nil {
			evidence[field] = "permission_denied"
		}
		return &result
	}
	if posture == nil || evidence == nil || databaseID == "" || target.Region == "" {
		return 0, 0, makeIssue(&provider.Error{Code: "invalid_provider_response", Message: "database row omitted identity or posture metadata"})
	}
	evidence[field] = "unavailable"
	req := provider.DatabaseBackupRequest{DatabaseID: databaseID, Scope: target.Scope, Region: target.Region, ConsistencyOnly: consistency}
	if operation == provider.AWSDatabaseBackupsOperation {
		evidence["backup_history_scope"] = "aws_backup_recovery_points"
		req.ResourceID, _ = attrs["backup_resource_id"].(string)
	}
	seen := map[string]bool{}
	observe := func(attempt int, page provider.Page, err error, started time.Time) {
		e.recordAudit(ctx, AuditEvent{CorrelationID: queryID, Provider: target.Provider, Profile: target.Profile, Source: model.SourceDatabasePosture, Operation: operation, Scope: target.Scope, Region: target.Region, Attempt: attempt}, page, err, started)
	}
	for {
		if err := ctx.Err(); err != nil {
			return requests, scanned, makeIssue(err)
		}
		availReq := reqBudget.available()
		availScan := scanBudget.available()
		if availReq <= 0 || availScan <= 0 {
			return requests, scanned, makeIssue(&provider.Error{Code: "query_budget_exceeded", Message: "execution budget prevented a complete database backup history read"})
		}
		reqClaim := reqBudget.acquireClaim(min(3, availReq))
		if reqClaim.total() <= 0 {
			return requests, scanned, makeIssue(&provider.Error{Code: "query_budget_exceeded", Message: "execution budget prevented a complete database backup history read"})
		}
		req.Limit = min(e.limits.MaxPageSize, availScan)
		var backupPage provider.DatabaseBackupPage
		_, attempts, err := e.readPageGuarded(ctx, target.Profile, target.Region, reqClaim.total(), 1, func(int) (provider.Page, error) {
			var err error
			backupPage, err = reader.ReadDatabaseBackupPage(ctx, req)
			if ctx.Err() != nil {
				err = ctx.Err()
			}
			if err == nil && seen[backupPage.NextToken] {
				err = &provider.Error{Code: "invalid_provider_response", Message: "provider repeated a database backup pagination cursor"}
			}
			return provider.Page{Requests: 1, Scanned: backupPage.Scanned}, err
		}, observe)
		requests += attempts
		reqBudget.releaseClaim(reqClaim, reqClaim.total()-attempts)
		scanClaim := scanBudget.acquireClaim(backupPage.Scanned)
		scanned += scanClaim.total()
		if err != nil {
			return requests, scanned, makeIssue(err)
		}
		if backupPage.Scanned > scanClaim.total() {
			return requests, scanned, makeIssue(&provider.Error{Code: "query_budget_exceeded", Message: "provider returned more database backup records than the remaining scan budget"})
		}
		timestamp := backupPage.LatestCompletedAt
		if consistency {
			timestamp = backupPage.LatestConsistencyAt
		}
		if timestamp.After(latest) {
			latest = timestamp
		}
		if backupPage.NextToken == "" {
			break
		}
		seen[backupPage.NextToken] = true
		req.PageToken = backupPage.NextToken
	}
	if latest.IsZero() {
		evidence[field] = "no_successful_backup"
		if consistency {
			evidence[field] = "no_successful_backup_in_plan"
		}
	} else {
		posture[field] = latest.UTC().Format(time.RFC3339Nano)
		evidence[field] = "collected"
	}
	return requests, scanned, nil
}
