package providers

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/sdkerr"
	rds "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3"
	rdsmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3/model"
	rdsregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3/region"

	"mcpcloud/internal/provider"
)

func recordBackupCompletion(page *provider.DatabaseBackupPage, op, raw string, layouts ...string) error {
	for _, layout := range layouts {
		if completed, err := time.Parse(layout, raw); err == nil && !completed.IsZero() {
			if completed.After(page.LatestCompletedAt) {
				page.LatestCompletedAt = completed
			}
			return nil
		}
	}
	return invalidDatabaseResponse(op, "provider omitted a valid backup completion time")
}

func (a *gcpAdapter) ReadDatabaseBackupPage(ctx context.Context, req provider.DatabaseBackupRequest) (provider.DatabaseBackupPage, error) {
	op := provider.GCPDatabaseBackupsOperation
	if err := databasePostureScope(a.profile, "sqladmin", op, []string{req.Scope}); err != nil {
		return provider.DatabaseBackupPage{}, err
	}
	scope, err := a.scope("projects/" + scopeTail(req.Scope))
	if err != nil {
		return provider.DatabaseBackupPage{}, attributeInstanceDetailError(err, op)
	}
	if req.ConsistencyOnly {
		// A fixed page size keeps the association cursor valid as the scan budget shrinks.
		items, next, err := a.fetchSQLBackupPlans(ctx, scopeTail(scope), req.Region, req.DatabaseID, req.PageToken, 1)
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
	if !cloudRegionPattern.MatchString(req.DatabaseID) {
		return provider.DatabaseBackupPage{}, invalidDatabaseResponse(op, "Cloud SQL returned an invalid instance name for backup collection")
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.DatabaseBackupPage{}, attributeInstanceDetailError(err, op)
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
		return provider.DatabaseBackupPage{}, invalidDatabaseResponse(op, "Cloud SQL omitted the backup run list")
	}
	page := provider.DatabaseBackupPage{Scanned: len(response.Items), NextToken: response.NextPageToken}
	for _, backup := range response.Items {
		if backup.Instance != "" && backup.Instance != req.DatabaseID {
			return page, invalidDatabaseResponse(op, "Cloud SQL returned a backup for a different instance")
		}
		switch backup.Status {
		case "SUCCESSFUL":
			if err := recordBackupCompletion(&page, op, backup.EndTime, time.RFC3339); err != nil {
				return page, err
			}
		case "ENQUEUED", "OVERDUE", "RUNNING", "FAILED", "SKIPPED", "DELETION_PENDING", "DELETION_FAILED", "DELETED":
		default:
			return page, invalidDatabaseResponse(op, "Cloud SQL returned a backup run with unknown status")
		}
	}
	return page, nil
}

func (a *azureAdapter) ReadDatabaseBackupPage(ctx context.Context, req provider.DatabaseBackupRequest) (provider.DatabaseBackupPage, error) {
	op := provider.AzureDatabaseBackupsOperation
	if err := databasePostureScope(a.profile, "dbforpostgresql", op, []string{req.Scope}); err != nil {
		return provider.DatabaseBackupPage{}, err
	}
	sub, err := exactDetailScope(a.profile.Scopes.Subscriptions, req.Scope, op, "subscription_id")
	if err != nil {
		return provider.DatabaseBackupPage{}, err
	}
	parts := strings.Split(strings.TrimPrefix(req.DatabaseID, "/"), "/")
	if len(parts) != 8 || !strings.EqualFold(req.DatabaseID, "/subscriptions/"+sub+"/resourceGroups/"+parts[3]+"/providers/Microsoft.DBforPostgreSQL/flexibleServers/"+parts[7]) {
		return provider.DatabaseBackupPage{}, invalidDatabaseResponse(op, "Azure returned a PostgreSQL server identity outside the configured subscription")
	}
	for i, part := range parts {
		if !validAzureStorageSegment(part) {
			return provider.DatabaseBackupPage{}, invalidDatabaseResponse(op, "Azure returned an invalid PostgreSQL server identity")
		}
		parts[i] = url.PathEscape(part)
	}
	const version = "2025-08-01"
	path := "/" + strings.Join(parts, "/") + "/backups"
	endpoint := "https://management.azure.com" + path + "?api-version=" + version
	if req.PageToken != "" {
		if !validAzureARMContinuation(req.PageToken, path, version) {
			return provider.DatabaseBackupPage{}, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "cursor does not match the PostgreSQL server"}
		}
		endpoint = req.PageToken
	}
	token, err := a.accessToken(ctx, op)
	if err != nil {
		return provider.DatabaseBackupPage{}, attributeInstanceDetailError(err, op)
	}
	type backup struct {
		ID, Name   string
		Properties struct{ CompletedTime string }
	}
	var response struct {
		Value    *[]backup
		NextLink string
	}
	if err := azureDetailGET(ctx, endpoint, token, op, &response); err != nil {
		return provider.DatabaseBackupPage{}, err
	}
	if response.Value == nil || (response.NextLink != "" && !validAzureARMContinuation(response.NextLink, path, version)) {
		return provider.DatabaseBackupPage{}, invalidDatabaseResponse(op, "Azure returned an invalid PostgreSQL backup list or continuation link")
	}
	page := provider.DatabaseBackupPage{Scanned: len(*response.Value), NextToken: response.NextLink}
	for _, backup := range *response.Value {
		if !validAzureStorageSegment(backup.Name) || !strings.EqualFold(backup.ID, req.DatabaseID+"/backups/"+backup.Name) {
			return page, invalidDatabaseResponse(op, "Azure returned backup metadata outside the PostgreSQL server")
		}
		if err := recordBackupCompletion(&page, op, backup.Properties.CompletedTime, time.RFC3339); err != nil {
			return page, err
		}
	}
	return page, nil
}

func (a *huaweiAdapter) ReadDatabaseBackupPage(ctx context.Context, req provider.DatabaseBackupRequest) (provider.DatabaseBackupPage, error) {
	op := provider.HuaweiDatabaseBackupsOperation
	if err := databasePostureScope(a.profile, "rds", op, []string{req.Scope}); err != nil {
		return provider.DatabaseBackupPage{}, err
	}
	project, err := exactDetailScope(a.profile.Scopes.Projects, req.Scope, op, "project_id")
	if err != nil {
		return provider.DatabaseBackupPage{}, err
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op)
	if err != nil {
		return provider.DatabaseBackupPage{}, err
	}
	reg, err := rdsregion.SafeValueOf(region)
	if err != nil {
		return provider.DatabaseBackupPage{}, &provider.Error{Code: "invalid_region", Operation: op, Message: "Huawei SDK does not recognize the requested RDS region"}
	}
	if !cloudRegionPattern.MatchString(req.DatabaseID) {
		return provider.DatabaseBackupPage{}, invalidDatabaseResponse(op, "Huawei Cloud returned an invalid RDS instance identifier")
	}
	var offset int64
	if req.PageToken != "" {
		offset, err = strconv.ParseInt(req.PageToken, 10, 32)
		if err != nil || offset <= 0 {
			return provider.DatabaseBackupPage{}, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "Huawei RDS backup cursor must be a positive offset"}
		}
	}
	credential, err := a.huaweiBasicCredential(op, project)
	if err != nil {
		return provider.DatabaseBackupPage{}, err
	}
	httpConfig := huaweiHTTPConfig(ctx)
	requestCtx, cancel := context.WithTimeout(ctx, httpConfig.Timeout)
	defer cancel()
	httpConfig.WithHttpRoundTripper(huaweiRDSRequestTransport{requestCtx})
	client, err := rds.RdsClientBuilder().WithRegion(reg).WithCredential(credential).WithHttpConfig(httpConfig).SafeBuild()
	if err != nil {
		return provider.DatabaseBackupPage{}, huaweiDeepError(op, err)
	}
	limit, start := nativeHuaweiListLimit(req.Limit, 100), int32(offset)
	response, err := rds.NewRdsClient(client).ListBackups(&rdsmodel.ListBackupsRequest{InstanceId: req.DatabaseID, Limit: &limit, Offset: &start})
	if ctx.Err() != nil {
		return provider.DatabaseBackupPage{}, ctx.Err()
	}
	if err != nil {
		var serviceError *sdkerr.ServiceResponseError
		if errors.As(err, &serviceError) && serviceError.StatusCode == http.StatusForbidden {
			return provider.DatabaseBackupPage{}, &provider.Error{Code: "permission_denied", Operation: op, Message: "Huawei Cloud denied the RDS backup read"}
		}
		return provider.DatabaseBackupPage{}, huaweiSourceError(op, err)
	}
	if response == nil || response.TotalCount == nil || *response.TotalCount < 0 || (response.Backups == nil && *response.TotalCount != 0) {
		return provider.DatabaseBackupPage{}, invalidDatabaseResponse(op, "Huawei Cloud omitted the RDS backup list or its total count")
	}
	backups := valueOrZero(response.Backups)
	page := provider.DatabaseBackupPage{Scanned: len(backups)}
	if next := offset + int64(page.Scanned); next < int64(*response.TotalCount) {
		if len(backups) == 0 {
			return page, invalidDatabaseResponse(op, "Huawei Cloud returned an empty RDS backup page before the end of the list")
		}
		page.NextToken = strconv.FormatInt(next, 10)
	}
	for _, backup := range backups {
		if backup.InstanceId != req.DatabaseID {
			return page, invalidDatabaseResponse(op, "Huawei Cloud returned a backup for a different RDS instance")
		}
		if len(valueOrZero(backup.Databases)) != 0 {
			continue
		}
		switch backup.Type.Value() {
		case "incremental":
			continue
		case "auto", "manual", "fragment":
		default:
			return page, invalidDatabaseResponse(op, "Huawei Cloud returned an RDS backup with unknown type")
		}
		switch backup.Status.Value() {
		case "COMPLETED":
			if err := recordBackupCompletion(&page, op, backup.EndTime, time.RFC3339, "2006-01-02T15:04:05-0700"); err != nil {
				return page, err
			}
		case "BUILDING", "FAILED", "DELETING":
		default:
			return page, invalidDatabaseResponse(op, "Huawei Cloud returned an RDS backup with unknown status")
		}
	}
	return page, nil
}
