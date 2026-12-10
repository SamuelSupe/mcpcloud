package azure

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/url"
	"strings"
	"time"
)

func (a *azureAdapter) ReadDatabaseBackupPage(ctx context.Context, req provider.DatabaseBackupRequest) (provider.DatabaseBackupPage, error) {
	op := provider.AzureDatabaseBackupsOperation
	if err := shared.DatabasePostureScope(a.profile, "dbforpostgresql", op, []string{req.Scope}); err != nil {
		return provider.DatabaseBackupPage{}, err
	}
	sub, err := shared.ExactDetailScope(a.profile.Scopes.Subscriptions, req.Scope, op, "subscription_id")
	if err != nil {
		return provider.DatabaseBackupPage{}, err
	}
	parts := strings.Split(strings.TrimPrefix(req.DatabaseID, "/"), "/")
	if len(parts) != 8 || !strings.EqualFold(req.DatabaseID, "/subscriptions/"+sub+"/resourceGroups/"+parts[3]+"/providers/Microsoft.DBforPostgreSQL/flexibleServers/"+parts[7]) {
		return provider.DatabaseBackupPage{}, shared.InvalidDatabaseResponse(op, "Azure returned a PostgreSQL server identity outside the configured subscription")
	}
	for i, part := range parts {
		if !validAzureStorageSegment(part) {
			return provider.DatabaseBackupPage{}, shared.InvalidDatabaseResponse(op, "Azure returned an invalid PostgreSQL server identity")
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
		return provider.DatabaseBackupPage{}, shared.AttributeInstanceDetailError(err, op)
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
		return provider.DatabaseBackupPage{}, shared.InvalidDatabaseResponse(op, "Azure returned an invalid PostgreSQL backup list or continuation link")
	}
	page := provider.DatabaseBackupPage{Scanned: len(*response.Value), NextToken: response.NextLink}
	for _, backup := range *response.Value {
		if !validAzureStorageSegment(backup.Name) || !strings.EqualFold(backup.ID, req.DatabaseID+"/backups/"+backup.Name) {
			return page, shared.InvalidDatabaseResponse(op, "Azure returned backup metadata outside the PostgreSQL server")
		}
		if err := shared.RecordBackupCompletion(&page, op, backup.Properties.CompletedTime, time.RFC3339); err != nil {
			return page, err
		}
	}
	return page, nil
}
