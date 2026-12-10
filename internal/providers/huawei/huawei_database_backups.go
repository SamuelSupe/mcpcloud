package huawei

import (
	"context"
	"errors"
	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/sdkerr"
	rds "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3"
	rdsmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3/model"
	rdsregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3/region"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"strconv"
	"time"
)

func (a *huaweiAdapter) ReadDatabaseBackupPage(ctx context.Context, req provider.DatabaseBackupRequest) (provider.DatabaseBackupPage, error) {
	op := provider.HuaweiDatabaseBackupsOperation
	if err := shared.DatabasePostureScope(a.profile, "rds", op, []string{req.Scope}); err != nil {
		return provider.DatabaseBackupPage{}, err
	}
	project, err := shared.ExactDetailScope(a.profile.Scopes.Projects, req.Scope, op, "project_id")
	if err != nil {
		return provider.DatabaseBackupPage{}, err
	}
	region, err := shared.ExactDetailRegion(req.Region, a.profile.Regions, op)
	if err != nil {
		return provider.DatabaseBackupPage{}, err
	}
	reg, err := rdsregion.SafeValueOf(region)
	if err != nil {
		return provider.DatabaseBackupPage{}, &provider.Error{Code: "invalid_region", Operation: op, Message: "Huawei SDK does not recognize the requested RDS region"}
	}
	if !shared.CloudRegionPattern.MatchString(req.DatabaseID) {
		return provider.DatabaseBackupPage{}, shared.InvalidDatabaseResponse(op, "Huawei Cloud returned an invalid RDS instance identifier")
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
		return provider.DatabaseBackupPage{}, shared.InvalidDatabaseResponse(op, "Huawei Cloud omitted the RDS backup list or its total count")
	}
	backups := shared.ValueOrZero(response.Backups)
	page := provider.DatabaseBackupPage{Scanned: len(backups)}
	if next := offset + int64(page.Scanned); next < int64(*response.TotalCount) {
		if len(backups) == 0 {
			return page, shared.InvalidDatabaseResponse(op, "Huawei Cloud returned an empty RDS backup page before the end of the list")
		}
		page.NextToken = strconv.FormatInt(next, 10)
	}
	for _, backup := range backups {
		if backup.InstanceId != req.DatabaseID {
			return page, shared.InvalidDatabaseResponse(op, "Huawei Cloud returned a backup for a different RDS instance")
		}
		if len(shared.ValueOrZero(backup.Databases)) != 0 {
			continue
		}
		switch backup.Type.Value() {
		case "incremental":
			continue
		case "auto", "manual", "fragment":
		default:
			return page, shared.InvalidDatabaseResponse(op, "Huawei Cloud returned an RDS backup with unknown type")
		}
		switch backup.Status.Value() {
		case "COMPLETED":
			if err := shared.RecordBackupCompletion(&page, op, backup.EndTime, time.RFC3339, "2006-01-02T15:04:05-0700"); err != nil {
				return page, err
			}
		case "BUILDING", "FAILED", "DELETING":
		default:
			return page, shared.InvalidDatabaseResponse(op, "Huawei Cloud returned an RDS backup with unknown status")
		}
	}
	return page, nil
}
