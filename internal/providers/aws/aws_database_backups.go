package aws

import (
	"context"
	"encoding/json"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/backup"
	"github.com/aws/aws-sdk-go-v2/service/backup/types"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"regexp"
	"strings"
)

var awsBackupVaultName = regexp.MustCompile(`^[a-zA-Z0-9_-]{2,50}$`)

type awsBackupCursor struct {
	VaultMarker, Vault, PointMarker string
}

func (a *awsAdapter) ReadDatabaseBackupPage(ctx context.Context, req provider.DatabaseBackupRequest) (provider.DatabaseBackupPage, error) {
	const op = provider.AWSDatabaseBackupsOperation
	var page provider.DatabaseBackupPage
	account, err := shared.SingleDetailAccount(a.profile, op)
	if err != nil {
		return page, err
	}
	id, err := arn.Parse(req.ResourceID)
	if err != nil || account != req.Scope || id.AccountID != account || id.Region != req.Region || id.Service != "rds" || id.Resource != "db:"+req.DatabaseID {
		return page, shared.InvalidDatabaseResponse(op, "RDS backup evidence requires a verified DB instance ARN")
	}
	var cursor awsBackupCursor
	if req.PageToken != "" && (json.Unmarshal([]byte(req.PageToken), &cursor) != nil || (cursor.Vault != "" && !awsBackupVaultName.MatchString(cursor.Vault))) {
		return page, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "invalid AWS Backup continuation"}
	}
	cfg, err := a.sdkConfig(ctx, req.Region, op)
	if err != nil {
		return page, err
	}
	client := backup.NewFromConfig(cfg)
	if cursor.Vault == "" {
		// One vault per step leaves one provider call per page and avoids serializing an inventory of vaults.
		response, err := client.ListBackupVaults(ctx, &backup.ListBackupVaultsInput{
			MaxResults: awsbase.Int32(1), NextToken: awsOptionalString(cursor.VaultMarker),
		})
		if err != nil {
			return page, awsReadError(ctx, op, "AWS Backup vaults", err)
		}
		page.Scanned = len(response.BackupVaultList)
		if page.Scanned > 1 {
			return page, shared.InvalidDatabaseResponse(op, "AWS Backup returned more than one requested vault")
		}
		cursor.VaultMarker = awsbase.ToString(response.NextToken)
		if page.Scanned == 1 {
			vault := response.BackupVaultList[0]
			name := awsbase.ToString(vault.BackupVaultName)
			resource, err := arn.Parse(awsbase.ToString(vault.BackupVaultArn))
			if err != nil || resource.Partition != id.Partition || resource.Region != id.Region ||
				resource.Service != "backup" || resource.Resource != "backup-vault:"+name {
				return page, shared.InvalidDatabaseResponse(op, "AWS Backup returned an invalid regional vault identity")
			}
			if name == "aws/efs/automatic-backup-vault" {
				// AWS-managed EFS vault contains only EFS backups; skip without breaking RDS backup scans.
			} else if !awsBackupVaultName.MatchString(name) {
				return page, shared.InvalidDatabaseResponse(op, "AWS Backup returned an invalid regional vault identity")
			} else if resource.AccountID == id.AccountID {
				cursor.Vault = name
			}
		}
	} else {
		response, err := client.ListRecoveryPointsByBackupVault(ctx, &backup.ListRecoveryPointsByBackupVaultInput{
			BackupVaultName: &cursor.Vault, BackupVaultAccountId: &id.AccountID, ByResourceArn: &req.ResourceID,
			MaxResults: awsbase.Int32(int32(max(1, min(req.Limit, 1000)))), NextToken: awsOptionalString(cursor.PointMarker),
		})
		if err != nil {
			return page, awsReadError(ctx, op, "AWS Backup recovery points", err)
		}
		page.Scanned = len(response.RecoveryPoints)
		for _, point := range response.RecoveryPoints {
			if awsbase.ToString(point.ResourceArn) != req.ResourceID || (point.BackupVaultName != nil && *point.BackupVaultName != cursor.Vault) ||
				!validAWSRecoveryPoint(awsbase.ToString(point.RecoveryPointArn), id) {
				return page, shared.InvalidDatabaseResponse(op, "AWS Backup returned a recovery point outside the selected resource")
			}
			switch point.Status {
			case types.RecoveryPointStatusCompleted, types.RecoveryPointStatusAvailable:
				if point.CompletionDate == nil || point.CompletionDate.IsZero() {
					return page, shared.InvalidDatabaseResponse(op, "AWS Backup omitted a completed recovery point's timestamp")
				}
				if point.CompletionDate.After(page.LatestCompletedAt) {
					page.LatestCompletedAt = *point.CompletionDate
				}
			case types.RecoveryPointStatusPartial, types.RecoveryPointStatusCreating, types.RecoveryPointStatusStopped,
				types.RecoveryPointStatusDeleting, types.RecoveryPointStatusExpired:
			default:
				return page, shared.InvalidDatabaseResponse(op, "AWS Backup returned a recovery point with unknown status")
			}
		}
		cursor.PointMarker = awsbase.ToString(response.NextToken)
		if cursor.PointMarker == "" {
			cursor.Vault = ""
		}
	}
	if cursor.VaultMarker != "" || cursor.Vault != "" {
		encoded, err := json.Marshal(cursor)
		if err != nil {
			return page, err
		}
		page.NextToken = string(encoded)
	}
	return page, nil
}

func validAWSRecoveryPoint(raw string, database arn.ARN) bool {
	point, err := arn.Parse(raw)
	return err == nil && point.Partition == database.Partition && point.AccountID == database.AccountID && point.Region == database.Region &&
		(point.Service == "backup" && strings.HasPrefix(point.Resource, "recovery-point:") || point.Service == "rds" && strings.HasPrefix(point.Resource, "snapshot:"))
}
