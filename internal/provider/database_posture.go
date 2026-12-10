package provider

import (
	"context"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/model"
)

const (
	AWSDatabasePostureOperation      = "aws.rds.describe_db_instances"
	AWSDatabaseBackupsOperation      = "aws.backup.scan_rds_vault_recovery_points"
	GCPDatabasePostureOperation      = "gcp.sql.instances.list"
	AzurePostgreSQLSessionsOperation = "azure.dbforpostgresql.get_client_session_evidence"
	AzureDatabasePostureOperation    = "azure.dbforpostgresql.flexible_servers.list"
	HuaweiDatabasePostureOperation   = "huawei.rds.scan_instances"
	GCPDatabaseBackupsOperation      = "gcp.sql.backup_runs.list"
	GCPSQLBackupPlansOperation       = "gcp.backupdr.list_cloud_sql_backup_plan_associations"
	AzureDatabaseBackupsOperation    = "azure.dbforpostgresql.backups.list_by_server"
	HuaweiDatabaseBackupsOperation   = "huawei.rds.list_backups"
)

type DatabaseBackupRequest struct {
	DatabaseID, Scope, Region, PageToken string
	ResourceID                           string
	Limit                                int
	ConsistencyOnly                      bool
}

type DatabaseBackupPage struct {
	LatestCompletedAt   time.Time
	LatestConsistencyAt time.Time
	NextToken           string
	Scanned             int
}

type DatabaseBackupReader interface {
	ReadDatabaseBackupPage(context.Context, DatabaseBackupRequest) (DatabaseBackupPage, error)
}

func DatabasePostureCapability(cloud model.Provider) Capability {
	c := Capability{Provider: cloud, Source: model.SourceDatabasePosture, Domains: []string{"database"}, Kinds: []string{"database"}, Status: "unsupported", Notes: "database posture is not implemented by this provider"}
	var fields []string
	switch cloud {
	case model.ProviderAWS:
		c.QueryOperation = AWSDatabasePostureOperation
		c.Operations = []string{"aws.rds.describe_db_instance", AWSRDSInstanceTLSOperation}
		c.Permissions = []string{"rds:DescribeDBInstances"}
		c.BackupOperation = AWSDatabaseBackupsOperation
		c.BackupPermissions = []string{"backup:ListBackupVaults", "backup:ListRecoveryPointsByBackupVault"}
		c.Notes = "RDS DB instances in one account and exact regions; cluster backup policy requires separate evidence"
		fields = []string{"publicly_accessible", "encryption_enabled", "backup_enabled", "backup_retention_days"}
	case model.ProviderGCP:
		c.QueryOperation = GCPDatabasePostureOperation
		c.Operations = []string{"gcp.sql.instances.get", GCPSQLBackupPlansOperation}
		c.Permissions = []string{"cloudsql.instances.list"}
		c.BackupOperation = GCPDatabaseBackupsOperation
		c.BackupPermissions = []string{"cloudsql.backupRuns.list", "backupdr.backupPlanAssociations.fetchForCloudSqlInstance"}
		c.Notes = "Cloud SQL instances in explicit projects; backup count and PITR log retention are separate settings"
		fields = []string{"publicly_accessible", "allowed_source_cidrs", "transport_encryption_required", "encryption_enabled", "customer_managed_encryption_key_enabled", "backup_tier", "backup_enabled", "backup_retention_count", "pitr_log_retention_days", "point_in_time_recovery_enabled"}
	case model.ProviderAzure:
		c.QueryOperation = AzureDatabasePostureOperation
		c.Operations = []string{"azure.dbforpostgresql.flexible_servers.get", AzurePostgreSQLSessionsOperation}
		c.Permissions = []string{"Microsoft.DBforPostgreSQL/flexibleServers/read"}
		c.BackupOperation = AzureDatabaseBackupsOperation
		c.BackupPermissions = []string{"Microsoft.DBforPostgreSQL/flexibleServers/backups/read"}
		c.Notes = "PostgreSQL Flexible Servers in explicit subscriptions; firewall rules and TLS parameters require separate evidence"
		fields = []string{"publicly_accessible", "encryption_enabled", "customer_managed_encryption_key_enabled", "backup_enabled", "backup_retention_days", "geo_redundant_backup_enabled", "password_authentication_enabled", "entra_authentication_enabled"}
	case model.ProviderHuawei:
		c.QueryOperation = HuaweiDatabasePostureOperation
		c.Operations = []string{"huawei.rds.list_instances", "huawei.rds.get_tls_parameter_evidence", "huawei.rds.evaluate_postgresql_hba"}
		c.Permissions = []string{"rds:instance:listAll (rds:instance:list)"}
		c.BackupOperation = HuaweiDatabaseBackupsOperation
		c.BackupPermissions = []string{"rds:backup:list"}
		c.Notes = "RDS instances in explicit regional projects; SSL configuration does not establish TLS enforcement"
		fields = []string{"publicly_accessible", "encryption_enabled", "transport_encryption_enabled", "backup_enabled", "backup_retention_days"}
	default:
		return c
	}
	c.Status = "available"
	c.QueryFields = []string{"attributes.evidence", "attributes.engine", "attributes.engine_version"}
	for _, field := range fields {
		c.QueryFields = append(c.QueryFields, "attributes.posture."+field)
	}
	if c.BackupOperation != "" {
		c.QueryFields = append(c.QueryFields, "attributes.posture.last_successful_backup_at", "attributes.evidence.last_successful_backup_at")
	}
	if cloud == model.ProviderGCP {
		c.QueryFields = append(c.QueryFields, "attributes.posture.last_successful_backup_consistency_at", "attributes.evidence.last_successful_backup_consistency_at")
	}
	if cloud == model.ProviderAWS {
		c.QueryFields = append(c.QueryFields, "attributes.evidence.backup_history_scope", "attributes.db_parameter_groups", "attributes.related.security_group_ids", "attributes.db_cluster_id")
	}
	return c
}
