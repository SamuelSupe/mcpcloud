package shared

import (
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

const AwsRDSBackupEventsOperation = "aws.rds.list_database_backup_completion_events"

func AwsRDSBackupEventsSpec() provider.Operation {
	op := Operation(AwsRDSBackupEventsOperation, model.ProviderAWS, "rds", "List recognized RDS DB instance backup completion events in the last 14 days; follow the cursor across all pages", DetailParameters("db_instance_identifier"))
	op.RequestsPerRead = 2
	return op
}

func GcpSQLBackupPlansSpec() provider.Operation {
	return Operation(provider.GCPSQLBackupPlansOperation, model.ProviderGCP, "sqladmin", "List Backup and DR plan associations and backup consistency timestamps for one Cloud SQL instance", DetailParameters("project_id", "instance"))
}
