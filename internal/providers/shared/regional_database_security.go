package shared

import (
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

func RegionalDatabaseSecurityOperation(cloud model.Provider) provider.Operation {
	var op provider.Operation
	switch cloud {
	case model.ProviderAlibaba:
		op = Operation(provider.AlibabaDatabaseSecurityOperation, cloud, "rds", "Read RDS IP allowlists, SSL or PostgreSQL HBA rule types, TDE and backup retention", DetailParameters("instance_id"))
		op.RequestsPerRead = 6
		op = OperationEvidence(op, "rds:DescribeDBInstanceAttribute rds:DescribeDBInstanceIPArrayList rds:DescribeDBInstanceSSL rds:DescribePGHbaConfig rds:DescribeDBInstanceTDE rds:DescribeBackupPolicy", "attributes.posture.allowed_ip_groups attributes.posture.transport_encryption_enabled attributes.posture.transport_encryption_required attributes.posture.postgresql_hba_rule_counts attributes.posture.transparent_data_encryption_enabled attributes.posture.backup_retention_days attributes.evidence")
	case model.ProviderTencent:
		op = Operation(provider.TencentDatabaseSecurityOperation, cloud, "cdb", "Read MySQL database security groups, SSL availability and backup retention", DetailParameters("instance_id"))
		op.RequestsPerRead = 4
	case model.ProviderVolcengine:
		op = Operation(provider.VolcengineDatabaseSecurityOperation, cloud, "rdsmysql", "Read MySQL transparent data encryption and backup retention", DetailParameters("instance_id"))
		op.RequestsPerRead = 3
	}
	return op
}

func RegionalDatabaseSecurityTarget(req provider.NativeRequest, profile config.Profile, name string, op provider.Operation) (GroupRuleTarget, string, error) {
	target := GroupRuleTarget{Cloud: op.Provider, Profile: name, Op: op.Name}
	if err := op.ValidateParams(req.Params); err != nil {
		return target, "", DeepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return target, "", &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "database configuration returns one row"}
	}
	if req.RequestBudget > 0 && req.RequestBudget < op.RequestsPerRead {
		return target, "", &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "insufficient budget for database configuration reads"}
	}
	if !DatabasePostureAllowed(profile, op.Service) {
		return target, "", &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow database posture"}
	}
	id, err := NativeLiteral(req.Params, "instance_id")
	if err != nil || !CloudRegionPattern.MatchString(id) {
		return target, "", &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "an exact database instance ID is required"}
	}
	target.Region, err = ExactDetailRegion(req.Region, profile.Regions, op.Name)
	if err != nil {
		return target, "", err
	}
	target.Account, err = SingleDetailAccount(profile, op.Name)
	return target, id, err
}

type DatabaseSecurityRead struct {
	Values map[string]any
	Errors map[string]string
	Issue  *provider.Error
}

func (r *DatabaseSecurityRead) Fail(target GroupRuleTarget, id, source string, err error, fields ...string) {
	issue := &provider.Error{Code: "database_evidence_unavailable", Operation: target.Op, ResourceID: id, Message: source + " evidence could not be collected"}
	if upstream, ok := err.(*provider.Error); ok {
		issue.Code, issue.Retryable = upstream.Code, upstream.Retryable
	}
	if r.Issue == nil {
		r.Issue = issue
	}
	if r.Errors == nil {
		r.Errors = map[string]string{}
	}
	for _, field := range fields {
		r.Errors[field] = StorageEvidenceState(issue)
	}
}

func (r *DatabaseSecurityRead) Page(target GroupRuleTarget, id, service, nativeType string, calls int) provider.Page {
	row := NewDeepDetailRow(target.Cloud, target.Profile, id, id, service, nativeType, "database", "database", target.Region, target.Account)
	ApplyDatabasePosture(row, r.Values)
	evidence := row["attributes"].(map[string]any)["evidence"].(map[string]any)
	for field, state := range r.Errors {
		evidence[field] = state
	}
	return provider.Page{Rows: []map[string]any{row}, Scanned: 1, Requests: calls, Incomplete: r.Issue}
}

func DatabaseToggle(value, enabled, disabled string) any {
	switch value {
	case enabled:
		return true
	case disabled:
		return false
	default:
		return nil
	}
}
