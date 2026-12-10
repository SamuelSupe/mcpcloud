package aws

import (
	"context"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
)

func awsRDSInstanceTLSOperation() provider.Operation {
	op := shared.Operation(provider.AWSRDSInstanceTLSOperation, model.ProviderAWS, "rds", "Read instance parameter group binding, TLS policy and associated VPC security group IDs", shared.DetailParameters("db_instance_identifier"))
	op.RequestsPerRead = 3
	return shared.OperationEvidence(op, "rds:DescribeDBInstances rds:DescribeDBParameters", "attributes.db_parameter_groups attributes.related.security_group_ids attributes.posture.transport_encryption_configured_required attributes.posture.transport_encryption_required attributes.evidence")
}

func (a *awsAdapter) readRDSInstanceTLS(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := awsRDSInstanceTLSOperation()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "instance TLS evidence returns one row"}
	}
	if req.RequestBudget > 0 && req.RequestBudget < op.RequestsPerRead {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "insufficient request budget for RDS instance TLS evidence"}
	}
	if !shared.DatabasePostureAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow database or rds"}
	}
	id, err := shared.NativeLiteral(req.Params, "db_instance_identifier")
	if err != nil || !shared.CloudRegionPattern.MatchString(id) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected an exact DB instance identifier"}
	}
	account, region, cfg, page, err := a.awsVerifiedSession(ctx, req.Region, op.Name)
	if err != nil {
		return page, err
	}
	client := rds.NewFromConfig(cfg)
	page.Requests++
	out, err := client.DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{DBInstanceIdentifier: &id})
	if err != nil {
		return page, awsReadError(ctx, op.Name, "RDS instance", err)
	}
	if len(out.DBInstances) == 0 {
		return page, shared.DeepNotFound(op.Name, "DB instance")
	}
	if len(out.DBInstances) != 1 {
		return page, shared.InvalidDatabaseResponse(op.Name, "RDS returned more than one exact instance")
	}
	instance := out.DBInstances[0]
	identity, err := arn.Parse(awsbase.ToString(instance.DBInstanceArn))
	if err != nil || identity.Service != "rds" || identity.Region != region || identity.AccountID != account ||
		identity.Resource != "db:"+id || awsbase.ToString(instance.DBInstanceIdentifier) != id {
		return page, shared.InvalidDatabaseResponse(op.Name, "RDS instance identity did not match the selected account and region")
	}
	row := a.awsRDSDetailRow(instance, region, account)
	attrs := row["attributes"].(map[string]any)
	const configured = "transport_encryption_configured_required"
	const applied = "transport_encryption_required"
	evidence := map[string]any{configured: "not_collected", applied: "not_collected"}
	attrs["evidence"] = evidence
	page.Rows, page.Scanned = []map[string]any{row}, 1
	var setting string
	switch engine := awsbase.ToString(instance.Engine); {
	case engine == "postgres" || strings.HasPrefix(engine, "sqlserver-"):
		setting = "rds.force_ssl"
	case engine == "mysql" || engine == "mariadb":
		setting = "require_secure_transport"
	}
	if setting == "" || awsbase.ToString(instance.DBClusterIdentifier) != "" {
		return page, nil
	}
	if len(instance.DBParameterGroups) != 1 || !shared.CloudRegionPattern.MatchString(awsbase.ToString(instance.DBParameterGroups[0].DBParameterGroupName)) {
		evidence[configured], evidence[applied] = "unavailable", "unavailable"
		page.Incomplete = &provider.Error{Code: "invalid_provider_response", Operation: op.Name, ResourceID: id, Message: "RDS did not report one bound instance parameter group"}
		return page, nil
	}
	group := instance.DBParameterGroups[0]
	page.Requests++
	parameters, err := client.DescribeDBParameters(ctx, &rds.DescribeDBParametersInput{
		DBParameterGroupName: group.DBParameterGroupName,
		Filters:              []types.Filter{{Name: awsbase.String("parameter-name"), Values: []string{setting}}},
	})
	if err != nil {
		page.Incomplete = shared.AuditReadIssue(op.Name, id, "RDS bound TLS parameter could not be collected", awsReadError(ctx, op.Name, "RDS parameters", err))
		evidence[configured], evidence[applied] = shared.StorageEvidenceState(page.Incomplete), shared.StorageEvidenceState(page.Incomplete)
		return page, nil
	}
	if len(parameters.Parameters) != 1 || awsbase.ToString(parameters.Parameters[0].ParameterName) != setting || awsbase.ToString(parameters.Marker) != "" {
		evidence[configured], evidence[applied] = "unavailable", "unavailable"
		return page, nil
	}
	value := shared.TlsParameter(awsbase.ToString(parameters.Parameters[0].ParameterValue))
	if value == nil {
		evidence[configured], evidence[applied] = "unavailable", "unavailable"
		return page, nil
	}
	shared.SetPostureBool(row, configured, value)
	evidence[configured] = "collected"
	if awsbase.ToString(group.ParameterApplyStatus) == "in-sync" {
		shared.SetPostureBool(row, applied, value)
		evidence[applied] = "collected"
	} else {
		evidence[applied] = "unavailable"
	}
	return page, nil
}

func (a *awsAdapter) readRDSClusterTLS(ctx context.Context, req provider.NativeRequest, page *provider.Page, client *rds.Client, row map[string]any, id string, cluster types.DBCluster) {
	const configured = "transport_encryption_configured_required"
	const applied = "transport_encryption_required"
	evidence := map[string]any{configured: "not_collected", applied: "not_collected"}
	attrs := row["attributes"].(map[string]any)
	attrs["evidence"] = evidence
	group := awsbase.ToString(cluster.DBClusterParameterGroup)
	inSync := len(cluster.DBClusterMembers) > 0
	members := make([]map[string]string, 0, len(cluster.DBClusterMembers))
	for _, member := range cluster.DBClusterMembers {
		memberID, status := awsbase.ToString(member.DBInstanceIdentifier), awsbase.ToString(member.DBClusterParameterGroupStatus)
		members = append(members, map[string]string{"instance_id": memberID, "apply_status": status})
		inSync = inSync && memberID != "" && status == "in-sync"
	}
	if group != "" {
		attrs["db_cluster_parameter_group"] = group
	}
	if cluster.DBClusterMembers != nil {
		attrs["db_cluster_parameter_group_members"] = members
	}
	var setting string
	switch awsbase.ToString(cluster.Engine) {
	case "aurora-postgresql", "postgres":
		setting = "rds.force_ssl"
	case "aurora-mysql", "mysql":
		setting = "require_secure_transport"
	default:
		return
	}
	evidence[configured], evidence[applied] = "unavailable", "unavailable"
	if !shared.CloudRegionPattern.MatchString(group) {
		page.Incomplete = shared.AuditReadIssue(req.Operation, id, "RDS did not report the bound cluster parameter group", shared.InvalidDatabaseResponse(req.Operation, "missing bound RDS cluster parameter group"))
		return
	}
	if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
		page.Incomplete = &provider.Error{Code: "query_budget_exceeded", Operation: req.Operation, ResourceID: id, Message: "no remaining request to read the bound RDS cluster TLS parameter"}
		return
	}
	page.Requests++
	parameters, err := client.DescribeDBClusterParameters(ctx, &rds.DescribeDBClusterParametersInput{
		DBClusterParameterGroupName: &group,
		Filters:                     []types.Filter{{Name: awsbase.String("parameter-name"), Values: []string{setting}}},
	})
	if err != nil {
		page.Incomplete = shared.AuditReadIssue(req.Operation, id, "RDS bound cluster TLS parameter could not be collected", awsReadError(ctx, req.Operation, "RDS cluster parameters", err))
		evidence[configured], evidence[applied] = shared.StorageEvidenceState(page.Incomplete), shared.StorageEvidenceState(page.Incomplete)
		return
	}
	if len(parameters.Parameters) != 1 || awsbase.ToString(parameters.Parameters[0].ParameterName) != setting || awsbase.ToString(parameters.Marker) != "" {
		return
	}
	if value := shared.TlsParameter(awsbase.ToString(parameters.Parameters[0].ParameterValue)); value != nil {
		shared.SetPostureBool(row, configured, value)
		evidence[configured] = "collected"
		if inSync {
			shared.SetPostureBool(row, applied, value)
			evidence[applied] = "collected"
		}
	}
}
