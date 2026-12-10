package shared

import (
	"context"
	"errors"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

const AwsAuditOperation = provider.AWSCloudTrailEvidenceOperation

const GcpAuditOperation = "gcp.audit.get_project_config"

const GcpAuditParentOperation = "gcp.audit.get_parent_config"

const GcpEffectiveAuditOperation = "gcp.audit.get_effective_project_config"

const AzureAuditOperation = "azure.monitor.list_diagnostic_settings"

func AwsTrailEvidenceOperation() provider.Operation {
	op := Operation(AwsAuditOperation, model.ProviderAWS, "cloudtrail", "Read status, delivery targets and event selectors for an owned CloudTrail trail", DetailParameters("trail_arn"))
	op.RequestsPerRead = 4
	return OperationEvidence(op, "cloudtrail:GetTrail cloudtrail:GetTrailStatus cloudtrail:GetEventSelectors", "attributes.posture.logging_enabled attributes.posture.multi_region attributes.posture.organization_trail attributes.posture.delivery_targets attributes.posture.delivery_errors attributes.posture.event_selectors attributes.posture.advanced_event_selectors attributes.posture.last_delivery_at")
}

func AuditReadIssue(op, id, message string, err error) *provider.Error {
	result := &provider.Error{Code: "audit_evidence_unavailable", Operation: op, ResourceID: id, Message: message}
	var upstream *provider.Error
	if errors.As(err, &upstream) {
		result.Code, result.Retryable = upstream.Code, upstream.Retryable
	} else if errors.Is(err, context.DeadlineExceeded) {
		result.Code, result.Retryable = "timeout", true
	} else if errors.Is(err, context.Canceled) {
		result.Code = "canceled"
	}
	return result
}

func GcpProjectAuditOperation() provider.Operation {
	return OperationEvidence(Operation(GcpAuditOperation, model.ProviderGCP, "cloudresourcemanager", "Read directly configured Cloud Audit Logs policy settings on one explicit project", DetailParameters("project_id")), "resourcemanager.projects.get resourcemanager.projects.getIamPolicy", "attributes.posture.project_audit_configs attributes.evidence.inherited_audit_config")
}

func GcpParentAuditOperation() provider.Operation {
	return OperationEvidence(Operation(GcpAuditParentOperation, model.ProviderGCP, "cloudresourcemanager", "Read Cloud Audit Logs policy settings directly configured on one allowed folder or organization", DetailParameters("scope")), "resourcemanager.folders.getIamPolicy resourcemanager.organizations.getIamPolicy", "attributes.posture.audit_configs attributes.evidence.inherited_audit_config")
}

func AzureDiagnosticSettingsOperation() provider.Operation {
	return OperationEvidence(Operation(AzureAuditOperation, model.ProviderAzure, "monitor", "List diagnostic setting categories and destinations for an exact ARM resource or subscription", DetailParameters("resource_id")), "Microsoft.Insights/diagnosticSettings/read", "attributes.target_resource_id attributes.posture.configured_log_categories attributes.posture.delivery_targets attributes.evidence.delivery_status")
}
