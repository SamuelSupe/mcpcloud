package shared

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

const AlibabaAuditOperation = "alibaba.actiontrail.get_trail_evidence"

const HuaweiAuditOperation = "huawei.cts.list_trackers"

const TencentAuditOperation = "tencent.cloudaudit.describe_audit_track"

const VolcengineAuditOperation = "volcengine.cloudtrail.describe_trails"

func RegionalAuditOperation(cloud model.Provider) provider.Operation {
	var op provider.Operation
	switch cloud {
	case model.ProviderAlibaba:
		op = Operation(AlibabaAuditOperation, cloud, "actiontrail", "Read the configuration and delivery status of one owned ActionTrail trail", DetailParameters("trail_name"))
		op.RequestsPerRead = 3
		op = OperationEvidence(op, "actiontrail:DescribeTrails actiontrail:GetTrailStatus", "attributes.posture.logging_enabled attributes.posture.trail_region_scope attributes.posture.event_read_write_type attributes.posture.delivery_targets attributes.posture.delivery_errors attributes.posture.last_delivery_times")
	case model.ProviderHuawei:
		op = Operation(HuaweiAuditOperation, cloud, "cts", "Read management and data trackers in one regional CTS project", DetailParameters("project_id"))
		op = OperationEvidence(op, "cts:tracker:list", "attributes.posture.logging_enabled attributes.posture.tracker_status attributes.posture.lts_enabled attributes.posture.tracker_type attributes.posture.excluded_service_events attributes.posture.delivery_targets attributes.posture.delivery_error_reported attributes.posture.organization_trail")
	case model.ProviderTencent:
		op = Operation(TencentAuditOperation, cloud, "cloudaudit", "Read one CloudAudit track's configured events, status and destination", DetailParameters("track_id"))
		op.RequestsPerRead = 2
		op = OperationEvidence(op, "cloudaudit:DescribeAuditTrack", "attributes.posture.logging_enabled attributes.posture.organization_trail attributes.posture.event_read_write_type attributes.posture.event_product attributes.posture.event_names attributes.posture.delivery_targets attributes.evidence.delivery_status")
	case model.ProviderVolcengine:
		op = Operation(VolcengineAuditOperation, cloud, "cloudtrail", "Read the configuration and delivery status of one owned Volcengine trail", DetailParameters("trail_name"))
		op.RequestsPerRead = 2
		op = OperationEvidence(op, "", "attributes.posture.logging_enabled attributes.posture.event_read_write_type attributes.posture.event_sources attributes.posture.all_event_sources attributes.posture.delivery_targets attributes.posture.delivery_error_reported last_delivery_at")
	}
	return op
}

func ValidateRegionalAudit(req provider.NativeRequest, op provider.Operation) error {
	if err := op.ValidateParams(req.Params); err != nil {
		return DeepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "audit configuration is returned in one response"}
	}
	if req.RequestBudget > 0 && req.RequestBudget < op.RequestsPerRead {
		return &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "insufficient request budget for audit verification"}
	}
	return nil
}

func OpenVerifiedRegionalClient(ctx context.Context, factory GroupRuleFactory, target GroupRuleTarget) (GroupRuleClient, error) {
	client, err := factory(ctx, target)
	if err != nil {
		return nil, err
	}
	caller, err := client.Identity(ctx)
	if err != nil {
		return nil, err
	}
	if caller != target.Account {
		return nil, &provider.Error{Code: "scope_not_allowed", Operation: target.Op, Message: "caller account does not match the configured account"}
	}
	return client, nil
}
