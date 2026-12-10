package provider

import (
	"strings"

	"github.com/SamuelSupe/cloudinquire/internal/model"
)

const AzureAncestorActivitySettings = "azure.monitor.get_ancestor_activity_log_settings"

func AuditPostureCapability(cloud model.Provider) Capability {
	var query, permission string
	var native []string
	switch cloud {
	case model.ProviderAWS:
		query, permission, native = "aws.cloudtrail.scan_posture", "cloudtrail:DescribeTrails cloudtrail:GetTrailStatus", []string{"aws.cloudtrail.get_trail_evidence"}
	case model.ProviderGCP:
		query, permission, native = "gcp.audit.scan_posture", "resourcemanager.projects.get resourcemanager.projects.getIamPolicy resourcemanager.folders.getIamPolicy resourcemanager.organizations.getIamPolicy", []string{"gcp.audit.get_project_config", "gcp.audit.get_parent_config", "gcp.audit.get_effective_project_config"}
	case model.ProviderAzure:
		query, permission, native = "azure.monitor.scan_posture", "Microsoft.Insights/diagnosticSettings/read", []string{"azure.monitor.list_diagnostic_settings", "azure.containerservice.list_control_plane_audit", "azure.monitor.get_activity_log_delivery_evidence", "azure.monitor.get_activity_log_archive_evidence", "azure.monitor.get_activity_log_event_hub_evidence", AzureAncestorActivitySettings}
	case model.ProviderAlibaba:
		query, permission, native = "alibaba.actiontrail.scan_posture", "actiontrail:DescribeTrails actiontrail:GetTrailStatus", []string{"alibaba.actiontrail.get_trail_evidence", "alibaba.cs.get_cluster_audit_project"}
	case model.ProviderHuawei:
		query, permission, native = "huawei.cts.scan_posture", "cts:tracker:list", []string{"huawei.cts.list_trackers", "huawei.cts.get_obs_archive_evidence", "huawei.cts.get_lts_delivery_evidence"}
	case model.ProviderTencent:
		query, permission, native = "tencent.cloudaudit.scan_posture", "cloudaudit:DescribeAuditTracks", []string{"tencent.cloudaudit.describe_audit_track", "tencent.cloudaudit.get_cos_archive_evidence", "tencent.cloudaudit.get_cls_delivery_evidence", "tencent.cloudaudit.get_ckafka_delivery_evidence"}
	case model.ProviderVolcengine:
		query, native = "volcengine.cloudtrail.scan_posture", []string{"volcengine.cloudtrail.describe_trails"}
	}
	fields := []string{"attributes.posture", "attributes.evidence"}
	if cloud == model.ProviderAWS {
		fields = append(fields, "attributes.posture.configuration_visibility", "attributes.posture.home_region", "attributes.evidence.inherited_configuration")
	}
	return Capability{
		Provider: cloud, Source: model.SourceAuditPosture, Domains: []string{"logging"}, Kinds: []string{"log_group"},
		Status: "available", QueryOperation: query, Operations: native, Permissions: strings.Fields(permission),
		QueryFields: fields,
		Notes:       "reads available audit configuration and applicable delivery observations at allowed scope; consult each row's evidence",
	}
}
