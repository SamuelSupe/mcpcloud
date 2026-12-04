package providers

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

const awsAuditOperation = provider.AWSCloudTrailEvidenceOperation
const gcpAuditOperation = "gcp.audit.get_project_config"
const gcpAuditParentOperation = "gcp.audit.get_parent_config"
const gcpEffectiveAuditOperation = "gcp.audit.get_effective_project_config"
const azureAuditOperation = "azure.monitor.list_diagnostic_settings"

func awsTrailEvidenceOperation() provider.Operation {
	op := operation(awsAuditOperation, model.ProviderAWS, "cloudtrail", "Read status, delivery targets and event selectors for an owned CloudTrail trail", detailParameters("trail_arn"))
	op.RequestsPerRead = 4
	return operationEvidence(op, "cloudtrail:GetTrail cloudtrail:GetTrailStatus cloudtrail:GetEventSelectors", "attributes.posture.logging_enabled attributes.posture.multi_region attributes.posture.organization_trail attributes.posture.delivery_targets attributes.posture.delivery_errors attributes.posture.event_selectors attributes.posture.advanced_event_selectors attributes.posture.last_delivery_at")
}

func (a *awsAdapter) readTrailEvidence(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := awsTrailEvidenceOperation()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, deepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "trail evidence returns one resource"}
	}
	if req.RequestBudget > 0 && req.RequestBudget < op.RequestsPerRead {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "CloudTrail evidence requires four product requests"}
	}
	trail, err := nativeIdentifier(req.Params, "trail_arn")
	if err != nil {
		return provider.Page{}, deepParameterError(op.Name, err)
	}
	account, err := singleDetailAccount(a.profile, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	identity, err := arn.Parse(trail)
	if err != nil || identity.Service != "cloudtrail" || identity.AccountID != account || identity.Region != region || !strings.HasPrefix(identity.Resource, "trail/") || !cloudRegionPattern.MatchString(strings.TrimPrefix(identity.Resource, "trail/")) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "trail_arn must identify a trail in the configured account and home region"}
	}
	cfg, err := a.sdkConfig(ctx, region, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	if err := verifyAWSCallerAccount(ctx, cfg, account, op.Name); err != nil {
		return page, err
	}
	client := cloudtrail.NewFromConfig(cfg)
	page.Requests++
	config, err := client.GetTrail(ctx, &cloudtrail.GetTrailInput{Name: &trail})
	if err != nil {
		return page, awsReadError(ctx, op.Name, "CloudTrail configuration", err)
	}
	if config.Trail == nil || awsbase.ToString(config.Trail.TrailARN) != trail || awsbase.ToString(config.Trail.HomeRegion) != region {
		return page, invalidDatabaseResponse(op.Name, "CloudTrail did not return the requested trail in its home region")
	}
	row := newDeepDetailRow(a.Provider(), a.name, trail, awsbase.ToString(config.Trail.Name), "cloudtrail", "AWS::CloudTrail::Trail", "logging", "log_group", region, account)
	evidence := map[string]any{}
	row["attributes"].(map[string]any)["evidence"] = evidence
	page.Rows, page.Scanned = []map[string]any{row}, 1
	setPostureBool(row, "multi_region", config.Trail.IsMultiRegionTrail)
	setPostureBool(row, "organization_trail", config.Trail.IsOrganizationTrail)
	targets := map[string]string{}
	for name, value := range map[string]*string{"s3_bucket": config.Trail.S3BucketName, "cloudwatch_log_group": config.Trail.CloudWatchLogsLogGroupArn, "sns_topic": config.Trail.SnsTopicARN} {
		if value != nil && *value != "" {
			targets[name] = *value
		}
	}
	setPosture(row, "delivery_targets", targets)
	page.Requests++
	status, err := client.GetTrailStatus(ctx, &cloudtrail.GetTrailStatusInput{Name: &trail})
	if err != nil {
		page.Incomplete = auditReadIssue(op.Name, trail, "CloudTrail status could not be collected", awsReadError(ctx, op.Name, "CloudTrail status", err))
		for _, field := range []string{"logging_enabled", "delivery_errors", "last_delivery_at"} {
			evidence[field] = storageEvidenceState(page.Incomplete)
		}
	} else {
		setPostureBool(row, "logging_enabled", status.IsLogging)
		setPosture(row, "delivery_errors", map[string]bool{"s3": awsbase.ToString(status.LatestDeliveryError) != "", "cloudwatch": awsbase.ToString(status.LatestCloudWatchLogsDeliveryError) != "", "digest": awsbase.ToString(status.LatestDigestDeliveryError) != "", "sns": awsbase.ToString(status.LatestNotificationError) != ""})
		if status.LatestDeliveryTime != nil {
			setPosture(row, "last_delivery_at", status.LatestDeliveryTime.UTC().Format(time.RFC3339Nano))
		}
	}
	if ctx.Err() != nil {
		return page, nil
	}
	page.Requests++
	selectors, err := client.GetEventSelectors(ctx, &cloudtrail.GetEventSelectorsInput{TrailName: &trail})
	if err != nil {
		issue := auditReadIssue(op.Name, trail, "CloudTrail event selectors could not be collected", awsReadError(ctx, op.Name, "CloudTrail event selectors", err))
		evidence["event_selectors"] = storageEvidenceState(issue)
		evidence["advanced_event_selectors"] = evidence["event_selectors"]
		if page.Incomplete == nil {
			page.Incomplete = issue
		}
		return page, nil
	}
	if awsbase.ToString(selectors.TrailARN) != trail {
		page.Incomplete = invalidDatabaseResponse(op.Name, "CloudTrail returned event selectors for a different trail")
		page.Incomplete.ResourceID = trail
		return page, nil
	}
	basic := make([]map[string]any, 0, len(selectors.EventSelectors))
	for _, selector := range selectors.EventSelectors {
		resources := []string{}
		for _, data := range selector.DataResources {
			resources = append(resources, awsbase.ToString(data.Type))
		}
		basic = append(basic, map[string]any{"read_write_type": string(selector.ReadWriteType), "include_management_events": databaseField(selector.IncludeManagementEvents), "data_resource_types": resources, "excluded_management_event_sources": selector.ExcludeManagementEventSources})
	}
	advanced := make([][]map[string]any, 0, len(selectors.AdvancedEventSelectors))
	for _, selector := range selectors.AdvancedEventSelectors {
		fields := []map[string]any{}
		for _, filter := range selector.FieldSelectors {
			name := awsbase.ToString(filter.Field)
			entry := map[string]any{"field": name}
			if name == "eventCategory" || name == "readOnly" || name == "resources.type" {
				entry["equals"], entry["not_equals"] = filter.Equals, filter.NotEquals
			}
			fields = append(fields, entry)
		}
		advanced = append(advanced, fields)
	}
	setPosture(row, "event_selectors", basic)
	setPosture(row, "advanced_event_selectors", advanced)
	return page, nil
}

func auditReadIssue(op, id, message string, err error) *provider.Error {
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

func gcpProjectAuditOperation() provider.Operation {
	return operationEvidence(operation(gcpAuditOperation, model.ProviderGCP, "cloudresourcemanager", "Read directly configured Cloud Audit Logs policy settings on one explicit project", detailParameters("project_id")), "resourcemanager.projects.get resourcemanager.projects.getIamPolicy", "attributes.posture.project_audit_configs attributes.evidence.inherited_audit_config")
}

func gcpParentAuditOperation() provider.Operation {
	return operationEvidence(operation(gcpAuditParentOperation, model.ProviderGCP, "cloudresourcemanager", "Read Cloud Audit Logs policy settings directly configured on one allowed folder or organization", detailParameters("scope")), "resourcemanager.folders.getIamPolicy resourcemanager.organizations.getIamPolicy", "attributes.posture.audit_configs attributes.evidence.inherited_audit_config")
}

func (a *gcpAdapter) readProjectAuditConfig(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := gcpProjectAuditOperation()
	if req.Operation == gcpAuditParentOperation {
		op = gcpParentAuditOperation()
	}
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, deepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "IAM policy returns one response"}
	}
	var scope, segment, id string
	if req.Operation == gcpAuditParentOperation {
		scope, _ = nativeLiteral(req.Params, "scope")
		segment, id, _ = strings.Cut(scope, "/")
		if (segment != "folders" && segment != "organizations") || !validGCPIdentifier(id) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected an exact GCP folder or organization scope"}
		}
	} else {
		segment = "projects"
		id, _ = nativeLiteral(req.Params, "project_id")
		if !validGCPIdentifier(id) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "one explicit GCP project identifier is required"}
		}
		scope = segment + "/" + id
	}
	if !auditServiceAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow logging or cloudresourcemanager"}
	}
	if _, err := a.scope(scope); err != nil {
		return provider.Page{}, attributeInstanceDetailError(err, op.Name)
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, attributeInstanceDetailError(err, op.Name)
	}
	var response *struct {
		AuditConfigs []struct {
			Service         string
			AuditLogConfigs []struct {
				LogType         string
				ExemptedMembers []string
			}
		}
	}
	page := provider.Page{}
	resourceID := id
	if segment == "projects" && !gcpAuditNumericID(id) {
		if req.RequestBudget == 1 {
			return page, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "audit policy requires resolving the project ID and then reading its policy"}
		}
		var project gcpAuditProjectIdentity
		page.Requests++
		endpoint := "https://cloudresourcemanager.googleapis.com/v1/projects/" + url.PathEscape(id)
		if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, op.Name, &project); err != nil {
			return page, err
		}
		if project.ProjectId != id || !gcpAuditNumericID(project.ProjectNumber) {
			return page, invalidDatabaseResponse(op.Name, "Google Cloud did not confirm the project ID")
		}
		resourceID = project.ProjectNumber
	}
	endpoint := "https://cloudresourcemanager.googleapis.com/v3/" + segment + "/" + url.PathEscape(resourceID) + ":getIamPolicy"
	page.Requests++
	if err := gcpJSONRequest(ctx, client, http.MethodPost, endpoint, []byte(`{"options":{"requestedPolicyVersion":3}}`), op.Name, &response); err != nil {
		return page, err
	}
	if response == nil {
		return page, invalidDatabaseResponse(op.Name, "Google Cloud omitted the audit policy response")
	}
	configs := []map[string]any{}
	for _, service := range response.AuditConfigs {
		for _, log := range service.AuditLogConfigs {
			configs = append(configs, map[string]any{"service": service.Service, "log_type": log.LogType, "exempted_principal_count": len(log.ExemptedMembers)})
		}
	}
	row := newDeepDetailRow(a.Provider(), a.name, scope, id, "cloudresourcemanager", "cloudresourcemanager.googleapis.com/"+strings.TrimSuffix(segment, "s"), "logging", "log_group", "global", id)
	if segment == "projects" {
		setPosture(row, "project_audit_configs", configs)
	} else {
		if segment == "folders" {
			row["scope"] = map[string]any{"folder_ids": []string{id}}
		} else {
			row["scope"] = map[string]any{"organization_id": id}
		}
		setPosture(row, "audit_configs", configs)
	}
	state := auditBatchEvidence(row)
	state["inherited_audit_config"] = "not_collected"
	page.Rows, page.Scanned = []map[string]any{row}, 1
	return page, nil
}

func azureDiagnosticSettingsOperation() provider.Operation {
	return operationEvidence(operation(azureAuditOperation, model.ProviderAzure, "monitor", "List diagnostic setting categories and destinations for an exact ARM resource or subscription", detailParameters("resource_id")), "Microsoft.Insights/diagnosticSettings/read", "attributes.target_resource_id attributes.posture.configured_log_categories attributes.posture.delivery_targets attributes.evidence.delivery_status")
}

func (a *azureAdapter) readDiagnosticSettings(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := azureDiagnosticSettingsOperation()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, deepParameterError(op.Name, err)
	}
	id, err := nativeLiteral(req.Params, "resource_id")
	parts := strings.Split(strings.TrimPrefix(id, "/"), "/")
	if err != nil || !strings.HasPrefix(id, "/") || len(parts) < 2 || !strings.EqualFold(parts[0], "subscriptions") {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "resource_id must identify one Azure subscription or resource"}
	}
	sub, err := exactDetailScope(a.profile.Scopes.Subscriptions, parts[1], op.Name, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	return a.readScopedDiagnosticSettings(ctx, req, op.Name, id, sub, "2021-05-01-preview")
}

// Callers establish the exact subscription or management group before reading the settings.
func (a *azureAdapter) readScopedDiagnosticSettings(ctx context.Context, req provider.NativeRequest, operation, id, sub, version string) (provider.Page, error) {
	parts := strings.Split(strings.TrimPrefix(id, "/"), "/")
	for i, part := range parts {
		if !validAzureStorageSegment(part) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: operation, Message: "resource_id is not a valid ARM path"}
		}
		parts[i] = url.PathEscape(part)
	}
	const suffix = "/providers/Microsoft.Insights/diagnosticSettings"
	path := "/" + strings.Join(parts, "/") + suffix
	endpoint := "https://management.azure.com" + path + "?api-version=" + version
	if req.PageToken != "" {
		if !validAzureARMContinuation(req.PageToken, path, version) {
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: operation, Message: "continuation does not belong to this diagnostic scope"}
		}
		endpoint = req.PageToken
	}
	token, err := a.accessToken(ctx, operation)
	if err != nil {
		return provider.Page{}, err
	}
	var response struct {
		Value *[]struct {
			ID, Name   string
			Properties struct {
				Logs []struct {
					Category, CategoryGroup string
					Enabled                 *bool
				}
				StorageAccountId, WorkspaceId, EventHubAuthorizationRuleId, EventHubName, MarketplacePartnerId string
			}
		}
		NextLink string
	}
	page := provider.Page{Requests: 1}
	if err := azureDetailGET(ctx, endpoint, token, operation, &response); err != nil {
		return page, err
	}
	if response.Value == nil || (response.NextLink != "" && !validAzureARMContinuation(response.NextLink, path, version)) {
		return page, invalidDatabaseResponse(operation, "Azure returned an invalid diagnostic settings list or continuation")
	}
	page.NextToken = response.NextLink
	for _, item := range *response.Value {
		if !validAzureStorageSegment(item.Name) || !strings.EqualFold(item.ID, id+suffix+"/"+item.Name) {
			return provider.Page{Requests: 1}, invalidDatabaseResponse(operation, "Azure diagnostic setting was outside the selected resource")
		}
		row := newDeepDetailRow(a.Provider(), a.name, item.ID, item.Name, "monitor", "Microsoft.Insights/diagnosticSettings", "logging", "log_group", "global", sub)
		attributes := row["attributes"].(map[string]any)
		attributes["target_resource_id"] = id
		categories := []map[string]any{}
		for _, log := range item.Properties.Logs {
			categories = append(categories, map[string]any{"category": log.Category, "category_group": log.CategoryGroup, "enabled": databaseField(log.Enabled)})
		}
		setPosture(row, "configured_log_categories", categories)
		properties := item.Properties
		targets := map[string]string{}
		for name, value := range map[string]string{"storage_account": properties.StorageAccountId, "workspace": properties.WorkspaceId, "event_hub_rule": properties.EventHubAuthorizationRuleId, "event_hub": properties.EventHubName, "marketplace_partner": properties.MarketplacePartnerId} {
			if value != "" {
				targets[name] = value
			}
		}
		setPosture(row, "delivery_targets", targets)
		state := auditBatchEvidence(row)
		if item.Properties.Logs == nil {
			state["configured_log_categories"] = "unavailable"
		} else {
			state["configured_log_categories"] = "collected"
		}
		page.Rows = append(page.Rows, row)
	}
	page.Scanned = len(page.Rows)
	return page, nil
}
