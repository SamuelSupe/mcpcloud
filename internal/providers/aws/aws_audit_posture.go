package aws

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"strings"
	"time"
)

func (a *awsAdapter) readTrailEvidence(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := shared.AwsTrailEvidenceOperation()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "trail evidence returns one resource"}
	}
	if req.RequestBudget > 0 && req.RequestBudget < op.RequestsPerRead {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "CloudTrail evidence requires four product requests"}
	}
	if !shared.AuditServiceAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow logging or cloudtrail"}
	}
	trail, err := shared.NativeIdentifier(req.Params, "trail_arn")
	if err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	account, region, err := shared.ResolveDetailScope(a.profile, req.Region, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	identity, err := arn.Parse(trail)
	if err != nil || identity.Service != "cloudtrail" || identity.AccountID != account || identity.Region != region || !strings.HasPrefix(identity.Resource, "trail/") || !shared.CloudRegionPattern.MatchString(strings.TrimPrefix(identity.Resource, "trail/")) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "trail_arn must identify a trail in the configured account and home region"}
	}
	cfg, page, err := a.awsVerifiedConfig(ctx, account, region, op.Name)
	if err != nil {
		return page, err
	}
	client := cloudtrail.NewFromConfig(cfg)
	page.Requests++
	config, err := client.GetTrail(ctx, &cloudtrail.GetTrailInput{Name: &trail})
	if err != nil {
		return page, awsReadError(ctx, op.Name, "CloudTrail configuration", err)
	}
	if config.Trail == nil || awsbase.ToString(config.Trail.TrailARN) != trail || awsbase.ToString(config.Trail.HomeRegion) != region {
		return page, shared.InvalidDatabaseResponse(op.Name, "CloudTrail did not return the requested trail in its home region")
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, trail, awsbase.ToString(config.Trail.Name), "cloudtrail", "AWS::CloudTrail::Trail", "logging", "log_group", region, account)
	evidence := map[string]any{}
	row["attributes"].(map[string]any)["evidence"] = evidence
	page.Rows, page.Scanned = []map[string]any{row}, 1
	shared.SetPostureBool(row, "multi_region", config.Trail.IsMultiRegionTrail)
	shared.SetPostureBool(row, "organization_trail", config.Trail.IsOrganizationTrail)
	targets := map[string]string{}
	for name, value := range map[string]*string{"s3_bucket": config.Trail.S3BucketName, "cloudwatch_log_group": config.Trail.CloudWatchLogsLogGroupArn, "sns_topic": config.Trail.SnsTopicARN} {
		if value != nil && *value != "" {
			targets[name] = *value
		}
	}
	shared.SetPosture(row, "delivery_targets", targets)
	page.Requests++
	status, err := client.GetTrailStatus(ctx, &cloudtrail.GetTrailStatusInput{Name: &trail})
	if err != nil {
		page.Incomplete = shared.AuditReadIssue(op.Name, trail, "CloudTrail status could not be collected", awsReadError(ctx, op.Name, "CloudTrail status", err))
		for _, field := range []string{"logging_enabled", "delivery_errors", "last_delivery_at"} {
			evidence[field] = shared.StorageEvidenceState(page.Incomplete)
		}
	} else {
		shared.SetPostureBool(row, "logging_enabled", status.IsLogging)
		shared.SetPosture(row, "delivery_errors", map[string]bool{"s3": awsbase.ToString(status.LatestDeliveryError) != "", "cloudwatch": awsbase.ToString(status.LatestCloudWatchLogsDeliveryError) != "", "digest": awsbase.ToString(status.LatestDigestDeliveryError) != "", "sns": awsbase.ToString(status.LatestNotificationError) != ""})
		if status.LatestDeliveryTime != nil {
			shared.SetPosture(row, "last_delivery_at", status.LatestDeliveryTime.UTC().Format(time.RFC3339Nano))
		}
	}
	if ctx.Err() != nil {
		return page, nil
	}
	page.Requests++
	selectors, err := client.GetEventSelectors(ctx, &cloudtrail.GetEventSelectorsInput{TrailName: &trail})
	if err != nil {
		issue := shared.AuditReadIssue(op.Name, trail, "CloudTrail event selectors could not be collected", awsReadError(ctx, op.Name, "CloudTrail event selectors", err))
		evidence["event_selectors"] = shared.StorageEvidenceState(issue)
		evidence["advanced_event_selectors"] = evidence["event_selectors"]
		if page.Incomplete == nil {
			page.Incomplete = issue
		}
		return page, nil
	}
	if awsbase.ToString(selectors.TrailARN) != trail {
		page.Incomplete = shared.InvalidDatabaseResponse(op.Name, "CloudTrail returned event selectors for a different trail")
		page.Incomplete.ResourceID = trail
		return page, nil
	}
	basic := make([]map[string]any, 0, len(selectors.EventSelectors))
	for _, selector := range selectors.EventSelectors {
		resources := []string{}
		for _, data := range selector.DataResources {
			resources = append(resources, awsbase.ToString(data.Type))
		}
		basic = append(basic, map[string]any{"read_write_type": string(selector.ReadWriteType), "include_management_events": shared.DatabaseField(selector.IncludeManagementEvents), "data_resource_types": resources, "excluded_management_event_sources": selector.ExcludeManagementEventSources})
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
	shared.SetPosture(row, "event_selectors", basic)
	shared.SetPosture(row, "advanced_event_selectors", advanced)
	return page, nil
}
