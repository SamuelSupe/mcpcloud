package aws

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"time"
)

func (a *awsAdapter) queryAuditPosture(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AuditPostureCapability(a.Provider()).QueryOperation
	account, region, err := shared.AuditBatchAccount(req, a.profile, op, "cloudtrail")
	if err != nil {
		return provider.Page{}, err
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "CloudTrail DescribeTrails returns one response"}
	}
	if req.RequestBudget == 1 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op, Message: "audit inventory requires account verification and a product read"}
	}
	cfg, page, err := a.awsVerifiedConfig(ctx, account, region, op)
	if err != nil {
		return page, err
	}
	client := cloudtrail.NewFromConfig(cfg)
	page.Requests++
	result, err := client.DescribeTrails(ctx, &cloudtrail.DescribeTrailsInput{IncludeShadowTrails: awsbase.Bool(true)})
	if err != nil {
		return page, awsReadError(ctx, op, "CloudTrail configuration visible to the selected account", err)
	}
	page.Scanned = len(result.TrailList)
	for _, trail := range result.TrailList {
		id, name := awsbase.ToString(trail.TrailARN), awsbase.ToString(trail.Name)
		identity, err := arn.Parse(id)
		home := awsbase.ToString(trail.HomeRegion)
		if err != nil || !awsAccountPattern.MatchString(identity.AccountID) || identity.Service != "cloudtrail" ||
			!shared.CloudRegionPattern.MatchString(home) || identity.Region != home || identity.Resource != "trail/"+name || name == "" {
			continue
		}
		organizationShadow := identity.AccountID != account && awsbase.ToBool(trail.IsOrganizationTrail)
		if !organizationShadow && (identity.AccountID != account || home != region) {
			continue
		}
		row := shared.NewDeepDetailRow(a.Provider(), a.name, id, name, "cloudtrail", "AWS::CloudTrail::Trail", "logging", "log_group", region, account)
		state := shared.AuditBatchEvidence(row)
		page.Rows = append(page.Rows, row)
		shared.SetPostureBool(row, "multi_region", trail.IsMultiRegionTrail)
		shared.SetPostureBool(row, "organization_trail", trail.IsOrganizationTrail)
		shared.SetPosture(row, "delivery_targets", map[string]string{"s3_bucket": awsbase.ToString(trail.S3BucketName), "cloudwatch_logs_group": awsbase.ToString(trail.CloudWatchLogsLogGroupArn)})
		if organizationShadow {
			state["inherited_configuration"] = "collected"
			shared.SetPosture(row, "home_region", home)
			shared.SetPosture(row, "configuration_visibility", "organization_shadow")
			continue
		}
		if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
			shared.AuditBatchIssue(&page, state, op, id, &provider.Error{Code: "query_budget_exceeded", Message: "audit delivery reads reached the request budget"})
			continue
		}
		page.Requests++
		status, err := client.GetTrailStatus(ctx, &cloudtrail.GetTrailStatusInput{Name: &id})
		if err != nil {
			shared.AuditBatchIssue(&page, state, op, id, awsReadError(ctx, op, "CloudTrail delivery status", err))
			if ctx.Err() != nil {
				break
			}
			continue
		}
		shared.SetPostureBool(row, "logging_enabled", status.IsLogging)
		if status.LatestDeliveryTime != nil {
			shared.SetPosture(row, "last_delivery_at", status.LatestDeliveryTime.UTC().Format(time.RFC3339Nano))
		}
		shared.SetPosture(row, "delivery_errors", map[string]bool{"s3": awsbase.ToString(status.LatestDeliveryError) != "", "cloudwatch": awsbase.ToString(status.LatestCloudWatchLogsDeliveryError) != ""})
		state["delivery_status"] = "collected"
	}
	return page, nil
}
