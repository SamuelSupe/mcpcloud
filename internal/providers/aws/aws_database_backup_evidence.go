package aws

import (
	"context"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
	"time"
)

func (a *awsAdapter) readRDSBackupEvents(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := shared.AwsRDSBackupEventsSpec()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	name, err := shared.NativeLiteral(req.Params, "db_instance_identifier")
	if err != nil || !shared.CloudRegionPattern.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "an exact DB instance identifier is required"}
	}
	if req.RequestBudget == 1 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "RDS backup events require two requests"}
	}
	if !shared.DatabasePostureAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow database or rds"}
	}
	account, region, err := shared.ResolveDetailScope(a.profile, req.Region, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	cursor := shared.NetworkRuleCursor{Profile: a.name, Scope: account + "/" + name, Region: region, Operation: op.Name}
	marker, err := cursor.Decode(req.PageToken)
	if err != nil {
		return provider.Page{}, err
	}
	cfg, page, err := a.awsVerifiedConfig(ctx, account, region, op.Name)
	if err != nil {
		return page, err
	}
	page.Requests++
	out, err := rds.NewFromConfig(cfg).DescribeEvents(ctx, &rds.DescribeEventsInput{
		SourceIdentifier: &name, SourceType: types.SourceTypeDbInstance, EventCategories: []string{"backup"},
		Duration: awsbase.Int32(14 * 24 * 60), Marker: awsOptionalString(marker), MaxRecords: awsbase.Int32(int32(max(20, min(req.Limit, 100)))),
	})
	if err != nil {
		return page, awsReadError(ctx, op.Name, "RDS backup events", err)
	}
	page.Scanned = len(out.Events)
	page.NextToken = cursor.Encode(awsbase.ToString(out.Marker))
	for _, event := range out.Events {
		arn := awsbase.ToString(event.SourceArn)
		parts := strings.SplitN(arn, ":", 6)
		if awsbase.ToString(event.SourceIdentifier) != name || event.SourceType != types.SourceTypeDbInstance || len(parts) != 6 || parts[0] != "arn" || parts[2] != "rds" || parts[3] != region || parts[4] != account || parts[5] != "db:"+name {
			return provider.Page{Requests: page.Requests}, shared.InvalidDatabaseResponse(op.Name, "RDS returned an event outside the selected instance")
		}
		// RDS DescribeEvents has no event ID. The documented completion text is the only positive evidence here.
		if !strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(awsbase.ToString(event.Message)), "."), "Finished DB instance backup") {
			continue
		}
		if event.Date == nil || event.Date.IsZero() {
			page.Incomplete = shared.InvalidDatabaseResponse(op.Name, "RDS omitted the backup completion event timestamp")
			page.Incomplete.ResourceID = arn
			continue
		}
		timestamp := event.Date.UTC().Format(time.RFC3339Nano)
		row := shared.NewDeepDetailRow(a.Provider(), a.name, arn+"/"+timestamp, name, "rds", "AWS::RDS::Event", "database", "database", region, account)
		attrs := row["attributes"].(map[string]any)
		attrs["database_id"], attrs["backup_completed_at"], attrs["event_window_days"] = arn, timestamp, 14
		page.Rows = append(page.Rows, row)
	}
	return page, nil
}
