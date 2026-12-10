package volcengine

import (
	"context"
	volctrail "github.com/volcengine/volcengine-go-sdk/service/cloudtrail"
	volc "github.com/volcengine/volcengine-go-sdk/volcengine"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
	"time"
)

func (a *volcengineAdapter) readVolcengineAudit(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := shared.RegionalAuditOperation(a.Provider())
	if err := shared.ValidateRegionalAudit(req, op); err != nil {
		return provider.Page{}, err
	}
	if !shared.AuditServiceAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow logging or cloudtrail"}
	}
	name, err := shared.AwsDirectIdentifier(req, "trail_name")
	if err != nil || !shared.CloudRegionPattern.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "an exact trail name is required"}
	}
	region, err := shared.ExactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	account, err := shared.SingleDetailAccount(a.profile, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	verified, err := shared.OpenVerifiedRegionalClient(ctx, a.openGroupRules, shared.GroupRuleTarget{Profile: a.name, Account: account, Region: region, Op: op.Name, Cloud: a.Provider()})
	if err != nil {
		return page, err
	}
	session, err := a.session(region, op.Name)
	if err != nil {
		return page, err
	}
	page.Requests++
	response, err := volctrail.New(session).DescribeTrailsWithContext(ctx, &volctrail.DescribeTrailsInput{TrailNames: []*string{&name}, IncludeOrganizationTrail: volc.Int32(0)})
	if err != nil {
		return page, shared.AuditReadIssue(op.Name, name, "Volcengine trail could not be read", verified.(volcengineGroupRuleClient).apiError(ctx, err))
	}
	for _, trail := range response.Trails {
		if trail == nil || shared.Deref(trail.TrailName) != name {
			continue
		}
		row := shared.NewDeepDetailRow(a.Provider(), a.name, name, name, "cloudtrail", "Volcengine::CloudTrail::Trail", "logging", "log_group", region, account)
		switch strings.ToLower(shared.Deref(trail.LoggingStatus)) {
		case "enable", "disable":
			shared.SetPosture(row, "logging_enabled", strings.EqualFold(shared.Deref(trail.LoggingStatus), "enable"))
		}
		shared.SetPosture(row, "event_read_write_type", shared.Deref(trail.EventRW))
		shared.SetPosture(row, "event_sources", volcStringValues(trail.EventSources))
		shared.SetPostureBool(row, "all_event_sources", trail.IncludeAllEventSources)
		shared.SetPosture(row, "delivery_targets", map[string]string{"tos_bucket": shared.Deref(trail.TosBucketName), "tos_region": shared.Deref(trail.TosBucketRegion), "tls_project": shared.Deref(trail.TlsProjectName), "tls_topic": shared.Deref(trail.TlsTopicName), "tls_region": shared.Deref(trail.TlsProjectRegion)})
		shared.SetPosture(row, "delivery_error_reported", shared.Deref(trail.LatestDeliveryError) != "")
		shared.SetDetailTime(row, "last_delivery_at", shared.Deref(trail.LatestDeliveryTime), "20060102T1504Z", time.RFC3339)
		page.Rows, page.Scanned = []map[string]any{row}, 1
		return page, nil
	}
	return page, shared.DeepNotFound(op.Name, "owned trail")
}
