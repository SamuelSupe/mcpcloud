package volcengine

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	volctrail "github.com/volcengine/volcengine-go-sdk/service/cloudtrail"
	volc "github.com/volcengine/volcengine-go-sdk/volcengine"
	"strings"
	"time"
)

func (a *volcengineAdapter) queryAuditPosture(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AuditPostureCapability(a.Provider()).QueryOperation
	account, region, err := shared.AuditBatchAccount(req, a.profile, op, "cloudtrail")
	if err != nil {
		return provider.Page{}, err
	}
	if req.PageToken != "" || req.RequestBudget == 1 {
		return provider.Page{}, shared.AuditBatchListError(op, req.PageToken)
	}
	page := provider.Page{Requests: 1}
	target := shared.GroupRuleTarget{Cloud: a.Provider(), Profile: a.name, Op: op, Account: account, Region: region}
	verified, err := shared.OpenVerifiedRegionalClient(ctx, a.openGroupRules, target)
	if err != nil {
		return page, err
	}
	session, err := a.session(region, op)
	if err != nil {
		return page, err
	}
	page.Requests++
	out, err := volctrail.New(session).DescribeTrailsWithContext(ctx, &volctrail.DescribeTrailsInput{IncludeOrganizationTrail: volc.Int32(0)})
	if err != nil {
		return page, verified.(volcengineGroupRuleClient).apiError(ctx, err)
	}
	page.Scanned = len(out.Trails)
	for _, item := range out.Trails {
		if item == nil || !shared.CloudRegionPattern.MatchString(shared.Deref(item.TrailName)) {
			continue
		}
		name := shared.Deref(item.TrailName)
		row := shared.NewDeepDetailRow(a.Provider(), a.name, name, name, "cloudtrail", "Volcengine::CloudTrail::Trail", "logging", "log_group", region, account)
		state := shared.AuditBatchEvidence(row)
		page.Rows = append(page.Rows, row)
		switch strings.ToLower(shared.Deref(item.LoggingStatus)) {
		case "enable", "disable":
			shared.SetPosture(row, "logging_enabled", strings.EqualFold(shared.Deref(item.LoggingStatus), "enable"))
		}
		shared.SetPosture(row, "event_read_write_type", shared.Deref(item.EventRW))
		shared.SetPosture(row, "delivery_targets", map[string]string{"tos_bucket": shared.Deref(item.TosBucketName), "tls_topic": shared.Deref(item.TlsTopicName)})
		if item.LatestDeliveryError != nil {
			shared.SetPosture(row, "delivery_error_reported", *item.LatestDeliveryError != "")
			state["delivery_status"] = "collected"
		}
		shared.SetDetailTime(row, "last_delivery_at", shared.Deref(item.LatestDeliveryTime), "20060102T1504Z", time.RFC3339)
	}
	return page, nil
}
