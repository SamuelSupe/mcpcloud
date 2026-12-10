package tencent

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
	"time"
)

const tencentCLSAuditOperation = "tencent.cloudaudit.get_cls_delivery_evidence"

func tencentCLSAuditSpec() provider.Operation {
	op := shared.Operation(tencentCLSAuditOperation, model.ProviderTencent, "cloudaudit", "Count indexed logs for a UTC day on the configured CloudAudit CLS topic", shared.DetailParameters("track_id", "utc_day"))
	op.CollectsProviderPages = true
	op.RequestsPerRead = 2
	return shared.OperationEvidence(op, "sts:GetCallerIdentity cloudaudit:DescribeAuditTrack cls:DescribeTopics cls:DescribeLogHistogram",
		"attributes.posture.delivery_targets attributes.posture.cls_utc_day attributes.posture.cls_window_end attributes.posture.cls_records_observed attributes.evidence")
}

func (a *tencentAdapter) readCloudAuditStream(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := tencentCLSAuditSpec()
	kind := "cls"
	if req.Operation == tencentKafkaAuditOperation {
		op, kind = tencentKafkaAuditSpec(), "ckafka"
	}
	if err := shared.ValidateRegionalAudit(req, op); err != nil {
		return provider.Page{}, err
	}
	services := a.profile.Services
	if !shared.AuditServiceAllowed(a.profile, op.Service) || len(services) > 0 && !shared.StringIn(services, "*") && (!shared.StringIn(services, kind) || kind == "ckafka" && !shared.StringIn(services, "monitor")) {
		return provider.Page{}, &provider.Error{Operation: op.Name, Code: "scope_not_allowed", Message: "profile must allow CloudAudit, the destination service, and monitor for CKafka"}
	}
	day, err := shared.AuditArchiveDay(req, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	track, _ := shared.NativeLiteral(req.Params, "track_id")
	page, err := a.readCloudAuditTrack(ctx, provider.NativeRequest{Operation: shared.TencentAuditOperation, Region: req.Region, Params: map[string]any{"track_id": track}})
	if err != nil {
		return page, err
	}
	row := page.Rows[0]
	state := shared.AuditBatchEvidence(row)
	target := row["attributes"].(map[string]any)["posture"].(map[string]any)["delivery_targets"].(tencentAuditStorage)
	shared.SetPosture(row, kind+"_utc_day", day.Format(time.DateOnly))
	fail := func(err error) (provider.Page, error) {
		issue := shared.AuditReadIssue(op.Name, track, "could not verify or observe the configured "+kind+" topic", err)
		page.Incomplete = issue
		state[kind+"_topic_activity"] = shared.StorageEvidenceState(issue)
		return page, nil
	}
	if target.StorageType == "" {
		return fail(shared.InvalidDatabaseResponse(op.Name, "CloudAudit omitted the destination type"))
	}
	if target.StorageType != kind {
		state[kind+"_topic_activity"] = "not_applicable"
		return page, nil
	}
	account := row["scope"].(map[string]any)["account_id"].(string)
	if target.StorageAccountId == "" {
		return fail(&provider.Error{Code: "missing_audit_data", Operation: op.Name, Message: "CloudAudit did not identify the destination account"})
	}
	if target.StorageAccountId != account {
		return fail(&provider.Error{Code: "scope_not_allowed", Operation: op.Name})
	}
	if !tencentCOSRegionPattern.MatchString(target.StorageRegion) || target.StorageName == "" || kind == "cls" && len(target.StorageName) > 50 || strings.ContainsAny(target.StorageName, "\r\n\x00") {
		return fail(shared.InvalidDatabaseResponse(op.Name, "CloudAudit omitted a valid topic or region"))
	}
	if _, err := shared.ExactDetailRegion(target.StorageRegion, a.profile.Regions, op.Name); err != nil {
		return fail(err)
	}
	if req.RequestBudget > 0 && req.RequestBudget-page.Requests < 2 {
		return fail(&provider.Error{Code: "query_budget_exceeded", Operation: op.Name})
	}
	signed := tencentGroupRuleClient{target: shared.GroupRuleTarget{Profile: a.name, Account: account, Region: target.StorageRegion, Op: op.Name, Cloud: a.Provider()}}
	if kind == "ckafka" {
		if err := a.collectCloudAuditKafka(ctx, signed, day, target.StorageName, &page, req.RequestBudget); err != nil {
			return fail(err)
		}
		return page, nil
	}
	client, err := a.tencentClient("cls.tencentcloudapi.com", target.StorageRegion, op.Name)
	if err != nil {
		return fail(err)
	}
	topic := target.StorageName
	var topics struct {
		Topics     []struct{ TopicID string }
		TotalCount *int
	}
	page.Requests++
	err = signed.send(ctx, client, "cls", "2020-10-16", "DescribeTopics", map[string]any{
		"Filters": []map[string]any{{"Key": "topicId", "Values": []string{topic}}}, "Limit": 1,
	}, &topics)
	if err != nil {
		return fail(err)
	}
	if topics.TotalCount == nil || *topics.TotalCount != 1 || len(topics.Topics) != 1 || topics.Topics[0].TopicID != topic {
		return fail(shared.InvalidDatabaseResponse(op.Name, "CLS did not confirm the configured topic"))
	}
	end := day.Add(24 * time.Hour).Add(-time.Millisecond)
	if now := time.Now().UTC(); now.Before(end) {
		end = now
	}
	var result struct{ TotalCount *int64 }
	page.Requests++
	err = signed.send(ctx, client, "cls", "2020-10-16", "DescribeLogHistogram", map[string]any{
		"TopicId": topic, "From": day.UnixMilli(), "To": end.UnixMilli(), "Interval": time.Hour.Milliseconds(), "Query": "*",
	}, &result)
	if err != nil {
		return fail(err)
	}
	if result.TotalCount == nil || *result.TotalCount < 0 {
		return fail(shared.InvalidDatabaseResponse(op.Name, "CLS omitted a valid histogram total"))
	}
	shared.SetPosture(row, "cls_window_end", end.Format(time.RFC3339Nano))
	shared.SetPosture(row, "cls_records_observed", *result.TotalCount)
	state[kind+"_topic_activity"] = "collected"
	return page, nil
}
