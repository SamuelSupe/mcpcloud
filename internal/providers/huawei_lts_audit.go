package providers

import (
	"context"
	"regexp"
	"strconv"
	"time"

	lts "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/lts/v2"
	ltsmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/lts/v2/model"
	ltsregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/lts/v2/region"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

const huaweiCTSLTSOperation = "huawei.cts.get_lts_delivery_evidence"

var ltsAuditKeyword = regexp.MustCompile(`^[a-zA-Z0-9]{1,64}$`)

func huaweiCTSLTSSpec() provider.Operation {
	op := operation(huaweiCTSLTSOperation, model.ProviderHuawei, "cts", "Count indexed matches for one keyword and UTC day in a tracker's configured LTS stream", detailParameters("project_id", "tracker_id", "utc_day", "keyword"))
	op.CollectsProviderPages = true
	return operationEvidence(op, "cts:tracker:list lts:logGroup:listLogGroup lts:logStream:listLogStream lts:logStream:searchLogHistogram", "attributes.posture.lts_enabled attributes.posture.delivery_targets attributes.posture.lts_utc_day attributes.posture.lts_window_end attributes.posture.lts_keyword attributes.posture.lts_matches_observed attributes.evidence")
}

func (a *huaweiAdapter) readCTSLTS(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := huaweiCTSLTSSpec()
	if err := validateRegionalAudit(req, op); err != nil {
		return provider.Page{}, err
	}
	services := a.profile.Services
	if !auditServiceAllowed(a.profile, op.Service) || len(services) > 0 && !stringIn(services, "*") && !stringIn(services, "lts") {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile must allow CTS and LTS"}
	}
	day, err := auditArchiveDay(req, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	keyword, _ := nativeLiteral(req.Params, "keyword")
	if !ltsAuditKeyword.MatchString(keyword) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "keyword must be one alphanumeric term of at most 64 characters"}
	}
	project, _ := nativeLiteral(req.Params, "project_id")
	id, _ := nativeLiteral(req.Params, "tracker_id")
	page, err := a.readNamedCTSTracker(ctx, req, project, id)
	if err != nil {
		return page, err
	}
	row := page.Rows[0]
	state := auditBatchEvidence(row)
	posture := row["attributes"].(map[string]any)["posture"].(map[string]any)
	targets := posture["delivery_targets"].(map[string]string)
	fail := func(err error) (provider.Page, error) {
		issue := auditReadIssue(op.Name, id, "could not verify the configured LTS stream or complete its keyword count", err)
		page.Incomplete = issue
		state["lts_stream_activity"] = storageEvidenceState(issue)
		return page, nil
	}
	if posture["lts_enabled"] == false {
		state["lts_stream_activity"] = "not_applicable"
		return page, nil
	}
	if posture["lts_enabled"] != true || targets["lts_group"] == "" || targets["lts_topic"] == "" {
		return fail(invalidDatabaseResponse(op.Name, "CTS did not confirm an enabled LTS group and stream"))
	}
	if req.RequestBudget > 0 && req.RequestBudget-page.Requests < 3 {
		return fail(&provider.Error{Operation: op.Name, Code: "query_budget_exceeded"})
	}
	region, err := ltsregion.SafeValueOf(row["region"].(string))
	if err != nil {
		return fail(&provider.Error{Code: "invalid_region", Operation: op.Name})
	}
	credential, err := a.huaweiBasicCredential(op.Name, project)
	if err != nil {
		return fail(err)
	}
	httpConfig := huaweiHTTPConfig(ctx)
	httpConfig.WithHttpRoundTripper(huaweiRDSRequestTransport{ctx})
	base, err := lts.LtsClientBuilder().WithRegion(region).WithCredential(credential).WithHttpConfig(httpConfig).SafeBuild()
	if err != nil {
		return fail(huaweiScopedReadError(ctx, op.Name, "LTS", err))
	}
	client := lts.NewLtsClient(base)
	page.Requests++
	groups, err := client.ListLogGroups(&ltsmodel.ListLogGroupsRequest{})
	if err != nil {
		return fail(huaweiScopedReadError(ctx, op.Name, "LTS groups", err))
	}
	groupID := ""
	if groups.LogGroups != nil {
		for _, g := range *groups.LogGroups {
			if g.LogGroupName != targets["lts_group"] {
				continue
			}
			if groupID != "" || !cloudRegionPattern.MatchString(g.LogGroupId) {
				return fail(invalidDatabaseResponse(op.Name, "ambiguous LTS group"))
			}
			groupID = g.LogGroupId
		}
	}
	if groupID == "" {
		return fail(invalidDatabaseResponse(op.Name, "LTS did not confirm the configured group"))
	}
	page.Requests++
	streams, err := client.ListLogStream(&ltsmodel.ListLogStreamRequest{LogGroupId: groupID})
	if err != nil {
		return fail(huaweiScopedReadError(ctx, op.Name, "LTS streams", err))
	}
	streamID := ""
	if streams.LogStreams != nil {
		for _, s := range *streams.LogStreams {
			if deref(s.LogStreamName) != targets["lts_topic"] {
				continue
			}
			if streamID != "" || !cloudRegionPattern.MatchString(deref(s.LogStreamId)) {
				return fail(invalidDatabaseResponse(op.Name, "ambiguous LTS stream"))
			}
			streamID = deref(s.LogStreamId)
		}
	}
	if streamID == "" {
		return fail(invalidDatabaseResponse(op.Name, "LTS did not confirm the configured stream in its group"))
	}
	end := day.Add(24 * time.Hour).Add(-time.Millisecond)
	if now := time.Now().UTC(); now.Before(end) {
		end = now
	}
	setPosture(row, "lts_utc_day", day.Format(time.DateOnly))
	setPosture(row, "lts_window_end", end.Format(time.RFC3339Nano))
	setPosture(row, "lts_keyword", keyword)
	page.Requests++
	out, err := client.ListLogHistogram(&ltsmodel.ListLogHistogramRequest{Body: &ltsmodel.QueryLogKeyWordCountRequestBody{GroupId: groupID, StreamId: streamID, StartTime: strconv.FormatInt(day.UnixMilli(), 10), EndTime: strconv.FormatInt(end.UnixMilli(), 10), KeyWord: keyword, StepInterval: time.Hour.Milliseconds()}})
	if err != nil {
		return fail(huaweiScopedReadError(ctx, op.Name, "LTS histogram", err))
	}
	if out.Count == nil || *out.Count < 0 || out.IsQueryComplete == nil {
		return fail(invalidDatabaseResponse(op.Name, "LTS omitted the count or query completion flag"))
	}
	setPosture(row, "lts_matches_observed", *out.Count)
	if !*out.IsQueryComplete {
		return fail(&provider.Error{Code: "incomplete_provider_result", Operation: op.Name, Retryable: true})
	}
	state["lts_stream_activity"] = "collected"
	return page, nil
}
