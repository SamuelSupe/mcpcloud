package providers

import (
	"context"
	"strconv"
	"strings"
	"time"

	actiontrail "github.com/aliyun/alibaba-cloud-sdk-go/services/actiontrail"
	cts "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/cts/v3"
	ctsmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/cts/v3/model"
	ctsregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/cts/v3/region"
	tencent "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tcprofile "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/profile"
	volctrail "github.com/volcengine/volcengine-go-sdk/service/cloudtrail"
	volc "github.com/volcengine/volcengine-go-sdk/volcengine"
	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

const alibabaAuditOperation = "alibaba.actiontrail.get_trail_evidence"
const huaweiAuditOperation = "huawei.cts.list_trackers"
const tencentAuditOperation = "tencent.cloudaudit.describe_audit_track"
const volcengineAuditOperation = "volcengine.cloudtrail.describe_trails"

type tencentAuditStorage struct {
	StorageType, StorageName, StorageRegion       string
	StoragePrefix, StorageAccountId, StorageAppId string
}

func regionalAuditOperation(cloud model.Provider) provider.Operation {
	var op provider.Operation
	switch cloud {
	case model.ProviderAlibaba:
		op = operation(alibabaAuditOperation, cloud, "actiontrail", "Read the configuration and delivery status of one owned ActionTrail trail", detailParameters("trail_name"))
		op.RequestsPerRead = 3
		op = operationEvidence(op, "actiontrail:DescribeTrails actiontrail:GetTrailStatus", "attributes.posture.logging_enabled attributes.posture.trail_region_scope attributes.posture.event_read_write_type attributes.posture.delivery_targets attributes.posture.delivery_errors attributes.posture.last_delivery_times")
	case model.ProviderHuawei:
		op = operation(huaweiAuditOperation, cloud, "cts", "Read management and data trackers in one regional CTS project", detailParameters("project_id"))
		op = operationEvidence(op, "cts:tracker:list", "attributes.posture.logging_enabled attributes.posture.tracker_status attributes.posture.lts_enabled attributes.posture.tracker_type attributes.posture.excluded_service_events attributes.posture.delivery_targets attributes.posture.delivery_error_reported attributes.posture.organization_trail")
	case model.ProviderTencent:
		op = operation(tencentAuditOperation, cloud, "cloudaudit", "Read one CloudAudit track's configured events, status and destination", detailParameters("track_id"))
		op.RequestsPerRead = 2
		op = operationEvidence(op, "cloudaudit:DescribeAuditTrack", "attributes.posture.logging_enabled attributes.posture.organization_trail attributes.posture.event_read_write_type attributes.posture.event_product attributes.posture.event_names attributes.posture.delivery_targets attributes.evidence.delivery_status")
	case model.ProviderVolcengine:
		op = operation(volcengineAuditOperation, cloud, "cloudtrail", "Read the configuration and delivery status of one owned Volcengine trail", detailParameters("trail_name"))
		op.RequestsPerRead = 2
		op = operationEvidence(op, "", "attributes.posture.logging_enabled attributes.posture.event_read_write_type attributes.posture.event_sources attributes.posture.all_event_sources attributes.posture.delivery_targets attributes.posture.delivery_error_reported last_delivery_at")
	}
	return op
}

func validateRegionalAudit(req provider.NativeRequest, op provider.Operation) error {
	if err := op.ValidateParams(req.Params); err != nil {
		return deepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "audit configuration is returned in one response"}
	}
	if req.RequestBudget > 0 && req.RequestBudget < op.RequestsPerRead {
		return &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "insufficient request budget for audit verification"}
	}
	return nil
}

func openVerifiedRegionalClient(ctx context.Context, factory groupRuleFactory, target groupRuleTarget) (groupRuleClient, error) {
	client, err := factory(ctx, target)
	if err != nil {
		return nil, err
	}
	caller, err := client.identity(ctx)
	if err != nil {
		return nil, err
	}
	if caller != target.account {
		return nil, &provider.Error{Code: "scope_not_allowed", Operation: target.op, Message: "caller account does not match the configured account"}
	}
	return client, nil
}

func (a *alibabaAdapter) readTrailAudit(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := regionalAuditOperation(a.Provider())
	if err := validateRegionalAudit(req, op); err != nil {
		return provider.Page{}, err
	}
	name, err := awsDirectIdentifier(req, "trail_name")
	if err != nil || !cloudRegionPattern.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "an exact trail name is required"}
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	account, err := singleDetailAccount(a.profile, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	caller, err := openVerifiedRegionalClient(ctx, a.openGroupRules, groupRuleTarget{profile: a.name, account: account, region: region, op: op.Name, cloud: a.Provider()})
	if err != nil {
		return page, err
	}
	signed := caller.(alibabaGroupRuleClient)
	client := signed.client
	read := actiontrail.CreateDescribeTrailsRequest()
	read.Scheme, read.Domain, read.NameList = "https", "actiontrail."+region+".aliyuncs.com", name
	setAlibabaTimeout(ctx, read.RpcRequest)
	response := actiontrail.CreateDescribeTrailsResponse()
	page.Requests++
	if err := client.DoAction(read, response); err != nil {
		return page, signed.apiError(ctx, err)
	}
	for _, trail := range response.TrailList {
		if trail.Name != name || trail.HomeRegion != region || trail.IsOrganizationTrail || trail.TrailArn != "acs:actiontrail:"+region+":"+account+":trail/"+name {
			continue
		}
		row := newDeepDetailRow(a.Provider(), a.name, trail.TrailArn, name, "actiontrail", "ACS::ActionTrail::Trail", "logging", "log_group", region, account)
		page.Rows, page.Scanned = []map[string]any{row}, 1
		setPosture(row, "trail_region_scope", trail.TrailRegion)
		setPosture(row, "event_read_write_type", trail.EventRW)
		setPosture(row, "delivery_targets", map[string]string{"oss_bucket": trail.OssBucketName, "sls_project": trail.SlsProjectArn})
		page.Requests++
		if err := readAlibabaTrailDelivery(ctx, signed, read.Domain, trail, row); err != nil {
			page.Incomplete = auditReadIssue(op.Name, trail.TrailArn, "ActionTrail status could not be collected", err)
		}
		return page, nil
	}
	return page, deepNotFound(op.Name, "owned trail")
}

func (a *huaweiAdapter) readCTSTrackers(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := regionalAuditOperation(a.Provider())
	if err := validateRegionalAudit(req, op); err != nil {
		return provider.Page{}, err
	}
	project, err := nativeIdentifier(req.Params, "project_id")
	if err != nil {
		return provider.Page{}, deepParameterError(op.Name, err)
	}
	project, err = exactDetailScope(a.profile.Scopes.Projects, project, op.Name, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	reg, err := ctsregion.SafeValueOf(region)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_region", Operation: op.Name, Message: "Huawei CTS SDK does not recognize this region"}
	}
	cred, err := a.huaweiBasicCredential(op.Name, project)
	if err != nil {
		return provider.Page{}, err
	}
	httpConfig := huaweiHTTPConfig(ctx)
	callCtx, cancel := context.WithTimeout(ctx, httpConfig.Timeout)
	defer cancel()
	httpConfig.WithHttpRoundTripper(huaweiRDSRequestTransport{callCtx})
	client, err := cts.CtsClientBuilder().WithRegion(reg).WithCredential(cred).WithHttpConfig(httpConfig).SafeBuild()
	if err != nil {
		return provider.Page{}, huaweiDeepError(op.Name, err)
	}
	page := provider.Page{Requests: 1}
	response, err := cts.NewCtsClient(client).ListTrackers(&ctsmodel.ListTrackersRequest{})
	if err != nil {
		return page, huaweiSourceError(op.Name, err)
	}
	if response.Trackers == nil {
		return page, invalidDatabaseResponse(op.Name, "Huawei CTS omitted tracker list")
	}
	for _, tracker := range *response.Trackers {
		id, name := deref(tracker.Id), deref(tracker.TrackerName)
		if id == "" || (tracker.ProjectId != nil && *tracker.ProjectId != project) {
			return provider.Page{Requests: 1}, invalidDatabaseResponse(op.Name, "Huawei CTS tracker was outside the selected project")
		}
		row := newDeepDetailRow(a.Provider(), a.name, id, name, "cts", "CTS::Tracker", "logging", "log_group", region, project)
		auditBatchEvidence(row)
		if tracker.Status != nil {
			status := tracker.Status.Value()
			setPosture(row, "tracker_status", status)
			if status == "enabled" || status == "disabled" {
				setPosture(row, "logging_enabled", status == "enabled")
			}
		}
		if tracker.TrackerType != nil {
			setPosture(row, "tracker_type", tracker.TrackerType.Value())
		}
		if tracker.ManagementEventSelector != nil && tracker.ManagementEventSelector.ExcludeService != nil {
			setPosture(row, "excluded_service_events", *tracker.ManagementEventSelector.ExcludeService)
		}
		targets := map[string]string{}
		if tracker.ObsInfo != nil {
			targets["obs_bucket"] = deref(tracker.ObsInfo.BucketName)
			if tracker.ObsInfo.FilePrefixName != nil {
				targets["obs_file_prefix"] = *tracker.ObsInfo.FilePrefixName
			}
		}
		if tracker.Lts != nil {
			setPostureBool(row, "lts_enabled", tracker.Lts.IsLtsEnabled)
			targets["lts_group"], targets["lts_topic"] = deref(tracker.Lts.LogGroupName), deref(tracker.Lts.LogTopicName)
		}
		setPosture(row, "delivery_targets", targets)
		if tracker.Detail != nil {
			setPosture(row, "delivery_error_reported", *tracker.Detail != "")
		}
		setPostureBool(row, "organization_trail", tracker.IsOrganizationTracker)
		page.Rows = append(page.Rows, row)
	}
	page.Scanned = len(page.Rows)
	return page, nil
}

func (a *tencentAdapter) readCloudAuditTrack(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := regionalAuditOperation(a.Provider())
	if err := validateRegionalAudit(req, op); err != nil {
		return provider.Page{}, err
	}
	id, _ := req.Params["track_id"].(string)
	track, err := strconv.ParseInt(id, 10, 64)
	if err != nil || track <= 0 {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "track_id must be a positive decimal identifier"}
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	account, err := singleDetailAccount(a.profile, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	verified, err := openVerifiedRegionalClient(ctx, a.openGroupRules, groupRuleTarget{profile: a.name, account: account, region: region, op: op.Name, cloud: a.Provider()})
	if err != nil {
		return page, err
	}
	creds, err := a.credential()
	if err != nil {
		return page, err
	}
	profile := tcprofile.NewClientProfile()
	profile.HttpProfile.Endpoint = "cloudaudit.tencentcloudapi.com"
	profile.NetworkFailureMaxRetries, profile.RateLimitExceededMaxRetries = 0, 0
	client := tencent.NewCommonClient(creds, region, profile)
	var response struct {
		Name, ActionType, ResourceType string
		Status, TrackForAllMembers     *int
		EventNames                     []string
		Storage                        tencentAuditStorage
	}
	page.Requests++
	if err := verified.(tencentGroupRuleClient).send(ctx, client, "cloudaudit", "2019-03-19", "DescribeAuditTrack", map[string]any{"TrackId": track}, &response); err != nil {
		return page, auditReadIssue(op.Name, id, "Tencent CloudAudit track could not be read", err)
	}
	if response.Name == "" {
		return page, invalidDatabaseResponse(op.Name, "Tencent CloudAudit omitted the selected track")
	}
	row := newDeepDetailRow(a.Provider(), a.name, id, response.Name, "cloudaudit", "QCS::CloudAudit::Track", "logging", "log_group", region, account)
	if response.Status != nil && (*response.Status == 0 || *response.Status == 1) {
		setPosture(row, "logging_enabled", *response.Status == 1)
	}
	if response.TrackForAllMembers != nil && (*response.TrackForAllMembers == 0 || *response.TrackForAllMembers == 1) {
		setPosture(row, "organization_trail", *response.TrackForAllMembers == 1)
	}
	setPosture(row, "event_read_write_type", response.ActionType)
	setPosture(row, "event_product", response.ResourceType)
	setPosture(row, "event_names", response.EventNames)
	setPosture(row, "delivery_targets", response.Storage)
	row["attributes"].(map[string]any)["evidence"] = map[string]any{"delivery_status": "not_collected"}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	return page, nil
}

func (a *volcengineAdapter) readVolcengineAudit(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := regionalAuditOperation(a.Provider())
	if err := validateRegionalAudit(req, op); err != nil {
		return provider.Page{}, err
	}
	name, err := awsDirectIdentifier(req, "trail_name")
	if err != nil || !cloudRegionPattern.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "an exact trail name is required"}
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	account, err := singleDetailAccount(a.profile, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	verified, err := openVerifiedRegionalClient(ctx, a.openGroupRules, groupRuleTarget{profile: a.name, account: account, region: region, op: op.Name, cloud: a.Provider()})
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
		return page, auditReadIssue(op.Name, name, "Volcengine trail could not be read", verified.(volcengineGroupRuleClient).apiError(ctx, err))
	}
	for _, trail := range response.Trails {
		if trail == nil || deref(trail.TrailName) != name {
			continue
		}
		row := newDeepDetailRow(a.Provider(), a.name, name, name, "cloudtrail", "Volcengine::CloudTrail::Trail", "logging", "log_group", region, account)
		switch strings.ToLower(deref(trail.LoggingStatus)) {
		case "enable", "disable":
			setPosture(row, "logging_enabled", strings.EqualFold(deref(trail.LoggingStatus), "enable"))
		}
		setPosture(row, "event_read_write_type", deref(trail.EventRW))
		setPosture(row, "event_sources", volcStringValues(trail.EventSources))
		setPostureBool(row, "all_event_sources", trail.IncludeAllEventSources)
		setPosture(row, "delivery_targets", map[string]string{"tos_bucket": deref(trail.TosBucketName), "tos_region": deref(trail.TosBucketRegion), "tls_project": deref(trail.TlsProjectName), "tls_topic": deref(trail.TlsTopicName), "tls_region": deref(trail.TlsProjectRegion)})
		setPosture(row, "delivery_error_reported", deref(trail.LatestDeliveryError) != "")
		setDetailTime(row, "last_delivery_at", deref(trail.LatestDeliveryTime), "20060102T1504Z", time.RFC3339)
		page.Rows, page.Scanned = []map[string]any{row}, 1
		return page, nil
	}
	return page, deepNotFound(op.Name, "owned trail")
}
