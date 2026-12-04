package providers

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	actiontrail "github.com/aliyun/alibaba-cloud-sdk-go/services/actiontrail"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	tencent "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tcprofile "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/profile"
	volctrail "github.com/volcengine/volcengine-go-sdk/service/cloudtrail"
	volc "github.com/volcengine/volcengine-go-sdk/volcengine"

	"mcpcloud/internal/config"
	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

func configuredAuditPostureCapability(cloud model.Provider, profile config.Profile) provider.Capability {
	capability := provider.AuditPostureCapability(cloud)
	hasScope := len(profile.Scopes.Accounts) > 0
	_, operation, _ := strings.Cut(capability.QueryOperation, ".")
	service, _, _ := strings.Cut(operation, ".")
	switch cloud {
	case model.ProviderGCP:
		hasScope = len(profile.Scopes.Projects) > 0 || len(profile.Scopes.Organizations) > 0 || gcpScopePattern.MatchString(profile.Options["asset_scope"])
		service = "cloudresourcemanager"
	case model.ProviderAzure:
		hasScope = len(profile.Scopes.Subscriptions) > 0
	case model.ProviderHuawei:
		hasScope = len(profile.Scopes.Projects) > 0
	}
	if !hasScope || !auditServiceAllowed(profile, service) {
		capability.Status = "not_configured"
		capability.Notes = "requires an explicit scope and a profile permitting logging or the audit service"
	}
	return capability
}

func auditServiceAllowed(profile config.Profile, service string) bool {
	return len(profile.Services) == 0 || stringIn(profile.Services, "*") || stringIn(profile.Services, "logging") || stringIn(profile.Services, service)
}

func auditBatchScope(req provider.QueryRequest, profile config.Profile, op, service string) (string, error) {
	if !auditServiceAllowed(profile, service) {
		return "", &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "profile services must allow logging or the audit service"}
	}
	if len(req.Accounts) != 1 || req.Accounts[0] == "" {
		return "", &provider.Error{Code: "invalid_scope", Operation: op, Message: "audit posture requires one explicit scope per target"}
	}
	return req.Accounts[0], nil
}

func auditBatchAccount(req provider.QueryRequest, profile config.Profile, query, service string) (account, region string, err error) {
	account, err = auditBatchScope(req, profile, query, service)
	if err != nil {
		return "", "", err
	}
	if len(profile.Scopes.Accounts) == 0 {
		return "", "", &provider.Error{Code: "scope_not_allowed", Operation: query, Message: "audit posture requires a configured account allowlist"}
	}
	if _, err := restrictValues(profile.Scopes.Accounts, []string{account}, query, "account"); err != nil {
		return "", "", err
	}
	region, err = exactDetailRegion(req.Region, profile.Regions, query)
	return account, region, err
}

func auditBatchEvidence(row map[string]any) map[string]any {
	state := map[string]any{"delivery_status": "not_collected", "inherited_configuration": "not_collected"}
	row["attributes"].(map[string]any)["evidence"] = state
	return state
}

func auditBatchIssue(page *provider.Page, state map[string]any, op, id string, err error) {
	issue := auditReadIssue(op, id, "audit delivery observation could not be collected", err)
	state["delivery_status"] = storageEvidenceState(issue)
	if page.Incomplete == nil {
		page.Incomplete = issue
	}
}

func (a *awsAdapter) queryAuditPosture(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AuditPostureCapability(a.Provider()).QueryOperation
	account, region, err := auditBatchAccount(req, a.profile, op, "cloudtrail")
	if err != nil {
		return provider.Page{}, err
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "CloudTrail DescribeTrails returns one response"}
	}
	if req.RequestBudget == 1 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op, Message: "audit inventory requires account verification and a product read"}
	}
	cfg, err := a.sdkConfig(ctx, region, op)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	if err := verifyAWSCallerAccount(ctx, cfg, account, op); err != nil {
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
			!cloudRegionPattern.MatchString(home) || identity.Region != home || identity.Resource != "trail/"+name || name == "" {
			continue
		}
		organizationShadow := identity.AccountID != account && awsbase.ToBool(trail.IsOrganizationTrail)
		if !organizationShadow && (identity.AccountID != account || home != region) {
			continue
		}
		row := newDeepDetailRow(a.Provider(), a.name, id, name, "cloudtrail", "AWS::CloudTrail::Trail", "logging", "log_group", region, account)
		state := auditBatchEvidence(row)
		page.Rows = append(page.Rows, row)
		setPostureBool(row, "multi_region", trail.IsMultiRegionTrail)
		setPostureBool(row, "organization_trail", trail.IsOrganizationTrail)
		setPosture(row, "delivery_targets", map[string]string{"s3_bucket": awsbase.ToString(trail.S3BucketName), "cloudwatch_logs_group": awsbase.ToString(trail.CloudWatchLogsLogGroupArn)})
		if organizationShadow {
			state["inherited_configuration"] = "collected"
			setPosture(row, "home_region", home)
			setPosture(row, "configuration_visibility", "organization_shadow")
			continue
		}
		if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
			auditBatchIssue(&page, state, op, id, &provider.Error{Code: "query_budget_exceeded", Message: "audit delivery reads reached the request budget"})
			continue
		}
		page.Requests++
		status, err := client.GetTrailStatus(ctx, &cloudtrail.GetTrailStatusInput{Name: &id})
		if err != nil {
			auditBatchIssue(&page, state, op, id, awsReadError(ctx, op, "CloudTrail delivery status", err))
			if ctx.Err() != nil {
				break
			}
			continue
		}
		setPostureBool(row, "logging_enabled", status.IsLogging)
		if status.LatestDeliveryTime != nil {
			setPosture(row, "last_delivery_at", status.LatestDeliveryTime.UTC().Format(time.RFC3339Nano))
		}
		setPosture(row, "delivery_errors", map[string]bool{"s3": awsbase.ToString(status.LatestDeliveryError) != "", "cloudwatch": awsbase.ToString(status.LatestCloudWatchLogsDeliveryError) != ""})
		state["delivery_status"] = "collected"
	}
	return page, nil
}

func (a *gcpAdapter) queryAuditPosture(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AuditPostureCapability(a.Provider()).QueryOperation
	scope, err := auditBatchScope(req, a.profile, op, "cloudresourcemanager")
	if err != nil {
		return provider.Page{}, err
	}
	kind, id, _ := strings.Cut(scope, "/")
	args := provider.NativeRequest{PageToken: req.PageToken, RequestBudget: req.RequestBudget}
	if kind == "projects" {
		args.Operation, args.Params = gcpAuditOperation, map[string]any{"project_id": id}
	} else {
		args.Operation, args.Params = gcpAuditParentOperation, map[string]any{"scope": scope}
	}
	return a.readProjectAuditConfig(ctx, args)
}

func (a *azureAdapter) queryAuditPosture(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AuditPostureCapability(a.Provider()).QueryOperation
	sub, err := auditBatchScope(req, a.profile, op, "monitor")
	if err != nil {
		return provider.Page{}, err
	}
	return a.readDiagnosticSettings(ctx, provider.NativeRequest{Operation: azureAuditOperation, Params: map[string]any{"resource_id": "/subscriptions/" + sub}, PageToken: req.PageToken, RequestBudget: req.RequestBudget})
}

func (a *huaweiAdapter) queryAuditPosture(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AuditPostureCapability(a.Provider()).QueryOperation
	project, err := auditBatchScope(req, a.profile, op, "cts")
	if err != nil {
		return provider.Page{}, err
	}
	return a.readCTSTrackers(ctx, provider.NativeRequest{Operation: huaweiAuditOperation, Region: req.Region, Params: map[string]any{"project_id": project}, PageToken: req.PageToken, RequestBudget: req.RequestBudget})
}

func (a *alibabaAdapter) queryAuditPosture(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AuditPostureCapability(a.Provider()).QueryOperation
	account, region, err := auditBatchAccount(req, a.profile, op, "actiontrail")
	if err != nil {
		return provider.Page{}, err
	}
	if req.PageToken != "" || req.RequestBudget == 1 {
		return provider.Page{}, auditBatchListError(op, req.PageToken)
	}
	page := provider.Page{Requests: 1}
	target := groupRuleTarget{cloud: a.Provider(), profile: a.name, op: op, account: account, region: region}
	verified, err := openVerifiedRegionalClient(ctx, a.openGroupRules, target)
	if err != nil {
		return page, err
	}
	signed := verified.(alibabaGroupRuleClient)
	input := actiontrail.CreateDescribeTrailsRequest()
	input.Scheme, input.Domain = "https", "actiontrail."+region+".aliyuncs.com"
	input.IncludeOrganizationTrail, input.IncludeShadowTrails = requests.NewBoolean(true), requests.NewBoolean(false)
	setAlibabaTimeout(ctx, input.RpcRequest)
	out := actiontrail.CreateDescribeTrailsResponse()
	page.Requests++
	if err := signed.client.DoAction(input, out); err != nil {
		return page, signed.apiError(ctx, err)
	}
	page.Scanned = len(out.TrailList)
	for _, trail := range out.TrailList {
		name := trail.Name
		if !cloudRegionPattern.MatchString(name) || trail.HomeRegion != region || trail.TrailArn != "acs:actiontrail:"+region+":"+account+":trail/"+name {
			continue
		}
		row := newDeepDetailRow(a.Provider(), a.name, trail.TrailArn, name, "actiontrail", "ACS::ActionTrail::Trail", "logging", "log_group", region, account)
		state := auditBatchEvidence(row)
		page.Rows = append(page.Rows, row)
		setPosture(row, "organization_trail", trail.IsOrganizationTrail)
		setPosture(row, "event_read_write_type", trail.EventRW)
		setPosture(row, "delivery_targets", map[string]string{"oss_bucket": trail.OssBucketName, "sls_project": trail.SlsProjectArn})
		if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
			auditBatchIssue(&page, state, op, trail.TrailArn, &provider.Error{Code: "query_budget_exceeded", Message: "audit delivery reads reached the request budget"})
			continue
		}
		page.Requests++
		if err := readAlibabaTrailDelivery(ctx, signed, input.Domain, trail, row); err != nil {
			auditBatchIssue(&page, state, op, trail.TrailArn, err)
			if ctx.Err() != nil {
				break
			}
			continue
		}
		state["delivery_status"] = "collected"
	}
	return page, nil
}

func (a *tencentAdapter) queryAuditPosture(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AuditPostureCapability(a.Provider()).QueryOperation
	account, region, err := auditBatchAccount(req, a.profile, op, "cloudaudit")
	if err != nil {
		return provider.Page{}, err
	}
	if req.RequestBudget == 1 {
		return provider.Page{}, auditBatchListError(op, "")
	}
	number := 1
	expectedCount := -1
	const size = 10
	if req.PageToken != "" {
		pageNumber, total, ok := strings.Cut(req.PageToken, ":")
		number, err = strconv.Atoi(pageNumber)
		count, countErr := strconv.Atoi(total)
		if !ok || err != nil || countErr != nil || number < 2 || number > 100000 || count <= (number-1)*size {
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "invalid CloudAudit page number"}
		}
		expectedCount = count
	}
	page := provider.Page{Requests: 1}
	target := groupRuleTarget{cloud: a.Provider(), profile: a.name, op: op, account: account, region: region}
	verified, err := openVerifiedRegionalClient(ctx, a.openGroupRules, target)
	if err != nil {
		return page, err
	}
	credentials, err := a.credential()
	if err != nil {
		return page, err
	}
	settings := tcprofile.NewClientProfile()
	settings.HttpProfile.Endpoint = "cloudaudit.tencentcloudapi.com"
	settings.NetworkFailureMaxRetries, settings.RateLimitExceededMaxRetries = 0, 0
	client := tencent.NewCommonClient(credentials, region, settings)
	var out struct {
		TotalCount *int
		Tracks     *[]struct {
			TrackID                    int64 `json:"TrackId"`
			Name, ActionType           string
			Status, TrackForAllMembers *int
			Storage                    struct{ StorageType, StorageName, StorageRegion string }
		}
	}
	page.Requests++
	if err := verified.(tencentGroupRuleClient).send(ctx, client, "cloudaudit", "2019-03-19", "DescribeAuditTracks", map[string]any{"PageNumber": number, "PageSize": size}, &out); err != nil {
		return page, err
	}
	if out.TotalCount == nil || out.Tracks == nil || *out.TotalCount < 0 || (expectedCount >= 0 && *out.TotalCount != expectedCount) ||
		len(*out.Tracks) != min(size, *out.TotalCount-(number-1)*size) {
		return page, invalidDatabaseResponse(op, "Tencent CloudAudit returned invalid pagination")
	}
	seen := map[int64]bool{}
	for _, track := range *out.Tracks {
		if track.TrackID <= 0 || track.Name == "" || seen[track.TrackID] {
			return page, invalidDatabaseResponse(op, "Tencent CloudAudit returned an invalid or duplicate track")
		}
		seen[track.TrackID] = true
		id := strconv.FormatInt(track.TrackID, 10)
		row := newDeepDetailRow(a.Provider(), a.name, id, track.Name, "cloudaudit", "QCS::CloudAudit::Track", "logging", "log_group", region, account)
		auditBatchEvidence(row)
		if track.Status != nil && (*track.Status == 0 || *track.Status == 1) {
			setPosture(row, "logging_enabled", *track.Status == 1)
		}
		if track.TrackForAllMembers != nil && (*track.TrackForAllMembers == 0 || *track.TrackForAllMembers == 1) {
			setPosture(row, "organization_trail", *track.TrackForAllMembers == 1)
		}
		setPosture(row, "event_read_write_type", track.ActionType)
		setPosture(row, "delivery_targets", track.Storage)
		page.Rows = append(page.Rows, row)
	}
	page.Scanned = len(*out.Tracks)
	if number*size < *out.TotalCount {
		page.NextToken = strconv.Itoa(number+1) + ":" + strconv.Itoa(*out.TotalCount)
	}
	return page, nil
}

func (a *volcengineAdapter) queryAuditPosture(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AuditPostureCapability(a.Provider()).QueryOperation
	account, region, err := auditBatchAccount(req, a.profile, op, "cloudtrail")
	if err != nil {
		return provider.Page{}, err
	}
	if req.PageToken != "" || req.RequestBudget == 1 {
		return provider.Page{}, auditBatchListError(op, req.PageToken)
	}
	page := provider.Page{Requests: 1}
	target := groupRuleTarget{cloud: a.Provider(), profile: a.name, op: op, account: account, region: region}
	verified, err := openVerifiedRegionalClient(ctx, a.openGroupRules, target)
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
		if item == nil || !cloudRegionPattern.MatchString(deref(item.TrailName)) {
			continue
		}
		name := deref(item.TrailName)
		row := newDeepDetailRow(a.Provider(), a.name, name, name, "cloudtrail", "Volcengine::CloudTrail::Trail", "logging", "log_group", region, account)
		state := auditBatchEvidence(row)
		page.Rows = append(page.Rows, row)
		switch strings.ToLower(deref(item.LoggingStatus)) {
		case "enable", "disable":
			setPosture(row, "logging_enabled", strings.EqualFold(deref(item.LoggingStatus), "enable"))
		}
		setPosture(row, "event_read_write_type", deref(item.EventRW))
		setPosture(row, "delivery_targets", map[string]string{"tos_bucket": deref(item.TosBucketName), "tls_topic": deref(item.TlsTopicName)})
		if item.LatestDeliveryError != nil {
			setPosture(row, "delivery_error_reported", *item.LatestDeliveryError != "")
			state["delivery_status"] = "collected"
		}
		setDetailTime(row, "last_delivery_at", deref(item.LatestDeliveryTime), "20060102T1504Z", time.RFC3339)
	}
	return page, nil
}

func auditBatchListError(op, cursor string) *provider.Error {
	if cursor != "" {
		return &provider.Error{Code: "invalid_cursor", Operation: op, Message: "this audit list returns one provider response"}
	}
	return &provider.Error{Code: "query_budget_exceeded", Operation: op, Message: "audit inventory requires account verification and a product read"}
}

func readAlibabaTrailDelivery(ctx context.Context, signed alibabaGroupRuleClient, domain string, trail actiontrail.Trail, row map[string]any) error {
	statusRead := actiontrail.CreateGetTrailStatusRequest()
	statusRead.Scheme, statusRead.Domain, statusRead.Name = "https", domain, trail.Name
	statusRead.IsOrganizationTrail = requests.NewBoolean(trail.IsOrganizationTrail)
	setAlibabaTimeout(ctx, statusRead.RpcRequest)
	status := actiontrail.CreateGetTrailStatusResponse()
	if err := signed.client.DoAction(statusRead, status); err != nil {
		return signed.apiError(ctx, err)
	}
	var observed struct {
		IsLogging, OssBucketStatus, SlsLogStoreStatus *bool
	}
	if json.Unmarshal(status.GetHttpContentBytes(), &observed) != nil || observed.IsLogging == nil {
		return invalidDatabaseResponse(signed.target.op, "ActionTrail omitted its logging state")
	}
	setPostureBool(row, "logging_enabled", observed.IsLogging)
	setPosture(row, "delivery_errors", map[string]bool{"oss": status.LatestDeliveryError != "", "sls": status.LatestDeliveryLogServiceError != ""})
	times := map[string]string{}
	for destination, value := range map[string]string{"oss": status.LatestDeliveryTime, "sls": status.LatestDeliveryLogServiceTime} {
		if when, err := time.Parse(time.RFC3339Nano, value); err == nil {
			times[destination] = when.UTC().Format(time.RFC3339Nano)
		} else if millis, err := strconv.ParseInt(value, 10, 64); err == nil && millis > 0 {
			times[destination] = time.UnixMilli(millis).UTC().Format(time.RFC3339Nano)
		}
	}
	if len(times) > 0 {
		setPosture(row, "last_delivery_times", times)
	}
	setPostureBool(row, "oss_delivery_target_available", observed.OssBucketStatus)
	setPostureBool(row, "sls_delivery_target_available", observed.SlsLogStoreStatus)
	return nil
}
