package alibaba

import (
	"context"
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	actiontrail "github.com/aliyun/alibaba-cloud-sdk-go/services/actiontrail"
	"strconv"
	"time"
)

func (a *alibabaAdapter) queryAuditPosture(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AuditPostureCapability(a.Provider()).QueryOperation
	account, region, err := shared.AuditBatchAccount(req, a.profile, op, "actiontrail")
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
		if !shared.CloudRegionPattern.MatchString(name) || trail.HomeRegion != region || trail.TrailArn != "acs:actiontrail:"+region+":"+account+":trail/"+name {
			continue
		}
		row := shared.NewDeepDetailRow(a.Provider(), a.name, trail.TrailArn, name, "actiontrail", "ACS::ActionTrail::Trail", "logging", "log_group", region, account)
		state := shared.AuditBatchEvidence(row)
		page.Rows = append(page.Rows, row)
		shared.SetPosture(row, "organization_trail", trail.IsOrganizationTrail)
		shared.SetPosture(row, "event_read_write_type", trail.EventRW)
		shared.SetPosture(row, "delivery_targets", map[string]string{"oss_bucket": trail.OssBucketName, "sls_project": trail.SlsProjectArn})
		if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
			shared.AuditBatchIssue(&page, state, op, trail.TrailArn, &provider.Error{Code: "query_budget_exceeded", Message: "audit delivery reads reached the request budget"})
			continue
		}
		page.Requests++
		if err := readAlibabaTrailDelivery(ctx, signed, input.Domain, trail, row); err != nil {
			shared.AuditBatchIssue(&page, state, op, trail.TrailArn, err)
			if ctx.Err() != nil {
				break
			}
			continue
		}
		state["delivery_status"] = "collected"
	}
	return page, nil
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
		return shared.InvalidDatabaseResponse(signed.target.Op, "ActionTrail omitted its logging state")
	}
	shared.SetPostureBool(row, "logging_enabled", observed.IsLogging)
	shared.SetPosture(row, "delivery_errors", map[string]bool{"oss": status.LatestDeliveryError != "", "sls": status.LatestDeliveryLogServiceError != ""})
	times := map[string]string{}
	for destination, value := range map[string]string{"oss": status.LatestDeliveryTime, "sls": status.LatestDeliveryLogServiceTime} {
		if when, err := time.Parse(time.RFC3339Nano, value); err == nil {
			times[destination] = when.UTC().Format(time.RFC3339Nano)
		} else if millis, err := strconv.ParseInt(value, 10, 64); err == nil && millis > 0 {
			times[destination] = time.UnixMilli(millis).UTC().Format(time.RFC3339Nano)
		}
	}
	if len(times) > 0 {
		shared.SetPosture(row, "last_delivery_times", times)
	}
	shared.SetPostureBool(row, "oss_delivery_target_available", observed.OssBucketStatus)
	shared.SetPostureBool(row, "sls_delivery_target_available", observed.SlsLogStoreStatus)
	return nil
}
