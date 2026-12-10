package alibaba

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	actiontrail "github.com/aliyun/alibaba-cloud-sdk-go/services/actiontrail"
)

func (a *alibabaAdapter) readTrailAudit(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := shared.RegionalAuditOperation(a.Provider())
	if err := shared.ValidateRegionalAudit(req, op); err != nil {
		return provider.Page{}, err
	}
	if !shared.AuditServiceAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow logging or actiontrail"}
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
	caller, err := shared.OpenVerifiedRegionalClient(ctx, a.openGroupRules, shared.GroupRuleTarget{Profile: a.name, Account: account, Region: region, Op: op.Name, Cloud: a.Provider()})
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
		row := shared.NewDeepDetailRow(a.Provider(), a.name, trail.TrailArn, name, "actiontrail", "ACS::ActionTrail::Trail", "logging", "log_group", region, account)
		page.Rows, page.Scanned = []map[string]any{row}, 1
		shared.SetPosture(row, "trail_region_scope", trail.TrailRegion)
		shared.SetPosture(row, "event_read_write_type", trail.EventRW)
		shared.SetPosture(row, "delivery_targets", map[string]string{"oss_bucket": trail.OssBucketName, "sls_project": trail.SlsProjectArn})
		page.Requests++
		if err := readAlibabaTrailDelivery(ctx, signed, read.Domain, trail, row); err != nil {
			page.Incomplete = shared.AuditReadIssue(op.Name, trail.TrailArn, "ActionTrail status could not be collected", err)
		}
		return page, nil
	}
	return page, shared.DeepNotFound(op.Name, "owned trail")
}
