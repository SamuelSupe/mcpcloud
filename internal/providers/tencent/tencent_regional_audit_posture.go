package tencent

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strconv"
)

type tencentAuditStorage struct {
	StorageType, StorageName, StorageRegion       string
	StoragePrefix, StorageAccountId, StorageAppId string
}

func (a *tencentAdapter) readCloudAuditTrack(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := shared.RegionalAuditOperation(a.Provider())
	if err := shared.ValidateRegionalAudit(req, op); err != nil {
		return provider.Page{}, err
	}
	if !shared.AuditServiceAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow logging or cloudaudit"}
	}
	id, _ := req.Params["track_id"].(string)
	track, err := strconv.ParseInt(id, 10, 64)
	if err != nil || track <= 0 {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "track_id must be a positive decimal identifier"}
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
	creds, err := a.credential()
	if err != nil {
		return page, err
	}
	client := newTencentCommonClient(creds, region, "cloudaudit.tencentcloudapi.com")
	var response struct {
		Name, ActionType, ResourceType string
		Status, TrackForAllMembers     *int
		EventNames                     []string
		Storage                        tencentAuditStorage
	}
	page.Requests++
	if err := verified.(tencentGroupRuleClient).send(ctx, client, "cloudaudit", "2019-03-19", "DescribeAuditTrack", map[string]any{"TrackId": track}, &response); err != nil {
		return page, shared.AuditReadIssue(op.Name, id, "Tencent CloudAudit track could not be read", err)
	}
	if response.Name == "" {
		return page, shared.InvalidDatabaseResponse(op.Name, "Tencent CloudAudit omitted the selected track")
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, response.Name, "cloudaudit", "QCS::CloudAudit::Track", "logging", "log_group", region, account)
	if response.Status != nil && (*response.Status == 0 || *response.Status == 1) {
		shared.SetPosture(row, "logging_enabled", *response.Status == 1)
	}
	if response.TrackForAllMembers != nil && (*response.TrackForAllMembers == 0 || *response.TrackForAllMembers == 1) {
		shared.SetPosture(row, "organization_trail", *response.TrackForAllMembers == 1)
	}
	shared.SetPosture(row, "event_read_write_type", response.ActionType)
	shared.SetPosture(row, "event_product", response.ResourceType)
	shared.SetPosture(row, "event_names", response.EventNames)
	shared.SetPosture(row, "delivery_targets", response.Storage)
	row["attributes"].(map[string]any)["evidence"] = map[string]any{"delivery_status": "not_collected"}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	return page, nil
}
