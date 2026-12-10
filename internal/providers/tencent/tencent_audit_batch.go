package tencent

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strconv"
	"strings"
)

func (a *tencentAdapter) queryAuditPosture(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AuditPostureCapability(a.Provider()).QueryOperation
	account, region, err := shared.AuditBatchAccount(req, a.profile, op, "cloudaudit")
	if err != nil {
		return provider.Page{}, err
	}
	if req.RequestBudget == 1 {
		return provider.Page{}, shared.AuditBatchListError(op, "")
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
	target := shared.GroupRuleTarget{Cloud: a.Provider(), Profile: a.name, Op: op, Account: account, Region: region}
	verified, err := shared.OpenVerifiedRegionalClient(ctx, a.openGroupRules, target)
	if err != nil {
		return page, err
	}
	credentials, err := a.credential()
	if err != nil {
		return page, err
	}
	client := newTencentCommonClient(credentials, region, "cloudaudit.tencentcloudapi.com")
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
		return page, shared.InvalidDatabaseResponse(op, "Tencent CloudAudit returned invalid pagination")
	}
	seen := map[int64]bool{}
	for _, track := range *out.Tracks {
		if track.TrackID <= 0 || track.Name == "" || seen[track.TrackID] {
			return page, shared.InvalidDatabaseResponse(op, "Tencent CloudAudit returned an invalid or duplicate track")
		}
		seen[track.TrackID] = true
		id := strconv.FormatInt(track.TrackID, 10)
		row := shared.NewDeepDetailRow(a.Provider(), a.name, id, track.Name, "cloudaudit", "QCS::CloudAudit::Track", "logging", "log_group", region, account)
		shared.AuditBatchEvidence(row)
		if track.Status != nil && (*track.Status == 0 || *track.Status == 1) {
			shared.SetPosture(row, "logging_enabled", *track.Status == 1)
		}
		if track.TrackForAllMembers != nil && (*track.TrackForAllMembers == 0 || *track.TrackForAllMembers == 1) {
			shared.SetPosture(row, "organization_trail", *track.TrackForAllMembers == 1)
		}
		shared.SetPosture(row, "event_read_write_type", track.ActionType)
		shared.SetPosture(row, "delivery_targets", track.Storage)
		page.Rows = append(page.Rows, row)
	}
	page.Scanned = len(*out.Tracks)
	if number*size < *out.TotalCount {
		page.NextToken = strconv.Itoa(number+1) + ":" + strconv.Itoa(*out.TotalCount)
	}
	return page, nil
}
