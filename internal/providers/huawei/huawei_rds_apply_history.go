package huawei

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	rds "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3"
	rdsmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3/model"
	"time"
)

func huaweiChangeTime(value string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05-0700", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, value); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func huaweiTLSApplyStatus(ctx context.Context, client *rds.RdsClient, page *provider.Page, req provider.NativeRequest, id, param string, configured bool) (string, string, error) {
	end := time.Now().UTC().Truncate(time.Second)
	from, to := end.AddDate(0, 0, -7).Format(time.RFC3339), end.Format(time.RFC3339)
	size := int32(100)
	seen := map[time.Time]bool{}
	var newest rdsmodel.ParamGroupHistoryResult
	var newestTime time.Time
	var total *int32
	for offset := int32(0); ; {
		if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
			return "", "", &provider.Error{Code: "query_budget_exceeded", Operation: req.Operation}
		}
		page.Requests++
		response, err := client.ListInstanceParamHistories(&rdsmodel.ListInstanceParamHistoriesRequest{
			InstanceId: id, Offset: &offset, Limit: &size, StartTime: &from, EndTime: &to, ParamName: &param,
		})
		if err != nil {
			return "", "", huaweiScopedReadError(ctx, req.Operation, "TLS parameter history", err)
		}
		if response == nil || response.TotalCount == nil || response.Histories == nil || *response.TotalCount < offset ||
			(total != nil && *total != *response.TotalCount) || len(*response.Histories) > int(*response.TotalCount-offset) {
			return "", "", shared.InvalidDatabaseResponse(req.Operation, "inconsistent TLS parameter history page")
		}
		total = response.TotalCount
		for _, item := range *response.Histories {
			t, ok := huaweiChangeTime(shared.Deref(item.UpdateTime))
			if !ok || shared.Deref(item.ParameterName) != param {
				return "", "", shared.InvalidDatabaseResponse(req.Operation, "invalid or unrelated TLS parameter history")
			}
			t = t.UTC()
			// Timestamps are the only identity on these records. A tie or repeated page cannot establish ordering.
			if seen[t] {
				return "", "", shared.InvalidDatabaseResponse(req.Operation, "ambiguous TLS parameter history timestamps")
			}
			seen[t] = true
			if t.After(newestTime) {
				newest, newestTime = item, t
			}
		}
		offset += int32(len(*response.Histories))
		if offset == *total {
			break
		}
		if len(*response.Histories) == 0 {
			return "", "", shared.InvalidDatabaseResponse(req.Operation, "missing TLS parameter history page")
		}
	}
	value := shared.TlsParameter(shared.Deref(newest.NewValue))
	if value == nil || *value != configured || newest.Applied == nil {
		return "", "", nil
	}
	switch shared.Deref(newest.UpdateResult) {
	case "FAILED":
		if !*newest.Applied {
			return "failed", "", nil
		}
	case "SUCCESS":
		if !*newest.Applied {
			return "pending", "", nil
		}
		applied, ok := huaweiChangeTime(shared.Deref(newest.ApplyTime))
		if ok && !applied.Before(newestTime) {
			return "applied", applied.UTC().Format(time.RFC3339Nano), nil
		}
	}
	return "", "", nil
}

func huaweiHBAApplyStatus(ctx context.Context, client *rds.RdsClient, page *provider.Page, req provider.NativeRequest, id string, current []huaweiHBARecord) (string, error) {
	if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
		return "", &provider.Error{Code: "query_budget_exceeded", Operation: req.Operation}
	}
	type change struct {
		Time, Status string
		After        []huaweiHBARecord `json:"after_confs"`
	}
	type response struct {
		Body           *[]change
		HttpStatusCode int
	}
	def := rds.GenReqDefForListPostgresqlHbaInfoHistory()
	def.Response = new(response)
	page.Requests++
	raw, err := client.HcClient.Sync(&rdsmodel.ListPostgresqlHbaInfoHistoryRequest{InstanceId: id}, def)
	if err != nil {
		return "", huaweiScopedReadError(ctx, req.Operation, "HBA change history", err)
	}
	history := raw.(*response)
	if history.Body == nil {
		return "", shared.InvalidDatabaseResponse(req.Operation, "RDS omitted the HBA change history")
	}
	var latest change
	var latestTime time.Time
	tied := false
	for _, item := range *history.Body {
		t, ok := huaweiChangeTime(item.Time)
		if !ok {
			return "", shared.InvalidDatabaseResponse(req.Operation, "RDS returned an invalid HBA change time")
		}
		if t.After(latestTime) {
			latest, latestTime, tied = item, t, false
		} else if t.Equal(latestTime) {
			tied = true
		}
	}
	if tied || latest.After == nil || !sameHuaweiHBARules(current, latest.After) {
		return "", nil
	}
	switch latest.Status {
	case "success":
		return "applied", nil
	case "setting":
		return "pending", nil
	case "failed":
		return "failed", nil
	}
	return "", nil
}

func sameHuaweiHBARules(current, history []huaweiHBARecord) bool {
	if len(current) != len(history) {
		return false
	}
	rules := make(map[int]huaweiHBARecord, len(current))
	for _, r := range current {
		if r.Priority == nil || *r.Priority < 0 || r.Type == "" || r.Database == "" || r.User == "" || r.Method == "" || r.Address == "" {
			return false
		}
		n := *r.Priority
		if _, exists := rules[n]; exists {
			return false
		}
		r.Priority = nil
		rules[n] = r
	}
	for _, r := range history {
		if r.Priority == nil {
			return false
		}
		n := *r.Priority
		r.Priority = nil
		if match, ok := rules[n]; !ok || r != match {
			return false
		}
		delete(rules, n)
	}
	return true
}
