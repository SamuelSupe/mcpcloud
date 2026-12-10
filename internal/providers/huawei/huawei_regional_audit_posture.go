package huawei

import (
	"context"
	cts "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/cts/v3"
	ctsmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/cts/v3/model"
	ctsregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/cts/v3/region"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func (a *huaweiAdapter) readCTSTrackers(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := shared.RegionalAuditOperation(a.Provider())
	if err := shared.ValidateRegionalAudit(req, op); err != nil {
		return provider.Page{}, err
	}
	if !shared.AuditServiceAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow logging or cts"}
	}
	project, err := shared.NativeIdentifier(req.Params, "project_id")
	if err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	project, err = shared.ExactDetailScope(a.profile.Scopes.Projects, project, op.Name, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	region, err := shared.ExactDetailRegion(req.Region, a.profile.Regions, op.Name)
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
		return page, shared.InvalidDatabaseResponse(op.Name, "Huawei CTS omitted tracker list")
	}
	for _, tracker := range *response.Trackers {
		id, name := shared.Deref(tracker.Id), shared.Deref(tracker.TrackerName)
		if id == "" || (tracker.ProjectId != nil && *tracker.ProjectId != project) {
			return provider.Page{Requests: 1}, shared.InvalidDatabaseResponse(op.Name, "Huawei CTS tracker was outside the selected project")
		}
		row := shared.NewDeepDetailRow(a.Provider(), a.name, id, name, "cts", "CTS::Tracker", "logging", "log_group", region, project)
		shared.AuditBatchEvidence(row)
		if tracker.Status != nil {
			status := tracker.Status.Value()
			shared.SetPosture(row, "tracker_status", status)
			if status == "enabled" || status == "disabled" {
				shared.SetPosture(row, "logging_enabled", status == "enabled")
			}
		}
		if tracker.TrackerType != nil {
			shared.SetPosture(row, "tracker_type", tracker.TrackerType.Value())
		}
		if tracker.ManagementEventSelector != nil && tracker.ManagementEventSelector.ExcludeService != nil {
			shared.SetPosture(row, "excluded_service_events", *tracker.ManagementEventSelector.ExcludeService)
		}
		targets := map[string]string{}
		if tracker.ObsInfo != nil {
			targets["obs_bucket"] = shared.Deref(tracker.ObsInfo.BucketName)
			if tracker.ObsInfo.FilePrefixName != nil {
				targets["obs_file_prefix"] = *tracker.ObsInfo.FilePrefixName
			}
		}
		if tracker.Lts != nil {
			shared.SetPostureBool(row, "lts_enabled", tracker.Lts.IsLtsEnabled)
			targets["lts_group"], targets["lts_topic"] = shared.Deref(tracker.Lts.LogGroupName), shared.Deref(tracker.Lts.LogTopicName)
		}
		shared.SetPosture(row, "delivery_targets", targets)
		if tracker.Detail != nil {
			shared.SetPosture(row, "delivery_error_reported", *tracker.Detail != "")
		}
		shared.SetPostureBool(row, "organization_trail", tracker.IsOrganizationTracker)
		page.Rows = append(page.Rows, row)
	}
	page.Scanned = len(page.Rows)
	return page, nil
}
