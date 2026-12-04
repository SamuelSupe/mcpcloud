package providers

import (
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

const huaweiCTSArchiveOperation = "huawei.cts.get_obs_archive_evidence"

var huaweiCTSFilePrefix = regexp.MustCompile(`^[a-zA-Z0-9_.-]{0,64}$`)
var huaweiCTSTraceFile = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}Z_[a-zA-Z0-9]+\.json(?:\.gz)?$`)

func huaweiCTSArchiveSpec() provider.Operation {
	op := operation(huaweiCTSArchiveOperation, model.ProviderHuawei, "cts", "Observe CTS trace archives from the configured owned OBS bucket for a UTC day", detailParameters("project_id", "tracker_id", "utc_day"))
	op.CollectsProviderPages = true
	return operationEvidence(op, "cts:tracker:list obs:bucket:ListAllMyBuckets obs:bucket:ListBucket",
		"attributes.posture.delivery_targets attributes.posture.archive_utc_day attributes.posture.archive_observation attributes.posture.archive_objects_observed attributes.posture.latest_archive_object_modified_at attributes.evidence.delivery_status")
}

func (a *huaweiAdapter) readCTSArchive(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := huaweiCTSArchiveSpec()
	if err := validateRegionalAudit(req, op); err != nil {
		return provider.Page{}, err
	}
	if !auditServiceAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile must allow logging or CTS"}
	}
	account, err := storageBucketAccount(a.profile, "obs", op.Name, nil)
	if err != nil {
		return provider.Page{}, err
	}
	day, err := auditArchiveDay(req, op.Name)
	if err != nil {
		return provider.Page{}, err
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
	setPosture(row, "archive_utc_day", day.Format(time.DateOnly))
	fail := func(err error) (provider.Page, error) {
		auditBatchIssue(&page, state, op.Name, id, err)
		return page, nil
	}
	name, _ := row["name"].(string)
	region, _ := row["region"].(string)
	bucketName, filePrefix := targets["obs_bucket"], targets["obs_file_prefix"]
	if bucketName == "" {
		state["delivery_status"] = "not_configured"
		return page, nil
	}
	if posture["organization_trail"] == true {
		return fail(&provider.Error{Code: "capability_unavailable", Message: "CTS organization archives require member-specific attribution"})
	}
	if req.RequestBudget > 0 && req.RequestBudget-page.Requests < 2 {
		return fail(&provider.Error{Code: "query_budget_exceeded"})
	}
	if !obsBucketName.MatchString(bucketName) || strings.Contains(bucketName, ".") ||
		!cloudRegionPattern.MatchString(name) || !storageEndpointRegion.MatchString(region) || !huaweiCTSFilePrefix.MatchString(filePrefix) {
		return fail(invalidDatabaseResponse(op.Name, "CTS returned unsupported OBS archive identifiers"))
	}
	page.Requests++
	buckets, err := a.ownedOBSBuckets(ctx, account, op.Name)
	if err != nil {
		return fail(err)
	}
	bucket, err := ownedStorageBucket(buckets, a.profile.Regions, bucketName, "", op.Name)
	if err != nil {
		return fail(err)
	}
	if !storageEndpointRegion.MatchString(bucket.Region) {
		return fail(invalidDatabaseResponse(op.Name, "OBS did not confirm the archive bucket region"))
	}
	prefixes := auditArchiveDatePrefixes("CloudTraces/"+region+"/", day, "/"+name+"/")
	stem := "CloudTrace_" + region
	if filePrefix != "" {
		stem = filePrefix + "_" + stem
	}
	if err := collectAuditArchive(ctx, req, &page, row, prefixes, func(prefix, marker string, archive auditArchiveObservation) (string, error) {
		return a.listCTSArchive(ctx, bucket, prefix, stem, project, marker, op.Name, archive)
	}); err != nil {
		return fail(err)
	}
	state["delivery_status"] = "collected"
	return page, nil
}

func (a *huaweiAdapter) listCTSArchive(ctx context.Context, bucket storageBucket, prefix, stem, project, marker, op string, archive auditArchiveObservation) (string, error) {
	req, err := a.newHuaweiOBSRequest(ctx, op, bucket.Name, bucket.Region, "", "", "")
	if err != nil {
		return "", err
	}
	query := url.Values{"prefix": {prefix}, "max-keys": {"100"}}
	if marker != "" {
		query.Set("marker", marker)
	}
	// OBS signs recognized subresources. Object-list filters are ordinary query parameters.
	req.URL.RawQuery = query.Encode()
	resp, err := huaweiOBSHTTPClient(ctx).Do(req)
	if err != nil {
		return "", huaweiDeepError(op, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", storageHTTPError(op, "OBS trace archive listing failed", resp.StatusCode)
	}
	var list struct {
		XMLName     xml.Name `xml:"ListBucketResult"`
		Name        string
		Prefix      string
		IsTruncated *bool
		NextMarker  string
		Contents    []struct {
			Key, LastModified string
			Size              *int64
		}
	}
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&list); err != nil ||
		list.Name != bucket.Name || list.Prefix != prefix || list.IsTruncated == nil || len(list.Contents) > 100 {
		return "", invalidDatabaseResponse(op, "OBS returned invalid CTS archive metadata")
	}
	last := marker
	for _, object := range list.Contents {
		if !strings.HasPrefix(object.Key, prefix) || object.Key <= last {
			return "", invalidDatabaseResponse(op, "OBS returned an out-of-scope or unordered CTS archive object")
		}
		last = object.Key
		file := path.Base(object.Key)
		suffix, matched := strings.CutPrefix(file, stem+"_"+project+"_")
		if !matched {
			suffix, matched = strings.CutPrefix(file, stem+"-"+project+"_")
		}
		if !matched {
			suffix, matched = strings.CutPrefix(file, stem+"_")
		}
		if !matched || !huaweiCTSTraceFile.MatchString(suffix) {
			continue
		}
		modified, err := time.Parse(time.RFC3339Nano, object.LastModified)
		if err != nil || object.Size == nil || *object.Size < 0 {
			return "", invalidDatabaseResponse(op, "OBS omitted CTS archive object properties")
		}
		if *object.Size > 0 {
			archive.add(object.Key, modified)
		}
	}
	if !*list.IsTruncated {
		return "", nil
	}
	next := list.NextMarker
	if next == "" {
		next = last
	}
	if next <= marker || next != last || !strings.HasPrefix(next, prefix) {
		return "", invalidDatabaseResponse(op, "OBS returned an invalid CTS archive continuation")
	}
	return next, nil
}

func (a *huaweiAdapter) readNamedCTSTracker(ctx context.Context, req provider.NativeRequest, project, id string) (provider.Page, error) {
	if !cloudRegionPattern.MatchString(project) || !cloudRegionPattern.MatchString(id) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: req.Operation, Message: "project_id and tracker_id must be exact CTS identifiers"}
	}
	configured, err := a.readCTSTrackers(ctx, provider.NativeRequest{Operation: huaweiAuditOperation, Region: req.Region, Params: map[string]any{"project_id": project}})
	page := provider.Page{Requests: configured.Requests}
	if err != nil {
		return page, err
	}
	var row map[string]any
	for _, candidate := range configured.Rows {
		if candidate["id"] == id {
			if row != nil {
				return page, invalidDatabaseResponse(req.Operation, "CTS returned a duplicate tracker ID")
			}
			row = candidate
		}
	}
	if row == nil {
		return page, deepNotFound(req.Operation, "CTS tracker")
	}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	return page, nil
}
