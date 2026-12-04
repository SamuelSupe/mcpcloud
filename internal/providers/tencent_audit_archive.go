package providers

import (
	"context"
	"regexp"
	"strings"
	"time"

	cos "github.com/tencentyun/cos-go-sdk-v5"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

const tencentAuditArchiveOperation = "tencent.cloudaudit.get_cos_archive_evidence"

var tencentAuditArchivePrefix = regexp.MustCompile(`^[a-zA-Z0-9]{3,40}$`)
var tencentAuditArchiveAppID = regexp.MustCompile(`^[0-9]{5,20}$`)

func tencentAuditArchiveSpec() provider.Operation {
	params := detailParameters("track_id", "utc_day")
	params["bucket"] = map[string]any{"type": "string", "description": "Exact bucket name with APPID when the track omits StorageAppId"}
	op := operation(tencentAuditArchiveOperation, model.ProviderTencent, "cloudaudit", "Observe CloudAudit archive objects in the configured owned COS bucket for a UTC day", params)
	op.CollectsProviderPages = true
	op.RequestsPerRead = 2
	return operationEvidence(op, "sts:GetCallerIdentity cloudaudit:DescribeAuditTrack cos:GetBucketACL cos:GetBucketLocation cos:GetBucket",
		"attributes.posture.delivery_targets attributes.posture.archive_utc_day attributes.posture.archive_observation attributes.posture.archive_objects_observed attributes.posture.latest_archive_object_modified_at attributes.evidence.delivery_status")
}

func (a *tencentAdapter) readCloudAuditArchive(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := tencentAuditArchiveSpec()
	if err := validateRegionalAudit(req, op); err != nil {
		return provider.Page{}, err
	}
	if !auditServiceAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile must allow logging or CloudAudit"}
	}
	account, err := storageBucketAccount(a.profile, "cos", op.Name, nil)
	if err != nil {
		return provider.Page{}, err
	}
	day, err := auditArchiveDay(req, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	id, _ := nativeLiteral(req.Params, "track_id")
	page, err := a.readCloudAuditTrack(ctx, provider.NativeRequest{Operation: tencentAuditOperation, Region: req.Region, Params: map[string]any{"track_id": id}})
	if err != nil {
		return page, err
	}
	row := page.Rows[0]
	state := auditBatchEvidence(row)
	posture := row["attributes"].(map[string]any)["posture"].(map[string]any)
	storage := posture["delivery_targets"].(tencentAuditStorage)
	setPosture(row, "archive_utc_day", day.Format(time.DateOnly))
	fail := func(err error) (provider.Page, error) {
		auditBatchIssue(&page, state, op.Name, id, err)
		return page, nil
	}
	if storage.StorageType == "" {
		return fail(invalidDatabaseResponse(op.Name, "CloudAudit did not report a destination type"))
	}
	if storage.StorageType != "cos" {
		state["delivery_status"] = "not_applicable"
		return page, nil
	}
	if storage.StorageAccountId != "" && storage.StorageAccountId != account {
		return fail(&provider.Error{Code: "scope_not_allowed"})
	}
	bucketName, _ := nativeLiteral(req.Params, "bucket")
	if storage.StorageAppId != "" {
		expected := storage.StorageName + "-" + storage.StorageAppId
		if !tencentAuditArchiveAppID.MatchString(storage.StorageAppId) || bucketName != "" && bucketName != expected {
			return fail(&provider.Error{Code: "scope_not_allowed", Message: "COS application ID does not match the selected track"})
		}
		bucketName = expected
	}
	base, found := strings.CutPrefix(bucketName, storage.StorageName+"-")
	if !found || !tencentAuditArchiveAppID.MatchString(base) || !tencentAuditArchivePrefix.MatchString(storage.StoragePrefix) {
		return fail(&provider.Error{Code: "capability_unavailable", Message: "CloudAudit needs an exact COS bucket name with APPID and a configured archive prefix"})
	}
	if req.RequestBudget > 0 && req.RequestBudget-page.Requests < 3 {
		return fail(&provider.Error{Code: "query_budget_exceeded"})
	}
	region := storage.StorageRegion
	if !tencentCOSRegionPattern.MatchString(region) {
		return fail(invalidDatabaseResponse(op.Name, "CloudAudit did not report an exact COS destination region"))
	}
	bucket, preflight, err := a.openCOSOwnedACLRead(ctx, provider.NativeRequest{
		Operation: op.Name, Region: region, Params: map[string]any{"bucket": bucketName},
	}, op)
	page.Requests += preflight.Requests
	if err != nil {
		return fail(err)
	}
	prefixes := auditArchiveDatePrefixes(storage.StoragePrefix+"/", day, "/")
	prefixes = append(prefixes, auditArchiveDatePrefixes("cloudaudit/"+storage.StoragePrefix+"/", day, "/")...)
	if err := collectAuditArchive(ctx, req, &page, row, prefixes, func(prefix, marker string, archive auditArchiveObservation) (string, error) {
		return listTencentAuditArchive(ctx, bucket, prefix, marker, op.Name, archive)
	}); err != nil {
		return fail(err)
	}
	state["delivery_status"] = "collected"
	return page, nil
}

func listTencentAuditArchive(ctx context.Context, bucket cosOwnedACLRead, prefix, marker, op string, archive auditArchiveObservation) (string, error) {
	list, _, err := bucket.client.Bucket.Get(ctx, &cos.BucketGetOptions{Prefix: prefix, Marker: marker, MaxKeys: 100})
	if err != nil {
		return "", cosStorageError(ctx, op, err)
	}
	if list == nil || list.Name != bucket.name || list.Prefix != prefix || len(list.Contents) > 100 {
		return "", invalidDatabaseResponse(op, "COS returned invalid CloudAudit archive metadata")
	}
	last := marker
	for _, object := range list.Contents {
		if !strings.HasPrefix(object.Key, prefix) || object.Key <= last {
			return "", invalidDatabaseResponse(op, "COS returned an out-of-scope or unordered CloudAudit archive object")
		}
		last = object.Key
		if !strings.HasSuffix(object.Key, ".json") && !strings.HasSuffix(object.Key, ".json.gz") && !strings.HasSuffix(object.Key, ".gz") {
			continue
		}
		modified, err := time.Parse(time.RFC3339Nano, object.LastModified)
		if err != nil || object.Size < 0 {
			return "", invalidDatabaseResponse(op, "COS omitted CloudAudit archive object properties")
		}
		if object.Size > 0 {
			archive.add(object.Key, modified)
		}
	}
	if !list.IsTruncated {
		return "", nil
	}
	if list.NextMarker <= marker || list.NextMarker != last || !strings.HasPrefix(list.NextMarker, prefix) {
		return "", invalidDatabaseResponse(op, "COS returned an invalid CloudAudit archive continuation")
	}
	return list.NextMarker, nil
}
