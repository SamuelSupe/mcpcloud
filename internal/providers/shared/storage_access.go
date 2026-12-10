package shared

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"regexp"
	"strings"
)

var StorageBucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)

var StorageEndpointRegion = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$`)

type StorageBucket struct{ Name, Region string }

type StorageBucketWalk struct {
	Token   string
	Buckets []StorageBucket
}

func ScanBucketEvidence(ctx context.Context, req provider.QueryRequest, op string, detailCalls int,
	list func(string) ([]StorageBucket, string, error), read func(StorageBucket) (provider.Page, error),
) (provider.Page, error) {
	var walk StorageBucketWalk
	if req.PageToken != "" && json.Unmarshal([]byte(req.PageToken), &walk) != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "invalid storage inventory cursor"}
	}
	var page provider.Page
	if len(walk.Buckets) == 0 {
		buckets, next, err := list(walk.Token)
		page.Requests = 1
		if err != nil {
			return page, err
		}
		if next != "" && next == walk.Token {
			return page, &provider.Error{Code: "invalid_provider_response", Operation: op, Message: "provider repeated the bucket inventory continuation"}
		}
		walk.Buckets, walk.Token = buckets, next
	} else {
		bucket := walk.Buckets[0]
		walk.Buckets = walk.Buckets[1:]
		if req.RequestBudget > 0 && req.RequestBudget < detailCalls {
			return page, &provider.Error{Code: "query_budget_exceeded", Operation: op, ResourceID: bucket.Name, Message: "remaining request budget cannot collect the bucket evidence"}
		}
		var err error
		page, err = read(bucket)
		if err != nil {
			page.Incomplete = StorageAccessIssue(op, bucket.Name, "could not inspect the listed bucket", err)
		}
		page.Scanned = 1
	}
	if ctx.Err() != nil {
		return page, ctx.Err()
	}
	if walk.Token != "" || len(walk.Buckets) > 0 {
		raw, err := json.Marshal(walk)
		page.NextToken = string(raw)
		return page, err
	}
	return page, nil
}

func BucketEvidenceRow(cloud model.Provider, profile, account, service, nativeType string, bucket StorageBucket) (map[string]any, map[string]any) {
	row := NewDeepDetailRow(cloud, profile, bucket.Name, bucket.Name, service, nativeType, "storage", "bucket", bucket.Region, account)
	attrs := row["attributes"].(map[string]any)
	attrs["access_surface"] = service + "_bucket"
	attrs["evidence"] = map[string]any{"acl": "unavailable", "policy": "unavailable", "object_acl": "not_collected"}
	return row, attrs
}

func RecordBucketEvidenceFailure(page *provider.Page, attrs map[string]any, field, op, id, message string, err error) {
	attrs["evidence"].(map[string]any)[field] = StorageEvidenceState(err)
	if page.Incomplete == nil {
		page.Incomplete = StorageAccessIssue(op, id, message, err)
	}
}

func StorageBucketParams(req provider.NativeRequest, key string, namePattern *regexp.Regexp, minRequests int) (string, error) {
	name, err := NativeString(req.Params, key)
	if err != nil || len(req.Params) != 1 || len(name) > 63 || !namePattern.MatchString(name) {
		return "", &provider.Error{Code: "invalid_parameter", Operation: req.Operation, Message: key + " must identify one storage bucket by name"}
	}
	if req.PageToken != "" {
		return "", &provider.Error{Code: "cursor_not_supported", Operation: req.Operation, Message: "bucket access returns one resource"}
	}
	if req.RequestBudget > 0 && req.RequestBudget < minRequests {
		return "", &provider.Error{Code: "query_budget_exceeded", Operation: req.Operation, Message: fmt.Sprintf("bucket verification requires %d provider requests", minRequests)}
	}
	return name, nil
}

func StorageBucketAccount(profile config.Profile, service, op string, requested []string) (string, error) {
	if !StorageAccessAllowed(profile, service) {
		return "", &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "profile services must allow storage or " + service}
	}
	if _, err := RestrictValues(profile.Scopes.Accounts, requested, op, "account"); err != nil {
		return "", err
	}
	return SingleDetailAccount(profile, op)
}

func OwnedStorageBucket(buckets []StorageBucket, regions []string, name, requested, op string) (StorageBucket, error) {
	for _, item := range buckets {
		if item.Name == name && StorageRegionAllowed(item.Region, regions) && (requested == "" || requested == "*" || item.Region == requested) {
			return item, nil
		}
	}
	return StorageBucket{}, &provider.Error{Code: "scope_not_allowed", Operation: op, ResourceID: name, Message: "bucket was not confirmed in the configured account and region"}
}

func StorageHTTPError(op, message string, status int) *provider.Error {
	result := &provider.Error{Code: "storage_api_error", Operation: op, Message: message}
	switch {
	case status == 403:
		result.Code = "permission_denied"
	case status == 404:
		result.Code = "not_found"
	case status == 429 || status >= 500:
		result.Retryable = true
	}
	return result
}

func StorageRegion(location string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(location), " ", ""))
}

func StorageRegionAllowed(location string, regions []string) bool {
	region := StorageRegion(location)
	return region != "" && (len(regions) == 0 || StringIn(regions, "*") || StringIn(regions, region))
}

func StorageAccessAllowed(profile config.Profile, service string) bool {
	return len(profile.Services) == 0 || StringIn(profile.Services, "*") || StringIn(profile.Services, "storage") || StringIn(profile.Services, service)
}

func StorageAccessIssue(operation, resourceID, message string, err error) *provider.Error {
	issue := &provider.Error{Code: "missing_storage_access_data", Operation: operation, ResourceID: resourceID, Message: message}
	var upstream *provider.Error
	if errors.As(err, &upstream) {
		issue.Code, issue.Retryable = upstream.Code, upstream.Retryable
	} else if errors.Is(err, context.DeadlineExceeded) {
		issue.Code, issue.Retryable = "timeout", true
	} else if errors.Is(err, context.Canceled) {
		issue.Code = "canceled"
	}
	return issue
}

func StorageEvidenceState(err error) string {
	var upstream *provider.Error
	if errors.As(err, &upstream) && upstream.Code == "permission_denied" {
		return "permission_denied"
	}
	return "unavailable"
}

func StorageBlockFlags(blockACL, ignoreACL, blockPolicy, restrictPolicy *bool) map[string]bool {
	values := map[string]*bool{"block_public_acls": blockACL, "ignore_public_acls": ignoreACL, "block_public_policy": blockPolicy, "restrict_public_buckets": restrictPolicy}
	flags := make(map[string]bool, len(values))
	for key, value := range values {
		if value != nil {
			flags[key] = *value
		}
	}
	return flags
}

func SetStorageBlockAttributes(attrs map[string]any, field string, flags map[string]bool) {
	if len(flags) == 0 {
		return
	}
	values := make(map[string]any, len(flags))
	for key, value := range flags {
		values[key] = value
	}
	attrs[field] = values
}
