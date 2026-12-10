package shared

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"time"
)

func AuditArchiveDay(req provider.NativeRequest, operation string) (time.Time, error) {
	value, _ := NativeLiteral(req.Params, "utc_day")
	day, err := time.Parse(time.DateOnly, value)
	if err != nil || day.After(time.Now().UTC()) {
		return time.Time{}, &provider.Error{Code: "invalid_parameter", Operation: operation, Message: "utc_day must be a YYYY-MM-DD UTC date no later than today"}
	}
	return day, nil
}

func AuditArchiveDatePrefixes(base string, day time.Time, tail string) []string {
	padded, unpadded := day.Format("2006/01/02"), day.Format("2006/1/2")
	if padded == unpadded {
		return []string{base + padded + tail}
	}
	return []string{base + padded + tail, base + unpadded + tail}
}

type AuditArchiveObservation struct {
	Objects map[string]time.Time
}

func CollectAuditArchive(ctx context.Context, req provider.NativeRequest, page *provider.Page, row map[string]any, prefixes []string, list func(prefix, marker string, observation AuditArchiveObservation) (string, error)) error {
	observation := AuditArchiveObservation{Objects: map[string]time.Time{}}
	complete := false
	defer func() { observation.Apply(row, complete) }()
	for _, prefix := range prefixes {
		marker := ""
		seen := map[string]bool{}
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
				return &provider.Error{Code: "query_budget_exceeded"}
			}
			page.Requests++
			current := AuditArchiveObservation{Objects: map[string]time.Time{}}
			next, err := list(prefix, marker, current)
			if err != nil {
				return err
			}
			if seen[next] {
				return InvalidDatabaseResponse(req.Operation, "provider repeated an audit archive continuation")
			}
			for name, modified := range current.Objects {
				observation.Add(name, modified)
			}
			if next == "" {
				break
			}
			seen[next], marker = true, next
		}
	}
	complete = true
	return nil
}

func (o AuditArchiveObservation) Add(name string, modified time.Time) {
	if modified.After(o.Objects[name]) {
		o.Objects[name] = modified
	}
}

func (o AuditArchiveObservation) Apply(row map[string]any, complete bool) {
	if len(o.Objects) == 0 {
		if complete {
			SetPosture(row, "archive_objects_observed", 0)
			SetPosture(row, "archive_observation", "no_archive_objects_observed")
		}
		return
	}
	var latest time.Time
	for _, modified := range o.Objects {
		if modified.After(latest) {
			latest = modified
		}
	}
	SetPosture(row, "archive_objects_observed", len(o.Objects))
	SetPosture(row, "archive_observation", "archive_objects_observed")
	SetPosture(row, "latest_archive_object_modified_at", latest.UTC().Format(time.RFC3339Nano))
}
