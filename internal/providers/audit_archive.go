package providers

import (
	"context"
	"time"

	"mcpcloud/internal/provider"
)

func auditArchiveDay(req provider.NativeRequest, operation string) (time.Time, error) {
	value, _ := nativeLiteral(req.Params, "utc_day")
	day, err := time.Parse(time.DateOnly, value)
	if err != nil || day.After(time.Now().UTC()) {
		return time.Time{}, &provider.Error{Code: "invalid_parameter", Operation: operation, Message: "utc_day must be a YYYY-MM-DD UTC date no later than today"}
	}
	return day, nil
}

func auditArchiveDatePrefixes(base string, day time.Time, tail string) []string {
	padded, unpadded := day.Format("2006/01/02"), day.Format("2006/1/2")
	if padded == unpadded {
		return []string{base + padded + tail}
	}
	return []string{base + padded + tail, base + unpadded + tail}
}

type auditArchiveObservation struct {
	objects map[string]time.Time
}

func collectAuditArchive(ctx context.Context, req provider.NativeRequest, page *provider.Page, row map[string]any, prefixes []string, list func(prefix, marker string, observation auditArchiveObservation) (string, error)) error {
	observation := auditArchiveObservation{objects: map[string]time.Time{}}
	complete := false
	defer func() { observation.apply(row, complete) }()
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
			current := auditArchiveObservation{objects: map[string]time.Time{}}
			next, err := list(prefix, marker, current)
			if err != nil {
				return err
			}
			if seen[next] {
				return invalidDatabaseResponse(req.Operation, "provider repeated an audit archive continuation")
			}
			for name, modified := range current.objects {
				observation.add(name, modified)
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

func (o auditArchiveObservation) add(name string, modified time.Time) {
	if modified.After(o.objects[name]) {
		o.objects[name] = modified
	}
}

func (o auditArchiveObservation) apply(row map[string]any, complete bool) {
	if len(o.objects) == 0 {
		if complete {
			setPosture(row, "archive_objects_observed", 0)
			setPosture(row, "archive_observation", "no_archive_objects_observed")
		}
		return
	}
	var latest time.Time
	for _, modified := range o.objects {
		if modified.After(latest) {
			latest = modified
		}
	}
	setPosture(row, "archive_objects_observed", len(o.objects))
	setPosture(row, "archive_observation", "archive_objects_observed")
	setPosture(row, "latest_archive_object_modified_at", latest.UTC().Format(time.RFC3339Nano))
}
