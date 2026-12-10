package shared

import (
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"time"
)

func RecordBackupCompletion(page *provider.DatabaseBackupPage, op, raw string, layouts ...string) error {
	for _, layout := range layouts {
		if completed, err := time.Parse(layout, raw); err == nil && !completed.IsZero() {
			if completed.After(page.LatestCompletedAt) {
				page.LatestCompletedAt = completed
			}
			return nil
		}
	}
	return InvalidDatabaseResponse(op, "provider omitted a valid backup completion time")
}
