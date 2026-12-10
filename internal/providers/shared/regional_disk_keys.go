package shared

import (
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"regexp"
)

var CloudKMSUUID = regexp.MustCompile(`^[0-9a-z]{8}(-[0-9a-z]{4}){3}-[0-9a-z]{12}$`)

func (r RegionalDiskRead) CollectKeyManager(req provider.NativeRequest, page *provider.Page, row map[string]any, key string, cost int, resolve func() (string, int, error)) {
	attrs := row["attributes"].(map[string]any)
	if key == "" || attrs["encrypted"] == false {
		return
	}
	evidence := attrs["evidence"].(map[string]any)
	if req.RequestBudget > 0 && req.RequestBudget-page.Requests < cost {
		evidence["encryption_key_manager"] = "unavailable"
		page.Incomplete = &provider.Error{Code: "query_budget_exceeded", Operation: r.Operation.Name, ResourceID: r.Id, Message: "request budget prevented key ownership verification"}
		return
	}
	manager, calls, err := resolve()
	page.Requests += calls
	if err != nil {
		page.Incomplete = AuditReadIssue(r.Operation.Name, r.Id, "could not verify the encryption key manager", err)
		evidence["encryption_key_manager"] = StorageEvidenceState(page.Incomplete)
	} else if manager != "" {
		attrs["encryption_key_manager"], evidence["encryption_key_manager"] = manager, "collected"
	}
}
