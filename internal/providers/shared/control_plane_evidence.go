package shared

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

// Optional control plane reads share the cluster's request budget and keep independent evidence on failure.
type ControlPlaneEvidence struct {
	Ctx        context.Context
	Request    provider.NativeRequest
	Id         string
	Page       *provider.Page
	Row, State map[string]any
}

func NewControlPlaneEvidence(ctx context.Context, req provider.NativeRequest, id string, page *provider.Page) ControlPlaneEvidence {
	row := page.Rows[0]
	state := row["attributes"].(map[string]any)["evidence"].(map[string]any)
	return ControlPlaneEvidence{ctx, req, id, page, row, state}
}

func (e ControlPlaneEvidence) Available(calls int) error {
	if err := e.Ctx.Err(); err != nil {
		return err
	}
	if e.Request.RequestBudget > 0 && calls > e.Request.RequestBudget-e.Page.Requests {
		return &provider.Error{Code: "query_budget_exceeded", Message: "request budget prevented complete control plane evidence"}
	}
	return nil
}

func (e ControlPlaneEvidence) Fail(field string, err error) {
	issue := AuditReadIssue(e.Request.Operation, e.Id, "could not collect "+field, err)
	e.State[field] = StorageEvidenceState(issue)
	if issue.Code == "query_budget_exceeded" {
		e.State[field] = "not_collected"
	}
	if e.Page.Incomplete == nil {
		e.Page.Incomplete = issue
	}
}

func (e ControlPlaneEvidence) CollectManager(cost int, resolve func() (string, int, error)) {
	const field = "secrets_encryption_key_manager"
	if err := e.Available(cost); err != nil {
		e.Fail(field, err)
		return
	}
	manager, calls, err := resolve()
	e.Page.Requests += calls
	if err != nil {
		e.Fail(field, err)
		return
	}
	if manager != "" {
		SetPosture(e.Row, field, manager)
		e.State[field] = "collected"
	}
}
