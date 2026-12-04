package providers

import (
	"context"

	"mcpcloud/internal/provider"
)

// Optional control plane reads share the cluster's request budget and keep independent evidence on failure.
type controlPlaneEvidence struct {
	ctx        context.Context
	request    provider.NativeRequest
	id         string
	page       *provider.Page
	row, state map[string]any
}

func newControlPlaneEvidence(ctx context.Context, req provider.NativeRequest, id string, page *provider.Page) controlPlaneEvidence {
	row := page.Rows[0]
	state := row["attributes"].(map[string]any)["evidence"].(map[string]any)
	return controlPlaneEvidence{ctx, req, id, page, row, state}
}

func (e controlPlaneEvidence) available(calls int) error {
	if err := e.ctx.Err(); err != nil {
		return err
	}
	if e.request.RequestBudget > 0 && calls > e.request.RequestBudget-e.page.Requests {
		return &provider.Error{Code: "query_budget_exceeded", Message: "request budget prevented complete control plane evidence"}
	}
	return nil
}

func (e controlPlaneEvidence) fail(field string, err error) {
	issue := auditReadIssue(e.request.Operation, e.id, "could not collect "+field, err)
	e.state[field] = storageEvidenceState(issue)
	if issue.Code == "query_budget_exceeded" {
		e.state[field] = "not_collected"
	}
	if e.page.Incomplete == nil {
		e.page.Incomplete = issue
	}
}

func (e controlPlaneEvidence) collectManager(cost int, resolve func() (string, int, error)) {
	const field = "secrets_encryption_key_manager"
	if err := e.available(cost); err != nil {
		e.fail(field, err)
		return
	}
	manager, calls, err := resolve()
	e.page.Requests += calls
	if err != nil {
		e.fail(field, err)
		return
	}
	if manager != "" {
		setPosture(e.row, field, manager)
		e.state[field] = "collected"
	}
}
