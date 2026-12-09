package azure

import (
	"context"
	"mcpcloud/internal/provider"
	"mcpcloud/internal/providers/shared"
)

func (a *azureAdapter) queryAuditPosture(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AuditPostureCapability(a.Provider()).QueryOperation
	sub, err := shared.AuditBatchScope(req, a.profile, op, "monitor")
	if err != nil {
		return provider.Page{}, err
	}
	return a.readDiagnosticSettings(ctx, provider.NativeRequest{Operation: shared.AzureAuditOperation, Params: map[string]any{"resource_id": "/subscriptions/" + sub}, PageToken: req.PageToken, RequestBudget: req.RequestBudget})
}
