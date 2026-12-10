package azure

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func (a *azureAdapter) queryAuditPosture(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AuditPostureCapability(a.Provider()).QueryOperation
	sub, err := shared.AuditBatchScope(req, a.profile, op, "monitor")
	if err != nil {
		return provider.Page{}, err
	}
	return a.readDiagnosticSettings(ctx, provider.NativeRequest{Operation: shared.AzureAuditOperation, Params: map[string]any{"resource_id": "/subscriptions/" + sub}, PageToken: req.PageToken, RequestBudget: req.RequestBudget})
}
