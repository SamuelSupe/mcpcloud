package huawei

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func (a *huaweiAdapter) queryAuditPosture(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AuditPostureCapability(a.Provider()).QueryOperation
	project, err := shared.AuditBatchScope(req, a.profile, op, "cts")
	if err != nil {
		return provider.Page{}, err
	}
	return a.readCTSTrackers(ctx, provider.NativeRequest{Operation: shared.HuaweiAuditOperation, Region: req.Region, Params: map[string]any{"project_id": project}, PageToken: req.PageToken, RequestBudget: req.RequestBudget})
}
