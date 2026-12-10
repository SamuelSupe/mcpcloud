package gcp

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
)

func (a *gcpAdapter) queryAuditPosture(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AuditPostureCapability(a.Provider()).QueryOperation
	scope, err := shared.AuditBatchScope(req, a.profile, op, "cloudresourcemanager")
	if err != nil {
		return provider.Page{}, err
	}
	kind, id, _ := strings.Cut(scope, "/")
	args := provider.NativeRequest{PageToken: req.PageToken, RequestBudget: req.RequestBudget}
	if kind == "projects" {
		args.Operation, args.Params = shared.GcpAuditOperation, map[string]any{"project_id": id}
	} else {
		args.Operation, args.Params = shared.GcpAuditParentOperation, map[string]any{"scope": scope}
	}
	return a.readProjectAuditConfig(ctx, args)
}
