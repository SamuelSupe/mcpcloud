package providerkit

import (
	"context"

	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

// NativeHandler serves a single registered read-only native operation.
type NativeHandler func(context.Context, provider.NativeRequest) (provider.Page, error)

// NativeRouter stores a prebuilt operation catalog and an O(1) dispatch table,
// replacing per-call slice assembly and linear if/else operation chains.
type NativeRouter struct {
	ops      []provider.Operation
	handlers map[string]NativeHandler
}

// NewNativeRouter creates a router with an initial capacity hint.
func NewNativeRouter(capacity int) *NativeRouter {
	return &NativeRouter{
		ops:      make([]provider.Operation, 0, capacity),
		handlers: make(map[string]NativeHandler, capacity),
	}
}

// Register adds one operation and its handler.
func (r *NativeRouter) Register(op provider.Operation, h NativeHandler) {
	r.ops = append(r.ops, op)
	if h != nil {
		r.handlers[op.Name] = h
	}
}

// RegisterMany adds multiple operations sharing a handler that receives the operation spec.
func (r *NativeRouter) RegisterMany(ops []provider.Operation, h func(context.Context, provider.NativeRequest, provider.Operation) (provider.Page, error)) {
	for _, op := range ops {
		op := op
		r.ops = append(r.ops, op)
		if h != nil {
			r.handlers[op.Name] = func(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
				return h(ctx, req, op)
			}
		}
	}
}

// RegisterAll adds multiple operations dispatched to the same handler.
func (r *NativeRouter) RegisterAll(ops []provider.Operation, h NativeHandler) {
	for _, op := range ops {
		r.ops = append(r.ops, op)
		if h != nil {
			r.handlers[op.Name] = h
		}
	}
}

// Operations returns the prebuilt operation slice with zero allocations.
func (r *NativeRouter) Operations() []provider.Operation {
	return r.ops
}

// Dispatch invokes the registered handler for req.Operation in O(1) time.
func (r *NativeRouter) Dispatch(ctx context.Context, req provider.NativeRequest) (provider.Page, bool, error) {
	h, ok := r.handlers[req.Operation]
	if !ok {
		return provider.Page{}, false, nil
	}
	page, err := h(ctx, req)
	return page, true, err
}
