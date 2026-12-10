package shared

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
)

// registerProductOperations registers all catalog-backed product list operations for a cloud
// onto router, delegating through baseRead and filtering by the product spec.
func RegisterProductOperations(
	r *providerkit.NativeRouter,
	cloud model.Provider,
	backend string,
	baseRead func(ctx context.Context, req provider.NativeRequest, product NativeProductSpec) (provider.Page, error),
) {
	ops := NativeProductOperations(cloud, backend)
	for _, op := range ops {
		op := op
		spec, _ := NativeProductFor(cloud, op.Name)
		r.Register(op, func(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
			if err := ValidateNativeProductRequest(cloud, req.Operation, req.Params); err != nil {
				return provider.Page{}, err
			}
			page, err := baseRead(ctx, req, spec)
			return CompleteNativeProduct(page, err, spec, req.Operation)
		})
	}
}

func RegisterInstanceDetailOperations(
	r *providerkit.NativeRouter,
	cloud model.Provider,
	fn func(context.Context, provider.NativeRequest, InstanceDetailSpec) (provider.Page, error),
) {
	for _, op := range InstanceDetailOperations(cloud) {
		detail, _ := InstanceDetailFor(cloud, op.Name)
		r.Register(op, func(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
			return fn(ctx, req, detail)
		})
	}
}

func RegisterDeepDetailOperations(
	r *providerkit.NativeRouter,
	cloud model.Provider,
	fn func(context.Context, provider.NativeRequest, DeepDetailSpec) (provider.Page, error),
) {
	for _, op := range DeepDetailOperations(cloud) {
		detail, _ := DeepDetailFor(cloud, op.Name)
		r.Register(op, func(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
			return fn(ctx, req, detail)
		})
	}
}

func DispatchNative(ctx context.Context, r *providerkit.NativeRouter, req provider.NativeRequest) (provider.Page, error) {
	if page, ok, err := r.Dispatch(ctx, req); ok {
		return page, err
	}
	return provider.Page{}, &provider.Error{Code: "operation_not_allowed", Operation: req.Operation, Message: "operation is not registered"}
}
