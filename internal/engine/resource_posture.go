package engine

import (
	"context"
	"strings"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/dsl"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

// splitInventoryFilter splits a filter into:
//   - before: conditions that depend solely on inventory (non-attributes) fields and can
//     safely exclude rows BEFORE triggering expensive posture/backup detail reads.
//   - after:  remaining conditions that require enriched attributes (nil if before is complete).
//
// Unlike the previous prefix-only split, this extracts pushable predicates from BOTH sides
// of any conjunction (e.g. `attributes.encrypted == false and kind == "disk"` pushes down
// `kind == "disk"` and leaves only `attributes.encrypted == false` for after-enrichment).
func splitInventoryFilter(expr dsl.Expr) (before, after dsl.Expr) {
	if expr == nil {
		return nil, nil
	}
	switch e := expr.(type) {
	case dsl.Predicate:
		if !strings.HasPrefix(e.Field, "attributes") {
			return e, nil
		}
		return nil, e
	case dsl.NotExpr:
		_, innerAfter := splitInventoryFilter(e.Inner)
		if innerAfter == nil {
			return e, nil
		}
		return nil, e
	case dsl.LogicalExpr:
		lb, la := splitInventoryFilter(e.Left)
		rb, ra := splitInventoryFilter(e.Right)
		if e.Operator == "or" {
			if la == nil && ra == nil {
				return e, nil
			}
			return nil, e
		}
		// Operator == "and"
		return combineAnd(lb, rb), combineAnd(la, ra)
	}
	return nil, expr
}

func combineAnd(left, right dsl.Expr) dsl.Expr {
	if left == nil {
		return right
	}
	if right == nil {
		return left
	}
	return dsl.LogicalExpr{Operator: "and", Left: left, Right: right}
}

func (e *Engine) collectResourcePosture(ctx context.Context, adapter provider.Adapter, target Target, coverage []provider.ResourcePostureSpec, operations map[string]provider.Operation, queryID string, row map[string]any, budget int) (int, *model.QueryError) {
	read, err := provider.PlanResourcePosture(coverage, target.Provider, row)
	if read.Spec.Operation == "" {
		return 0, nil
	}
	attrs, _ := row["attributes"].(map[string]any)
	if attrs == nil {
		attrs = map[string]any{}
		row["attributes"] = attrs
	}
	evidence, _ := attrs["evidence"].(map[string]any)
	if evidence == nil {
		evidence = map[string]any{}
		attrs["evidence"] = evidence
	}
	if read.Spec.Operation == provider.AWSRoleTrustOperation && target.Region != "" && target.Region != "global" && target.Region != "*" {
		read.Request.Region = target.Region
	}
	target.Region = read.Request.Region
	issue := func(err error) *model.QueryError {
		out := toQueryError(target, err)
		out.Operation = read.Spec.Operation
		out.ResourceID, _ = row["id"].(string)
		status := "unavailable"
		if out.Code == "permission_denied" {
			status = "permission_denied"
		}
		for _, field := range read.Spec.Fields {
			setResourceField(evidence, field, status)
		}
		return &out
	}
	if err != nil {
		return 0, issue(err)
	}
	if err := ctx.Err(); err != nil {
		return 0, issue(err)
	}
	opSpec, ok := operations[read.Spec.Operation]
	if !ok {
		return 0, issue(&provider.Error{Code: "capability_unavailable", Message: "resource detail operation is not registered for the profile"})
	}
	minRequests, attemptBudget := provider.PostureBudgetHints(opSpec, budget)
	if budget < minRequests {
		return 0, issue(&provider.Error{Code: "query_budget_exceeded", Message: "execution budget prevented collection of resource posture"})
	}
	observe := func(attempt int, page provider.Page, err error, started time.Time) {
		e.recordAudit(ctx, AuditEvent{CorrelationID: queryID, Provider: target.Provider, Profile: target.Profile, Source: read.Spec.Source, Operation: read.Spec.Operation, Scope: target.Scope, Region: target.Region, Attempt: attempt}, page, err, started)
	}
	page, calls, err := e.readPageGuarded(ctx, target.Profile, target.Region, read.Spec.Operation, min(attemptBudget, budget), minRequests, func(remaining int) (provider.Page, error) {
		read.Request.RequestBudget = remaining
		return adapter.NativeRead(ctx, read.Request)
	}, observe)
	if err != nil {
		return calls, issue(err)
	}
	if len(page.Rows) != 1 || page.NextToken != "" || !matchingResourceDetail(target.Provider, row, page.Rows[0], read.Identity) {
		return calls, issue(&provider.Error{Code: "invalid_provider_response", Message: "resource detail did not match the inventory identity and scope"})
	}
	for _, field := range read.Spec.Fields {
		value, ok := dsl.ValueAt(page.Rows[0], "attributes."+field)
		status := "unavailable"
		if ok && value != nil && value != "" {
			setResourceField(attrs, field, value)
			status = "collected"
		} else {
			reported, ok := dsl.ValueAt(page.Rows[0], "attributes.evidence."+field)
			if !ok {
				// Native database posture reports evidence alongside the posture object.
				if group, name, nested := strings.Cut(field, "."); nested && group == "posture" {
					reported, _ = dsl.ValueAt(page.Rows[0], "attributes.evidence."+name)
				}
			}
			if state, ok := reported.(string); ok {
				status = state
			}
		}
		setResourceField(evidence, field, status)
	}
	if page.Incomplete != nil {
		out := toQueryError(target, page.Incomplete)
		out.ResourceID, _ = row["id"].(string)
		return calls, &out
	}
	return calls, nil
}

func setResourceField(attrs map[string]any, field string, value any) {
	group, name, nested := strings.Cut(field, ".")
	if !nested {
		attrs[field] = value
		return
	}
	values, _ := attrs[group].(map[string]any)
	if values == nil {
		values = map[string]any{}
		attrs[group] = values
	}
	values[name] = value
}

func matchingResourceDetail(cloud model.Provider, inventory, detail map[string]any, identity string) bool {
	region, _ := inventory["region"].(string)
	observedRegion, _ := detail["region"].(string)
	if region == "" || region != observedRegion {
		return false
	}
	actual, _ := detail["id"].(string)
	scopeKey := "account_id"
	switch cloud {
	case model.ProviderAzure:
		scopeKey = "subscription_id"
		if !strings.EqualFold(actual, identity) {
			return false
		}
	case model.ProviderGCP:
		// Cloud Asset can report a numeric project and the product API can report its name.
		return detail["name"] == identity
	case model.ProviderHuawei:
		scopeKey = "project_id"
	case model.ProviderAWS:
		if strings.HasPrefix(actual, "arn:") && actual != inventory["id"] {
			return false
		}
	}
	if cloud != model.ProviderAzure && actual != identity && actual != inventory["id"] {
		return false
	}
	parent, _ := dsl.ValueAt(inventory, "scope."+scopeKey)
	child, _ := dsl.ValueAt(detail, "scope."+scopeKey)
	parentID, _ := parent.(string)
	childID, _ := child.(string)
	return parentID != "" && parentID == childID
}
