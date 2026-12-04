package engine

import (
	"context"
	"slices"
	"time"

	"mcpcloud/internal/dsl"
	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

type targetResult struct {
	hasPage          bool
	moreRows         bool
	target           Target
	page             provider.Page
	err              error
	issues           []model.QueryError
	omittedIssues    int
	filterErrors     []string
	filterErrorCount int
}

func (r *targetResult) matches(expr dsl.Expr, row map[string]any) bool {
	if expr == nil {
		return true
	}
	match, err := expr.Eval(row)
	if err != nil {
		r.filterErrorCount++
		if len(r.filterErrors) < maxFilterErrors {
			r.filterErrors = append(r.filterErrors, sanitizeError(err.Error()))
		}
		return false
	}
	return match
}

func (e *Engine) readTarget(ctx context.Context, queryID string, query dsl.Query, target Target, perTargetRequests, perTargetScan int, beforeDetail, afterDetail dsl.Expr) targetResult {
	out := targetResult{target: target}
	rowGoal := min(query.Limit, perTargetScan)
	fullScan := len(query.Aggregates) > 0 || len(query.Sort) > 0
	if fullScan {
		rowGoal = perTargetScan
	}
	select {
	case e.providerSlots <- struct{}{}:
		defer func() { <-e.providerSlots }()
	case <-ctx.Done():
		out.err = ctx.Err()
		return out
	}
	adapter, _ := e.registry.Get(target.Profile)
	request := provider.QueryRequest{Source: query.Source, Region: target.Region}
	if target.Scope != "" {
		request.Accounts = []string{target.Scope}
	}
	if query.Range != nil {
		request.Start, request.End = &query.Range.Start, &query.Range.End
	}
	request.Step = query.Step
	requests := []provider.QueryRequest{request}
	if query.Source == model.SourceMetrics {
		if selectors, ok := dsl.MetricSelectors(query.Filter); ok && len(selectors) > 0 {
			requests = make([]provider.QueryRequest, len(selectors))
			for i, selector := range selectors {
				requests[i] = request
				requests[i].Metrics = []string{selector}
			}
		}
	}
	operation := operationForSource(adapter, query.Source)
	observe := func(attempt int, page provider.Page, err error, started time.Time) {
		e.recordAudit(ctx, AuditEvent{CorrelationID: queryID, Provider: target.Provider, Profile: target.Profile, Source: query.Source, Operation: operation, Scope: target.Scope, Region: target.Region, Attempt: attempt}, page, err, started)
	}
	combined := &out.page
	addIssue := func(issue model.QueryError) {
		if slices.Contains(out.issues, issue) {
			return
		}
		if len(out.issues) < maxProviderIssuesPerTarget {
			out.issues = append(out.issues, issue)
		} else {
			out.omittedIssues++
		}
	}
	var backupReader provider.DatabaseBackupReader
	var backupOperation string
	var resourcePosture []provider.ResourcePostureSpec
	var postureOperations map[string]int
	if query.IncludePosture {
		resourcePosture = provider.ResourcePostureCoverage(target.Provider)
		resourcePosture = slices.DeleteFunc(resourcePosture, func(spec provider.ResourcePostureSpec) bool { return spec.Source != query.Source })

		postureOperations = make(map[string]int, len(resourcePosture))
		for _, op := range adapter.Operations() {
			postureOperations[op.Name] = max(1, op.RequestsPerRead)
		}
	}
	if query.IncludeBackups {
		backupOperation = provider.DatabasePostureCapability(target.Provider).BackupOperation
		backupReader, _ = adapter.(provider.DatabaseBackupReader)
		if backupOperation == "" || backupReader == nil {
			backupReader = nil
			addIssue(toQueryError(target, &provider.Error{Code: "capability_unavailable", Operation: operation, Message: "database backup history is unavailable for this provider"}))
		}
	}
	localRegionFilter := target.Region == "" && len(target.regions) != 0 && !slices.Contains(target.regions, "*")
	for requestIndex, request := range requests {
		seenTokens := map[string]bool{}
		readPage := func(requestBudget int) (provider.Page, error) {
			request.RequestBudget = requestBudget
			page, err := adapter.Query(ctx, request)
			if err == nil && seenTokens[page.NextToken] {
				return page, &provider.Error{Code: "invalid_provider_response", Operation: operation, Message: "provider returned a repeated pagination cursor"}
			}
			return page, err
		}
		for combined.Requests < perTargetRequests && combined.Scanned < perTargetScan && len(combined.Rows) < rowGoal {
			request.Limit = min(e.limits.MaxPageSize, perTargetScan-combined.Scanned)
			if !localRegionFilter && query.Filter == nil {
				request.Limit = min(request.Limit, rowGoal-len(combined.Rows))
			}
			remainingRequests := perTargetRequests - combined.Requests
			pageBudget := min(3, remainingRequests)
			if query.Source == model.SourceAuditPosture {
				pageBudget = remainingRequests
			}
			page, attempts, err := readPageWithRetry(ctx, pageBudget, 0, readPage, observe)
			combined.Requests += attempts
			if err != nil {
				out.err = err
				return out
			}
			out.hasPage = true
			pageScanned := max(page.Scanned, len(page.Rows))
			scanRemaining := perTargetScan - combined.Scanned
			combined.Scanned += min(pageScanned, scanRemaining)
			out.moreRows = page.NextToken != "" || pageScanned > scanRemaining
			if page.Incomplete != nil {
				addIssue(toQueryError(target, page.Incomplete))
			}
			for _, row := range page.Rows[:min(len(page.Rows), scanRemaining)] {
				if !rowMatchesRegions(row, target.regions) {
					continue
				}
				if query.IncludeNative {
					restrictNativeFields(row, target.Provider)
				}
				if !out.matches(beforeDetail, row) {
					continue
				}
				if len(combined.Rows) == rowGoal {
					out.moreRows = true
					break
				}
				var issue *model.QueryError
				var calls, scanned int
				if backupReader != nil {
					calls, scanned, issue = e.collectDatabaseBackups(ctx, backupReader, target, backupOperation, queryID, row, perTargetRequests-combined.Requests, perTargetScan-combined.Scanned)
				} else if len(resourcePosture) > 0 {
					calls, issue = e.collectResourcePosture(ctx, adapter, target, resourcePosture, postureOperations, queryID, row, perTargetRequests-combined.Requests)
				}
				combined.Requests += calls
				combined.Scanned += scanned
				if issue != nil {
					addIssue(*issue)
				}
				if out.matches(afterDetail, row) {
					if !query.IncludeNative {
						delete(row, "native")
					}
					combined.Rows = append(combined.Rows, row)
				}
			}
			if (backupReader != nil || query.IncludePosture) && ctx.Err() != nil && page.NextToken != "" {
				addIssue(toQueryError(target, ctx.Err()))
				break
			}
			if page.NextToken == "" {
				break
			}
			seenTokens[page.NextToken] = true
			request.PageToken = page.NextToken
		}
		if combined.Requests >= perTargetRequests || combined.Scanned >= perTargetScan || len(combined.Rows) >= rowGoal {
			if requestIndex+1 < len(requests) {
				out.moreRows = true
			}
			break
		}
	}
	if (query.IncludePosture || query.Source == model.SourceNetworkRules || query.Source == model.SourceStorageAccess || query.Source == model.SourceDatabasePosture || query.Source == model.SourceAuditPosture) && out.moreRows && (fullScan || len(combined.Rows) < query.Limit) && (combined.Requests >= perTargetRequests || combined.Scanned >= perTargetScan) {
		issue := &provider.Error{Code: "query_budget_exceeded", Operation: operation, Message: "scan stopped with more pages after reaching its execution budget"}
		addIssue(toQueryError(target, issue))
	}
	return out
}
