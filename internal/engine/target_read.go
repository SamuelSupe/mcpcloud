package engine

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/dsl"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

type targetResult struct {
	hasPage          bool
	inputTruncated   bool
	limitTruncated   bool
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

func (e *Engine) readTarget(ctx context.Context, queryID string, query dsl.Query, target Target, reqBudget, scanBudget *targetBudget, beforeDetail, afterDetail dsl.Expr) targetResult {
	defer reqBudget.releaseRemaining()
	defer scanBudget.releaseRemaining()
	out := targetResult{target: target}
	fullScan := len(query.Aggregates) > 0 || len(query.Sort) > 0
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
	var postureOperations map[string]provider.Operation
	if query.IncludePosture {
		resourcePosture = provider.ResourcePostureCoverage(target.Provider)
		resourcePosture = slices.DeleteFunc(resourcePosture, func(spec provider.ResourcePostureSpec) bool { return spec.Source != query.Source })
		ops := adapter.Operations()
		postureOperations = make(map[string]provider.Operation, len(ops))
		for _, op := range ops {
			postureOperations[op.Name] = op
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
	rowGoalReached := func() bool {
		return !fullScan && len(combined.Rows) >= query.Limit
	}
	droppedForBudget := false
	droppedForLimit := false
	anyUnreadPages := false
	budgetExhausted := false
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
		reqHasNext := false
		for !rowGoalReached() {
			availReq := reqBudget.available()
			if availReq <= 0 {
				budgetExhausted = true
				reqHasNext = true
				break
			}
			wantPageBudget := 3
			if query.Source == model.SourceAuditPosture {
				wantPageBudget = availReq
			}
			reqClaim := reqBudget.acquireClaim(wantPageBudget)
			if reqClaim.total() <= 0 {
				budgetExhausted = true
				reqHasNext = true
				break
			}
			pageLimit := e.limits.MaxPageSize
			if !fullScan && !localRegionFilter && query.Filter == nil {
				pageLimit = min(pageLimit, query.Limit-len(combined.Rows))
			}
			scanClaim := scanBudget.acquireClaim(pageLimit)
			request.Limit = scanClaim.total()
			if request.Limit == 0 {
				reqBudget.releaseClaim(reqClaim, reqClaim.total())
				budgetExhausted = true
				reqHasNext = true
				break
			}
			page, attempts, err := e.readPageGuarded(ctx, target.Profile, target.Region, operation, reqClaim.total(), 0, readPage, observe)
			combined.Requests += attempts
			reqBudget.releaseClaim(reqClaim, reqClaim.total()-attempts)
			pageScanned := max(page.Scanned, len(page.Rows))
			scanAllowance := scanBudget.finishScan(scanClaim, pageScanned)
			combined.Scanned += scanAllowance
			if err != nil {
				out.inputTruncated = out.inputTruncated || droppedForBudget || anyUnreadPages || reqHasNext
				out.err = err
				return out
			}
			out.hasPage = true
			if pageScanned > scanAllowance {
				droppedForBudget = true
				budgetExhausted = true
			}
			reqHasNext = page.NextToken != ""
			if page.Incomplete != nil {
				addIssue(toQueryError(target, page.Incomplete))
			}

			usable := page.Rows[:min(len(page.Rows), scanAllowance)]
			if backupReader == nil && len(resourcePosture) == 0 {
				for _, row := range usable {
					if !rowMatchesRegions(row, target.regions) {
						continue
					}
					if query.IncludeNative {
						restrictNativeFields(row, target.Provider)
					}
					if !out.matches(beforeDetail, row) {
						continue
					}
					if rowGoalReached() {
						droppedForLimit = true
						break
					}
					if out.matches(afterDetail, row) {
						if !query.IncludeNative {
							delete(row, "native")
						}
						combined.Rows = append(combined.Rows, row)
					}
				}
			} else {
				e.enrichPageRows(ctx, queryID, query, target, adapter, backupReader, backupOperation, resourcePosture, postureOperations, beforeDetail, afterDetail, usable, fullScan, reqBudget, scanBudget, &out, addIssue)
			}

			if droppedForBudget || droppedForLimit {
				break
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
		anyUnreadPages = anyUnreadPages || reqHasNext
		if budgetExhausted || reqBudget.available() <= 0 || scanBudget.available() <= 0 || rowGoalReached() {
			if requestIndex+1 < len(requests) {
				anyUnreadPages = true
				if !rowGoalReached() && (reqBudget.available() <= 0 || scanBudget.available() <= 0) {
					budgetExhausted = true
				}
			}
			break
		}
	}
	moreRows := out.limitTruncated || droppedForBudget || droppedForLimit || anyUnreadPages
	if rowGoalReached() {
		if moreRows {
			out.limitTruncated = true
		}
	} else if moreRows {
		out.inputTruncated = true
		if budgetExhausted || reqBudget.available() <= 0 || scanBudget.available() <= 0 {
			issue := &provider.Error{Code: "query_budget_exceeded", Operation: operation, Message: "scan stopped with unread input after reaching its execution budget"}
			addIssue(toQueryError(target, issue))
		}
	}
	return out
}

// enrichPageRows filters candidate rows with beforeDetail and runs posture or backup
// detail enrichment in bounded concurrent batches (reusing idle providerSlots without
// ever deadlocking when Concurrency == 1), preserving deterministic row ordering and
// stopping early without issuing excess detail RPCs once limit is met.
func (e *Engine) enrichPageRows(
	ctx context.Context,
	queryID string,
	query dsl.Query,
	target Target,
	adapter provider.Adapter,
	backupReader provider.DatabaseBackupReader,
	backupOperation string,
	resourcePosture []provider.ResourcePostureSpec,
	postureOperations map[string]provider.Operation,
	beforeDetail, afterDetail dsl.Expr,
	usable []map[string]any,
	fullScan bool,
	reqBudget, scanBudget *targetBudget,
	out *targetResult,
	addIssue func(model.QueryError),
) {
	candidates := make([]map[string]any, 0, len(usable))
	for _, row := range usable {
		if !rowMatchesRegions(row, target.regions) {
			continue
		}
		if query.IncludeNative {
			restrictNativeFields(row, target.Provider)
		}
		if !out.matches(beforeDetail, row) {
			continue
		}
		candidates = append(candidates, row)
	}
	if len(candidates) == 0 {
		return
	}

	combined := &out.page
	maxWorkers := max(1, cap(e.providerSlots))
	appendMatched := func(row map[string]any) {
		if out.matches(afterDetail, row) {
			if !query.IncludeNative {
				delete(row, "native")
			}
			combined.Rows = append(combined.Rows, row)
		}
	}
	postureAttemptWant := func(row map[string]any) (needed bool, minReq, wantReq int, fullBudget bool) {
		read, _ := provider.PlanResourcePosture(resourcePosture, target.Provider, row)
		if read.Spec.Operation == "" {
			return false, 0, 0, false
		}
		opSpec, ok := postureOperations[read.Spec.Operation]
		if !ok {
			return true, 0, 0, false
		}
		avail := reqBudget.available()
		minReq, attReq := provider.PostureBudgetHints(opSpec, avail)
		// Operations whose attemptBudget spans the whole remaining budget (e.g. AKS/ACK)
		// run sequentially so they do not starve sibling workers.
		if opSpec.CollectsProviderPages || (avail > 0 && attReq == avail && attReq > max(3, minReq)) {
			return true, minReq, attReq, true
		}
		return true, minReq, attReq, false
	}

	for idx := 0; idx < len(candidates); {
		if !fullScan && len(combined.Rows) >= query.Limit {
			out.limitTruncated = true
			return
		}
		// Fast-path rows that do not require posture detail RPCs without consuming slots or budget.
		if backupReader == nil {
			needed, _, _, _ := postureAttemptWant(candidates[idx])
			if !needed {
				row := candidates[idx]
				idx++
				appendMatched(row)
				continue
			}
		}

		batchLimit := len(candidates) - idx
		if !fullScan {
			batchLimit = min(batchLimit, query.Limit-len(combined.Rows))
		}
		batchLimit = min(batchLimit, maxWorkers)

		type enrichOut struct {
			calls   int
			scanned int
			issue   *model.QueryError
		}
		runSafe := func(row map[string]any, fn func() (int, int, *model.QueryError)) (res enrichOut) {
			defer func() {
				if r := recover(); r != nil {
					issue := toQueryError(target, &provider.Error{Code: "internal_error", Message: "provider enrichment worker panicked"})
					issue.ResourceID, _ = row["id"].(string)
					res = enrichOut{issue: &issue}
				}
			}()
			res.calls, res.scanned, res.issue = fn()
			return res
		}

		if backupReader != nil {
			// Cap concurrent backup workers to what the current budget can sustain cleanly;
			// under tight budgets fall back to sequential inline execution so each page releases
			// unused retry budget before the next database starts.
			availReq := reqBudget.available()
			availScan := scanBudget.available()
			batchLimit = min(batchLimit, max(1, availReq/3), max(1, availScan/e.limits.MaxPageSize))
			if batchLimit == 1 || maxWorkers == 1 {
				row := candidates[idx]
				idx++
				res := runSafe(row, func() (int, int, *model.QueryError) {
					return e.collectDatabaseBackups(ctx, backupReader, target, backupOperation, queryID, row, reqBudget, scanBudget)
				})
				combined.Requests += res.calls
				combined.Scanned += res.scanned
				if res.issue != nil {
					addIssue(*res.issue)
				}
				appendMatched(row)
				continue
			}

			extraSlots := 0
			for extraSlots+1 < batchLimit {
				select {
				case e.providerSlots <- struct{}{}:
					extraSlots++
				default:
					goto runBackupBatch
				}
			}
		runBackupBatch:
			effectiveBatch := extraSlots + 1
			batch := candidates[idx : idx+effectiveBatch]
			idx += effectiveBatch

			results := make([]enrichOut, effectiveBatch)
			var wg sync.WaitGroup
			for i := 1; i < effectiveBatch; i++ {
				i := i
				wg.Go(func() {
					defer func() { <-e.providerSlots }()
					results[i] = runSafe(batch[i], func() (int, int, *model.QueryError) {
						return e.collectDatabaseBackups(ctx, backupReader, target, backupOperation, queryID, batch[i], reqBudget, scanBudget)
					})
				})
			}
			results[0] = runSafe(batch[0], func() (int, int, *model.QueryError) {
				return e.collectDatabaseBackups(ctx, backupReader, target, backupOperation, queryID, batch[0], reqBudget, scanBudget)
			})
			wg.Wait()

			for i, item := range results {
				combined.Requests += item.calls
				combined.Scanned += item.scanned
				if item.issue != nil {
					addIssue(*item.issue)
				}
				if !fullScan && len(combined.Rows) >= query.Limit {
					out.limitTruncated = true
					continue
				}
				appendMatched(batch[i])
			}
			continue
		}

		// Resource posture path: claim per-item attempt budgets dynamically instead of
		// statically dividing the pool, stopping batch growth whenever remaining budget
		// cannot cover another worker's minimum requirement.
		_, _, want0, full0 := postureAttemptWant(candidates[idx])
		if batchLimit == 1 || maxWorkers == 1 || full0 {
			row := candidates[idx]
			idx++
			claim := reqBudget.acquireClaim(want0)
			res := runSafe(row, func() (int, int, *model.QueryError) {
				calls, issue := e.collectResourcePosture(ctx, adapter, target, resourcePosture, postureOperations, queryID, row, claim.total())
				return calls, 0, issue
			})
			reqBudget.releaseClaim(claim, claim.total()-res.calls)
			combined.Requests += res.calls
			if res.issue != nil {
				addIssue(*res.issue)
			}
			appendMatched(row)
			continue
		}

		batch := make([]map[string]any, 0, batchLimit)
		claims := make([]budgetClaim, 0, batchLimit)
		extraSlots := 0

		// Item 0 always runs on the slot already held by readTarget.
		batch = append(batch, candidates[idx])
		claims = append(claims, reqBudget.acquireClaim(want0))

		for offset := 1; offset < batchLimit; offset++ {
			cand := candidates[idx+offset]
			needed, minReq, wantReq, full := postureAttemptWant(cand)
			if !needed || full {
				break
			}
			if minReq > 0 && reqBudget.available() < minReq {
				break
			}
			select {
			case e.providerSlots <- struct{}{}:
			default:
				goto runPostureBatch
			}
			claim := reqBudget.acquireClaim(wantReq)
			if minReq > 0 && claim.total() < minReq {
				reqBudget.releaseClaim(claim, claim.total())
				<-e.providerSlots
				break
			}
			extraSlots++
			batch = append(batch, cand)
			claims = append(claims, claim)
		}
	runPostureBatch:
		effectiveBatch := len(batch)
		idx += effectiveBatch

		results := make([]enrichOut, effectiveBatch)
		var wg sync.WaitGroup
		for i := 1; i < effectiveBatch; i++ {
			i := i
			wg.Go(func() {
				defer func() { <-e.providerSlots }()
				results[i] = runSafe(batch[i], func() (int, int, *model.QueryError) {
					calls, issue := e.collectResourcePosture(ctx, adapter, target, resourcePosture, postureOperations, queryID, batch[i], claims[i].total())
					return calls, 0, issue
				})
			})
		}
		results[0] = runSafe(batch[0], func() (int, int, *model.QueryError) {
			calls, issue := e.collectResourcePosture(ctx, adapter, target, resourcePosture, postureOperations, queryID, batch[0], claims[0].total())
			return calls, 0, issue
		})
		wg.Wait()

		for i, item := range results {
			reqBudget.releaseClaim(claims[i], claims[i].total()-item.calls)
			combined.Requests += item.calls
			if item.issue != nil {
				addIssue(*item.issue)
			}
			if !fullScan && len(combined.Rows) >= query.Limit {
				out.limitTruncated = true
				continue
			}
			appendMatched(batch[i])
		}
		_ = extraSlots
	}
}
