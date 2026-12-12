package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/dsl"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

type Engine struct {
	registry      *provider.Registry
	limits        config.Limits
	cursors       *CursorStore
	breaker       *targetBreaker
	providerSlots chan struct{}
	audit         AuditSink
	now           func() time.Time
}

type ExplainResult struct {
	Source           model.Source          `json:"source"`
	Profiles         []string              `json:"profiles"`
	Targets          []Target              `json:"targets"`
	Filter           string                `json:"filter,omitempty"`
	Pushdown         []string              `json:"pushdown,omitempty"`
	Residual         []string              `json:"residual,omitempty"`
	Fields           []string              `json:"fields,omitempty"`
	Limit            int                   `json:"limit"`
	Capabilities     []provider.Capability `json:"capabilities"`
	CapabilityErrors []string              `json:"capability_errors,omitempty"`
	IncludeBackups   bool                  `json:"include_backups,omitempty"`
	IncludePosture   bool                  `json:"include_posture,omitempty"`
}

const maxFilterErrors = 100
const maxProviderIssuesPerTarget = 100

type Target struct {
	Profile  string         `json:"profile"`
	Provider model.Provider `json:"provider"`
	Scope    string         `json:"scope,omitempty"`
	Region   string         `json:"region,omitempty"`
	regions  []string
}

func New(registry *provider.Registry, limits config.Limits) *Engine {
	concurrency := limits.Concurrency
	if concurrency < 1 {
		concurrency = 1
	}
	return &Engine{
		registry:      registry,
		limits:        limits,
		cursors:       NewCursorStore(limits.CursorTTL, 128),
		breaker:       newTargetBreaker(time.Now),
		providerSlots: make(chan struct{}, concurrency),
		now:           time.Now,
	}
}

func (e *Engine) Parse(input string) (dsl.Query, error) { return dsl.Parse(input, e.now().UTC()) }

// RequestError identifies a request rejected by the engine, including a
// completed query whose continuation cannot fit in the cursor store.
type RequestError struct {
	Code    string
	Message string
}

func (e *RequestError) Error() string { return e.Message }

func (e *Engine) Explain(query dsl.Query) (ExplainResult, error) {
	targets, problems := e.targets(query)
	result := ExplainResult{Source: query.Source, Profiles: targetProfiles(targets), Targets: targets, Filter: query.FilterText, Fields: query.Fields, Limit: query.Limit, Capabilities: e.registry.Capabilities(), CapabilityErrors: targetErrorMessages(problems)}
	result.IncludeBackups = query.IncludeBackups
	result.IncludePosture = query.IncludePosture
	capabilities := make(map[string]provider.Capability, len(result.Profiles))
	for _, c := range result.Capabilities {
		if c.Source == query.Source {
			capabilities[c.Profile] = c
		}
	}
	for _, profile := range result.Profiles {
		c, ok := capabilities[profile]
		switch {
		case !ok:
			result.CapabilityErrors = append(result.CapabilityErrors, fmt.Sprintf("profile %q does not advertise source %s", profile, query.Source))
		case c.Status != "available" && c.Status != "inventory":
			result.CapabilityErrors = append(result.CapabilityErrors, fmt.Sprintf("profile %q source %s: %s", profile, query.Source, c.Notes))
		case query.IncludeBackups && c.BackupOperation == "":
			result.CapabilityErrors = append(result.CapabilityErrors, fmt.Sprintf("profile %q does not support database backup history", profile))
		}
	}
	if query.Filter != nil {
		result.Residual = []string{query.Filter.String()}
		if query.Source == model.SourceMetrics {
			if selectors, ok := dsl.MetricSelectors(query.Filter); ok && len(selectors) > 0 {
				result.Pushdown = appendUnique(result.Pushdown, "where.metric")
			}
		}
	}
	if query.Range != nil {
		result.Pushdown = appendUnique(result.Pushdown, "range")
	}
	if query.Step > 0 {
		result.Pushdown = appendUnique(result.Pushdown, "step")
	}
	if len(query.Scope.Profiles) > 0 {
		result.Pushdown = append(result.Pushdown, "scope.profile")
	}
	if len(query.Scope.Providers) > 0 {
		result.Pushdown = append(result.Pushdown, "scope.provider")
	}
	if len(query.Scope.Accounts) > 0 {
		result.Pushdown = append(result.Pushdown, "scope.account")
	}
	if len(query.Scope.Regions) > 0 {
		for _, target := range targets {
			if target.Region == "" {
				result.Residual = appendUnique(result.Residual, "scope.region")
			} else {
				result.Pushdown = appendUnique(result.Pushdown, "scope.region")
			}
		}
	}
	if len(targets) > e.limits.MaxTargets {
		return result, fmt.Errorf("query expands to %d targets; maximum is %d", len(targets), e.limits.MaxTargets)
	}
	if err := e.validateTargetBudgets(len(targets)); err != nil {
		return result, err
	}
	return result, nil
}

func (e *Engine) Query(ctx context.Context, query dsl.Query, pageSize int) (model.QueryResult, error) {
	if pageSize <= 0 {
		pageSize = min(100, e.limits.MaxPageSize)
	}
	if pageSize > e.limits.MaxPageSize {
		return model.QueryResult{}, fmt.Errorf("page_size exceeds maximum %d", e.limits.MaxPageSize)
	}
	result, err := e.QueryAll(ctx, query)
	if err != nil || len(result.Rows) <= pageSize {
		return result, err
	}
	rows := result.Rows
	result.Rows = nil
	result.NextCursor = e.cursors.Put(cursorState{
		// A limited result can still share its backing array with discarded rows.
		rows: slices.Clone(rows[pageSize:]), base: result, pageSize: pageSize,
	})
	if result.NextCursor == "" {
		result.Status = "failed"
		result.Stats.Returned = 0
		return result, &RequestError{Code: "query_budget_exceeded", Message: "query exceeds the cursor storage budget. Select fewer fields or lower the limit"}
	}
	result.Rows = slices.Clone(rows[:pageSize])
	result.Stats.Returned = len(result.Rows)
	return result, nil
}

// QueryAll returns all rows within the query's scope and execution limits.
func (e *Engine) QueryAll(ctx context.Context, query dsl.Query) (model.QueryResult, error) {
	started := e.now()
	targets, targetErrors := e.targets(query)
	result := model.QueryResult{TargetProfiles: targetProfiles(targets)}
	if len(targets) == 0 {
		if len(targetErrors) > 0 {
			return model.QueryResult{}, &RequestError{Code: "no_executable_targets", Message: fmt.Sprintf("query has no executable targets: %s", strings.Join(targetErrorMessages(targetErrors), "; "))}
		}
		return model.QueryResult{}, &RequestError{Code: "no_executable_targets", Message: "query has no matching configured profiles"}
	}
	if len(targets) > e.limits.MaxTargets {
		return result, &RequestError{Code: "query_budget_exceeded", Message: fmt.Sprintf("query expands to %d targets; maximum is %d", len(targets), e.limits.MaxTargets)}
	}
	if err := e.validateTargetBudgets(len(targets)); err != nil {
		return result, &RequestError{Code: "query_budget_exceeded", Message: err.Error()}
	}
	result.QueryID = newID()
	_, reqBudgets := newSharedBudget(e.limits.MaxProviderRequests, len(targets))
	_, scanBudgets := newSharedBudget(e.limits.MaxScannedItems, len(targets))
	beforeDetail, afterDetail := query.Filter, dsl.Expr(nil)
	if query.IncludePosture || query.IncludeBackups {
		beforeDetail, afterDetail = splitInventoryFilter(query.Filter)
	}
	results := make([]targetResult, len(targets))
	var wg sync.WaitGroup
	for i, target := range targets {
		i, target := i, target
		wg.Go(func() {
			defer func() {
				if r := recover(); r != nil {
					results[i] = targetResult{
						target: target,
						err:    &provider.Error{Code: "internal_error", Message: "provider worker panicked"},
					}
				}
			}()
			results[i] = e.readTarget(ctx, result.QueryID, query, target, &reqBudgets[i], &scanBudgets[i], beforeDetail, afterDetail)
		})
	}
	wg.Wait()
	var rows []map[string]any
	coverage := model.Coverage{Planned: len(targets) + len(targetErrors), Failed: len(targetErrors)}
	errorsOut := targetErrors
	requests, scanned := 0, 0
	anyPageRead := false
	filterErrorCount := 0
	inputTruncated := false
	limitTruncated := false
	for _, result := range results {
		anyPageRead = anyPageRead || result.hasPage
		requests += result.page.Requests
		scanned += result.page.Scanned
		if result.err != nil {
			coverage.Failed++
			errorsOut = append(errorsOut, toQueryError(result.target, result.err))
		} else if len(result.issues) != 0 {
			coverage.Incomplete++
		} else {
			coverage.Succeeded++
		}
		if len(result.issues) != 0 {
			inputTruncated = true
			errorsOut = append(errorsOut, result.issues...)
			if result.omittedIssues > 0 {
				err := &provider.Error{Code: "provider_issues_truncated", Message: fmt.Sprintf("%d additional provider issues exceeded the per-target reporting limit", result.omittedIssues)}
				errorsOut = append(errorsOut, toQueryError(result.target, err))
			}
		}
		if result.inputTruncated {
			inputTruncated = true
		}
		if result.limitTruncated {
			limitTruncated = true
		}
		remaining := max(0, maxFilterErrors-filterErrorCount)
		for _, message := range result.filterErrors[:min(remaining, len(result.filterErrors))] {
			errorsOut = append(errorsOut, model.QueryError{Provider: result.target.Provider, Profile: result.target.Profile, Scope: result.target.Scope, Region: result.target.Region, Code: "filter_error", Message: message})
		}
		filterErrorCount += result.filterErrorCount
		rows = append(rows, result.page.Rows...)
	}
	if anyPageRead && coverage.Failed > 0 {
		inputTruncated = true
	}
	if filterErrorCount > maxFilterErrors {
		errorsOut = append(errorsOut, model.QueryError{Code: "filter_errors_truncated", Message: fmt.Sprintf("%d additional filter errors omitted after the %d-error limit", filterErrorCount-maxFilterErrors, maxFilterErrors)})
	}
	if anyPageRead && len(query.Aggregates) > 0 {
		var err error
		rows, err = aggregateRows(rows, query.Aggregates, query.GroupBy)
		if err != nil {
			return result, err
		}
	}
	if len(rows) > query.Limit {
		rows = sortTopRows(rows, query.Sort, query.Limit)
		limitTruncated = true
	} else {
		sortRows(rows, query.Sort)
	}
	rows = projectRows(rows, query.Fields)
	columns := inferColumns(rows, query.Fields)
	status := "ok"
	if !anyPageRead {
		status = "failed"
	} else if coverage.Failed > 0 || coverage.Incomplete > 0 || len(errorsOut) > 0 {
		status = "partial"
	}
	if len(rows) == 0 {
		rows = nil
	}
	truncated := inputTruncated || limitTruncated
	result.Status = status
	result.Columns = columns
	result.Rows = rows
	result.Coverage = coverage
	result.Errors = errorsOut
	result.Stats = model.QueryStats{
		Requests:       requests,
		Scanned:        scanned,
		Returned:       len(rows),
		Truncated:      truncated,
		InputTruncated: inputTruncated,
		LimitTruncated: limitTruncated,
		DurationMS:     e.now().Sub(started).Milliseconds(),
		ObservedAt:     e.now().UTC(),
	}
	return result, nil
}

func (e *Engine) Next(cursor string) (model.QueryResult, error) {
	if len(cursor) > 128 {
		return model.QueryResult{}, fmt.Errorf("cursor is invalid or expired")
	}
	result, ok := e.cursors.Next(cursor)
	if !ok {
		return model.QueryResult{}, fmt.Errorf("cursor is invalid or expired")
	}
	return result, nil
}

func (e *Engine) NativeRead(ctx context.Context, profile string, request provider.NativeRequest) (provider.Page, error) {
	return e.NativeReadWithID(ctx, newID(), profile, request)
}

func (e *Engine) NativeReadWithID(ctx context.Context, correlationID, profile string, request provider.NativeRequest) (provider.Page, error) {
	adapter, ok := e.registry.Get(profile)
	if !ok {
		return provider.Page{}, &RequestError{Code: "unknown_profile", Message: fmt.Sprintf("unknown profile %q", profile)}
	}
	if request.Limit <= 0 {
		request.Limit = min(100, e.limits.MaxPageSize)
	}
	if request.Limit > e.limits.MaxPageSize {
		return provider.Page{}, &RequestError{Code: "invalid_arguments", Message: fmt.Sprintf("page size exceeds maximum %d", e.limits.MaxPageSize)}
	}
	var selected *provider.Operation
	for _, operation := range adapter.Operations() {
		if operation.Name == request.Operation {
			selected = &operation
			break
		}
	}
	if selected == nil {
		return provider.Page{}, &RequestError{Code: "operation_not_registered", Message: fmt.Sprintf("operation %q is not registered for profile %q", request.Operation, profile)}
	}
	if err := selected.ValidateParams(request.Params); err != nil {
		return provider.Page{}, &RequestError{Code: "invalid_parameters", Message: err.Error()}
	}
	select {
	case e.providerSlots <- struct{}{}:
		defer func() { <-e.providerSlots }()
	case <-ctx.Done():
		return provider.Page{}, ctx.Err()
	}
	if correlationID == "" {
		correlationID = newID()
	}
	budget := min(max(3, selected.RequestsPerRead), e.limits.MaxProviderRequests)
	if selected.CollectsProviderPages {
		budget = e.limits.MaxProviderRequests
	}
	page, requests, err := e.readPageGuarded(ctx, profile, request.Region, request.Operation, budget, selected.RequestsPerRead, func(requestBudget int) (provider.Page, error) {
		request.RequestBudget = requestBudget
		page, err := adapter.NativeRead(ctx, request)
		if err == nil && request.PageToken != "" && page.NextToken == request.PageToken {
			return page, &provider.Error{Code: "invalid_provider_response", Operation: request.Operation, Message: "provider returned a repeated pagination cursor"}
		}
		return page, err
	}, func(attempt int, page provider.Page, err error, started time.Time) {
		e.recordAudit(ctx, AuditEvent{CorrelationID: correlationID, Provider: adapter.Provider(), Profile: profile, Source: sourceForOperation(adapter, request.Operation), Operation: request.Operation, Scope: scopeForNative(request.Params), Region: request.Region, Attempt: attempt}, page, err, started)
	})
	page.Requests = requests
	if page.Incomplete != nil {
		issue := *page.Incomplete
		issue.Operation = request.Operation
		issue.Message = sanitizeError(issue.Message)
		page.Incomplete = &issue
	}
	if err == nil {
		return page, nil
	}
	if canceled := ctx.Err(); canceled != nil {
		return page, canceled
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return page, err
	}
	var providerErr *provider.Error
	if errors.As(err, &providerErr) {
		return page, &provider.Error{Code: providerErr.Code, Message: sanitizeError(providerErr.Message), Operation: providerErr.Operation, ResourceID: providerErr.ResourceID, Retryable: providerErr.Retryable}
	}
	return page, errors.New(sanitizeError(err.Error()))
}

func (e *Engine) validateTargetBudgets(targets int) error {
	if targets > e.limits.MaxProviderRequests {
		return fmt.Errorf("query expands to %d targets; provider request budget is %d", targets, e.limits.MaxProviderRequests)
	}
	if targets > e.limits.MaxScannedItems {
		return fmt.Errorf("query expands to %d targets; scanned item budget is %d", targets, e.limits.MaxScannedItems)
	}
	return nil
}

func (e *Engine) targets(query dsl.Query) ([]Target, []model.QueryError) {
	wantedProfiles := query.Scope.Profiles
	if len(wantedProfiles) == 0 {
		wantedProfiles = e.registry.Profiles()
	}
	var targets []Target
	var problems []model.QueryError
	for _, name := range wantedProfiles {
		adapter, ok := e.registry.Get(name)
		if !ok {
			problems = append(problems, model.QueryError{Profile: name, Code: "target_skipped", Message: fmt.Sprintf("profile %q is not configured", name)})
			continue
		}
		if len(query.Scope.Providers) > 0 && !slices.Contains(query.Scope.Providers, adapter.Provider()) {
			continue
		}
		regions := append([]string(nil), query.Scope.Regions...)
		if resolver, ok := adapter.(interface {
			TargetRegions(model.Source, []string) ([]string, error)
		}); ok {
			resolved, err := resolver.TargetRegions(query.Source, regions)
			if err != nil {
				problems = append(problems, model.QueryError{Provider: adapter.Provider(), Profile: name, Code: "target_skipped",
					Message: fmt.Sprintf("profile %q: %s", name, sanitizeError(err.Error()))})
				continue
			}
			regions = resolved
		} else {
			if query.Source == model.SourceCosts {
				regions = []string{""}
			}
			if len(regions) == 0 {
				if configured, ok := adapter.(interface{ ConfiguredRegions() []string }); ok {
					regions = configured.ConfiguredRegions()
				}
				if len(regions) == 0 {
					regions = []string{""}
				}
			}
		}
		scopes := query.Scope.Accounts
		if len(scopes) == 0 {
			if configured, ok := adapter.(interface {
				ConfiguredScopesFor(model.Source) []string
			}); ok {
				scopes = configured.ConfiguredScopesFor(query.Source)
			} else if configured, ok := adapter.(interface{ ConfiguredScopes() []string }); ok {
				scopes = configured.ConfiguredScopes()
			}
			if len(scopes) == 0 {
				scopes = []string{""}
			}
		}
		for _, region := range regions {
			for _, scope := range scopes {
				targets = append(targets, Target{Profile: name, Provider: adapter.Provider(), Scope: scope, Region: region, regions: query.Scope.Regions})
				if len(targets) > e.limits.MaxTargets {
					return targets, problems
				}
			}
		}
	}
	return targets, problems
}

func targetErrorMessages(problems []model.QueryError) []string {
	var messages []string
	for _, problem := range problems {
		messages = append(messages, problem.Message)
	}
	return messages
}

func targetProfiles(targets []Target) []string {
	var profiles []string
	for _, target := range targets {
		profiles = appendUnique(profiles, target.Profile)
	}
	return profiles
}

func rowMatchesRegions(row map[string]any, regions []string) bool {
	if len(regions) == 0 || slices.Contains(regions, "*") {
		return true
	}
	region, _ := row["region"].(string)
	return slices.Contains(regions, region)
}

func appendUnique(values []string, value string) []string {
	if slices.Contains(values, value) {
		return values
	}
	return append(values, value)
}

func toQueryError(target Target, err error) model.QueryError {
	if errors.Is(err, context.DeadlineExceeded) {
		return model.QueryError{Provider: target.Provider, Profile: target.Profile, Scope: target.Scope, Region: target.Region, Code: "timeout", Message: "provider request deadline exceeded", Retryable: true}
	}
	if errors.Is(err, context.Canceled) {
		return model.QueryError{Provider: target.Provider, Profile: target.Profile, Scope: target.Scope, Region: target.Region, Code: "canceled", Message: "provider request canceled"}
	}
	result := model.QueryError{Provider: target.Provider, Profile: target.Profile, Scope: target.Scope, Region: target.Region, Code: "provider_error", Message: sanitizeError(err.Error())}
	var pe *provider.Error
	if errors.As(err, &pe) {
		result.Code, result.Message, result.Operation, result.Retryable = safeAuditCode(pe.Code), sanitizeError(pe.Message), pe.Operation, pe.Retryable
		result.ResourceID = pe.ResourceID
	}
	return result
}

func sanitizeError(message string) string {
	lower := strings.ToLower(message)
	for _, marker := range []string{"secret", "token", "password", "credential", "connection_string", "access_key", "access key", "accesskey", "private key", "authorization", "signature"} {
		if strings.Contains(lower, marker) {
			return "provider returned a sensitive error; details were redacted"
		}
	}
	return truncateUTF8(message, 512, "…")
}

// truncateUTF8 shortens s to at most maxBytes without splitting a multi-byte UTF-8 rune.
func truncateUTF8(s string, maxBytes int, suffix string) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		cut = i
	}
	return s[:cut] + suffix
}

type attemptObserver func(attempt int, page provider.Page, err error, started time.Time)

func readPageWithRetry(ctx context.Context, maxRequests, minReadRequests int, read func(requestBudget int) (provider.Page, error), observer attemptObserver) (provider.Page, int, error) {
	return readPageWithPolicy(ctx, nil, "", "", maxRequests, minReadRequests, nil, read, observer)
}

func (e *Engine) readPageGuarded(ctx context.Context, profile, region, operation string, maxRequests, minReadRequests int, read func(requestBudget int) (provider.Page, error), observer attemptObserver) (provider.Page, int, error) {
	// Recover at the attempt boundary so the audit, budget and earlier pages survive an SDK panic.
	guarded := func(budget int) (page provider.Page, err error) {
		defer func() {
			if recover() != nil {
				err = &provider.Error{Code: "internal_error", Operation: operation, Message: "provider read panicked"}
			}
		}()
		return read(budget)
	}
	return readPageWithPolicy(ctx, e.breaker, profile, region, maxRequests, minReadRequests, equalJitter, guarded, observer)
}

const maxReadAttempts = 3

func readPageWithPolicy(ctx context.Context, breaker *targetBreaker, profile, region string, maxRequests, minReadRequests int, jitter func(time.Duration) time.Duration, read func(requestBudget int) (provider.Page, error), observer attemptObserver) (provider.Page, int, error) {
	if maxRequests < 1 {
		maxRequests = 1
	}
	requests := 0
	attempt := 0
	for {
		if err := ctx.Err(); err != nil {
			return provider.Page{}, requests, err
		}
		if breaker != nil {
			if err := breaker.Wait(ctx, profile, region); err != nil {
				return provider.Page{}, requests, err
			}
		}
		attempt++
		started := time.Now()
		page, err := read(maxRequests - requests)
		if err != nil && ctx.Err() != nil {
			// SDKs may wrap cancellation as a retryable transport failure.
			err = ctx.Err()
		}
		if observer != nil {
			observer(attempt, page, err, started)
		}
		requests += max(1, page.Requests)
		if err == nil {
			if breaker != nil {
				breaker.RecordSuccess(profile, region)
			}
			return page, requests, nil
		}
		var providerErr *provider.Error
		if !errors.As(err, &providerErr) || !providerErr.Retryable {
			return page, requests, err
		}
		if breaker != nil {
			breaker.RecordRetryable(profile, region, providerErr.Code)
		}
		if attempt >= maxReadAttempts || requests+max(max(1, minReadRequests), page.Requests) > maxRequests {
			return page, requests, err
		}
		delay := min(time.Second, 100*time.Millisecond<<min(attempt-1, 4))
		if jitter != nil {
			delay = jitter(delay)
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return provider.Page{}, requests, ctx.Err()
		case <-timer.C:
		}
	}
}

func newID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func NewCorrelationID() string { return newID() }
