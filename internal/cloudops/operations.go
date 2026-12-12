// Package cloudops exposes cloud reads and discovery independently of their transport.
package cloudops

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/dsl"
	"github.com/SamuelSupe/cloudinquire/internal/engine"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

const MaxDSLBytes = 64 << 10

type Operations struct {
	registry *provider.Registry
	engine   *engine.Engine
	limits   config.Limits
	logger   *slog.Logger
}

func New(registry *provider.Registry, queryEngine *engine.Engine, limits config.Limits, logger *slog.Logger) *Operations {
	queryEngine.SetAuditSink(engine.NewSlogAuditSink(logger))
	return &Operations{registry: registry, engine: queryEngine, limits: limits, logger: logger}
}

type QueryInput struct {
	Query     string `json:"query,omitempty" jsonschema:"New pipeline DSL query; mutually exclusive with cursor"`
	Cursor    string `json:"cursor,omitempty" jsonschema:"Opaque cursor returned by a previous cloud_query call"`
	PageSize  int    `json:"page_size,omitempty" jsonschema:"Rows returned per call, default 100 and maximum 500"`
	TimeoutMS int    `json:"timeout_ms,omitempty" jsonschema:"Provider execution timeout in milliseconds, default 30000 and maximum 120000"`
}

type ExplainInput struct {
	Query string `json:"query" jsonschema:"Pipeline DSL query to parse and explain"`
}
type SchemaInput struct {
	Source   model.Source   `json:"source,omitempty"`
	Provider model.Provider `json:"provider,omitempty"`
	Kind     string         `json:"kind,omitempty"`
}
type ProfilesInput struct {
	Provider model.Provider `json:"provider,omitempty"`
}
type NativeInput struct {
	Profile   string         `json:"profile" jsonschema:"Configured profile name"`
	Operation string         `json:"operation" jsonschema:"Registered read-only operation identifier"`
	Region    string         `json:"region,omitempty"`
	Params    map[string]any `json:"params,omitempty" jsonschema:"Parameters validated by the registered operation"`
	Cursor    string         `json:"cursor,omitempty"`
	PageSize  int            `json:"page_size,omitempty"`
}

type SchemaOutput struct {
	Providers        []model.Provider                                  `json:"providers"`
	Sources          []model.Source                                    `json:"sources"`
	Domains          []string                                          `json:"domains"`
	ResourceKinds    []string                                          `json:"resource_kinds"`
	Fields           []string                                          `json:"fields"`
	NativeFields     map[string][]string                               `json:"native_fields"`
	Operators        []string                                          `json:"operators"`
	Stages           []string                                          `json:"stages"`
	CapabilityMatrix []provider.Capability                             `json:"capability_matrix"`
	Capabilities     []provider.Capability                             `json:"profile_capabilities"`
	Operations       []provider.Operation                              `json:"operations"`
	ResourcePosture  map[model.Provider][]provider.ResourcePostureSpec `json:"resource_posture,omitempty"`
	EvidenceStates   map[string]string                                 `json:"evidence_states"`
}
type ProfilesOutput struct {
	Profiles []model.ProfileStatus `json:"profiles"`
}
type NativeOutput struct {
	RequestID  string            `json:"request_id"`
	Rows       []map[string]any  `json:"rows"`
	NextCursor string            `json:"next_cursor,omitempty"`
	Scanned    int               `json:"scanned"`
	Requests   int               `json:"requests"`
	Provider   model.Provider    `json:"-"`
	Incomplete *model.QueryError `json:"incomplete,omitempty"`
}

func (s *Operations) Query(ctx context.Context, input QueryInput) (model.QueryResult, error) {
	if len(input.Query) > MaxDSLBytes || len(input.Cursor) > 128 {
		return model.QueryResult{}, fmt.Errorf("query or cursor exceeds the allowed size")
	}
	hasCursor := strings.TrimSpace(input.Cursor) != ""
	if (strings.TrimSpace(input.Query) != "") == hasCursor {
		return model.QueryResult{}, fmt.Errorf("provide exactly one of query or cursor")
	}
	if hasCursor {
		if input.PageSize != 0 || input.TimeoutMS != 0 {
			return model.QueryResult{}, fmt.Errorf("cursor continuation accepts only cursor")
		}
		started := time.Now()
		result, err := s.engine.Next(input.Cursor)
		status := result.Status
		if err != nil {
			status = "failed"
		}
		s.logger.Info("cloud query cursor", slog.String("query_id", result.QueryID), slog.String("operation", "cloud_query_cursor"), slog.String("status", status), slog.Int("rows", len(result.Rows)), slog.Duration("duration", time.Since(started)))
		return result, err
	}
	if input.PageSize < 0 {
		return model.QueryResult{}, fmt.Errorf("page_size cannot be negative")
	}
	if input.TimeoutMS < 0 {
		return model.QueryResult{}, fmt.Errorf("timeout_ms cannot be negative")
	}
	query, err := s.engine.Parse(input.Query)
	if err != nil {
		return model.QueryResult{}, err
	}
	timeout := s.limits.DefaultTimeout
	if input.TimeoutMS > 0 {
		if int64(input.TimeoutMS) > s.limits.MaxTimeout.Milliseconds() {
			return model.QueryResult{}, fmt.Errorf("timeout_ms exceeds maximum %d", s.limits.MaxTimeout.Milliseconds())
		}
		timeout = time.Duration(input.TimeoutMS) * time.Millisecond
	}
	if timeout > s.limits.MaxTimeout {
		return model.QueryResult{}, fmt.Errorf("timeout_ms exceeds maximum %d", s.limits.MaxTimeout.Milliseconds())
	}
	return s.executeQuery(ctx, query, timeout, input.PageSize, false)
}

func (s *Operations) QueryAll(ctx context.Context, input string, timeout time.Duration) (model.QueryResult, dsl.Scope, error) {
	if len(input) > MaxDSLBytes {
		return model.QueryResult{}, dsl.Scope{}, &engine.RequestError{Code: "invalid_query", Message: "query exceeds the allowed size"}
	}
	query, err := s.engine.Parse(input)
	if err != nil {
		return model.QueryResult{}, dsl.Scope{}, &engine.RequestError{Code: "invalid_query", Message: err.Error()}
	}
	if timeout == 0 {
		timeout = s.limits.DefaultTimeout
	}
	if timeout < 0 || timeout > s.limits.MaxTimeout {
		return model.QueryResult{}, query.Scope, &engine.RequestError{Code: "invalid_timeout", Message: fmt.Sprintf("--timeout must be positive and at most %s", s.limits.MaxTimeout)}
	}
	result, err := s.executeQuery(ctx, query, timeout, 0, true)
	if len(query.Scope.Profiles) == 0 {
		query.Scope.Profiles = result.TargetProfiles
	}
	return result, query.Scope, err
}

func (s *Operations) executeQuery(ctx context.Context, query dsl.Query, timeout time.Duration, pageSize int, all bool) (model.QueryResult, error) {
	queryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	started := time.Now()
	var result model.QueryResult
	var err error
	if all {
		result, err = s.engine.QueryAll(queryCtx, query)
	} else {
		result, err = s.engine.Query(queryCtx, query, pageSize)
	}
	status := result.Status
	if err != nil {
		status = "failed"
	}
	s.logger.Info("cloud query", slog.String("query_id", result.QueryID), slog.String("profiles", strings.Join(result.TargetProfiles, ",")), slog.String("operation", "cloud_query"), slog.String("status", status), slog.Int("rows", len(result.Rows)), slog.Duration("duration", time.Since(started)))
	return result, err
}

func (s *Operations) Explain(input ExplainInput) (engine.ExplainResult, error) {
	if len(input.Query) > MaxDSLBytes {
		return engine.ExplainResult{}, fmt.Errorf("query exceeds the allowed size")
	}
	query, err := s.engine.Parse(input.Query)
	if err != nil {
		return engine.ExplainResult{}, err
	}
	return s.engine.Explain(query)
}

func (s *Operations) Schema(input SchemaInput) (SchemaOutput, error) {
	if len(input.Kind) > 256 {
		return SchemaOutput{}, fmt.Errorf("kind exceeds the allowed size")
	}
	if input.Source != "" && !slices.Contains(model.Sources, input.Source) {
		return SchemaOutput{}, fmt.Errorf("unsupported source %q", input.Source)
	}
	if input.Provider != "" && !slices.Contains(model.Providers, input.Provider) {
		return SchemaOutput{}, fmt.Errorf("unsupported provider %q", input.Provider)
	}
	if input.Kind != "" && !slices.Contains(provider.CoreKinds, input.Kind) {
		return SchemaOutput{}, fmt.Errorf("unsupported kind %q", input.Kind)
	}
	omit := func(c provider.Capability) bool {
		return (input.Provider != "" && c.Provider != input.Provider) ||
			(input.Source != "" && c.Source != input.Source) ||
			(input.Kind != "" && !slices.Contains(c.Kinds, input.Kind))
	}
	matrix := slices.DeleteFunc(provider.BaselineCapabilities(), omit)
	capabilities := slices.DeleteFunc(s.registry.Capabilities(), omit)
	operations := s.registry.Operations()
	if input.Provider != "" {
		operations = slices.DeleteFunc(operations, func(op provider.Operation) bool { return op.Provider != input.Provider })
	}
	posture := map[model.Provider][]provider.ResourcePostureSpec{}
	if input.Source == "" || input.Source == model.SourceResources || input.Source == model.SourceIAM {
		for _, cloud := range model.Providers {
			if input.Provider != "" && input.Provider != cloud {
				continue
			}
			for _, spec := range provider.ResourcePostureCoverage(cloud) {
				if (input.Source == "" || input.Source == spec.Source) && (input.Kind == "" || input.Kind == spec.Kind) {
					posture[cloud] = append(posture[cloud], spec)
				}
			}
		}
	}
	return SchemaOutput{Providers: model.Providers, Sources: model.Sources, Domains: provider.CoreDomains, ResourceKinds: provider.CoreKinds, Fields: commonFields(), NativeFields: nativeFields(input.Provider), Operators: []string{"==", "!=", ">", ">=", "<", "<=", "in", "contains", "starts_with", "ends_with", "exists", "and", "or", "not"}, Stages: []string{"scope", "where", "range", "step", "include native", "include backups", "include posture", "fields", "summarize", "sort", "limit"}, CapabilityMatrix: matrix, Capabilities: capabilities, Operations: operations, ResourcePosture: posture, EvidenceStates: map[string]string{
		"collected":                    "Provider evidence established the reported value, including false, zero or an empty collection.",
		"not_configured":               "The provider explicitly reported no configuration at the requested scope.",
		"not_applicable":               "The setting does not apply to the observed resource or mode.",
		"not_collected":                "This read did not collect evidence for the setting.",
		"unavailable":                  "The read could not establish the value.",
		"permission_denied":            "Authorization prevented the read.",
		"no_successful_backup":         "The fully enumerated backup source contained no qualifying successful backup.",
		"no_successful_backup_in_plan": "The fully enumerated plan associations contained no successful backup consistency timestamp.",
	}}, nil
}

func (s *Operations) Profiles(ctx context.Context, input ProfilesInput) (ProfilesOutput, error) {
	if input.Provider != "" && !slices.Contains(model.Providers, input.Provider) {
		return ProfilesOutput{}, fmt.Errorf("unsupported provider %q", input.Provider)
	}
	return ProfilesOutput{Profiles: s.registry.Statuses(ctx, input.Provider)}, nil
}

func (input NativeInput) Validate() error {
	if strings.TrimSpace(input.Profile) == "" || strings.TrimSpace(input.Operation) == "" {
		return fmt.Errorf("profile and operation are required")
	}
	if len(input.Profile) > 256 || len(input.Operation) > 256 || len(input.Region) > 256 || len(input.Cursor) > 8192 {
		return fmt.Errorf("native read input exceeds the allowed size")
	}
	if input.PageSize < 0 {
		return fmt.Errorf("page_size cannot be negative")
	}
	return nil
}

func (s *Operations) NativeRead(ctx context.Context, input NativeInput) (NativeOutput, error) {
	if err := input.Validate(); err != nil {
		return NativeOutput{}, err
	}
	nativeCtx, cancel := context.WithTimeout(ctx, s.limits.DefaultTimeout)
	defer cancel()
	started := time.Now()
	requestID := engine.NewCorrelationID()
	output := NativeOutput{RequestID: requestID}
	if adapter, ok := s.registry.Get(input.Profile); ok {
		output.Provider = adapter.Provider()
	}
	page, err := s.engine.NativeReadWithID(nativeCtx, requestID, input.Profile, provider.NativeRequest{Operation: input.Operation, Region: input.Region, Params: input.Params, PageToken: input.Cursor, Limit: input.PageSize})
	status := "ok"
	if err != nil {
		status = "failed"
		s.logger.Info("cloud native read", slog.String("request_id", requestID), slog.String("profile", input.Profile), slog.String("operation", input.Operation), slog.String("status", status), slog.Int("rows", 0), slog.Duration("duration", time.Since(started)))
		return output, err
	}
	if issue := page.Incomplete; issue != nil {
		status = "partial"
		output.Incomplete = &model.QueryError{Provider: output.Provider, Profile: input.Profile, Region: input.Region, Operation: input.Operation, ResourceID: issue.ResourceID, Code: issue.Code, Message: issue.Message, Retryable: issue.Retryable}
	}
	s.logger.Info("cloud native read", slog.String("request_id", requestID), slog.String("profile", input.Profile), slog.String("operation", input.Operation), slog.String("status", status), slog.Int("rows", len(page.Rows)), slog.Duration("duration", time.Since(started)))
	output.Rows, output.NextCursor, output.Scanned, output.Requests = page.Rows, page.NextToken, page.Scanned, page.Requests
	return output, nil
}

func nativeFields(selected model.Provider) map[string][]string {
	result := make(map[string][]string, len(model.NativeFields))
	for cloud, fields := range model.NativeFields {
		if selected == "" || cloud == selected {
			result[string(cloud)] = slices.Clone(fields)
		}
	}
	return result
}
func commonFields() []string {
	return []string{"provider", "profile", "domain", "service", "kind", "id", "name", "scope.organization_id", "scope.tenant_id", "scope.account_id", "scope.project_id", "scope.subscription_id", "scope.resource_group_id", "region", "zone", "state", "tags[\"key\"]", "created_at", "updated_at", "observed_at", "attributes", "native", "metric", "timestamp", "value", "unit", "dimensions", "date", "amount", "currency", "principal", "principal_type", "resource_id", "roles", "actions", "effect", "condition"}
}
