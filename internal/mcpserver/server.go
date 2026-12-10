package mcpserver

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/SamuelSupe/cloudinquire/internal/buildinfo"
	"github.com/SamuelSupe/cloudinquire/internal/cloudops"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/engine"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/probe"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

type Server struct {
	cfg        config.Config
	operations *cloudops.Operations
	registry   *provider.Registry
	probe      *probe.Runner
	readiness  *probe.Coordinator
	logger     *slog.Logger
	mcp        *mcp.Server
}

type ReadinessOutput struct {
	ProbeID    string     `json:"probe_id"`
	Status     string     `json:"status"`
	Cached     bool       `json:"cached"`
	ObservedAt time.Time  `json:"observed_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	Profiles   int        `json:"profiles"`
	Ready      int        `json:"ready"`
	Degraded   int        `json:"degraded"`
	NotReady   int        `json:"not_ready"`
}

func New(cfg config.Config, registry *provider.Registry, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	}
	queryEngine := engine.New(registry, cfg.Limits)
	operations := cloudops.New(registry, queryEngine, cfg.Limits, logger)
	probeRunner := probe.NewRunner(registry, queryEngine)
	probeRunner.SetConcurrency(cfg.Limits.Concurrency)
	probeRunner.SetMaxPageSize(cfg.Limits.MaxPageSize)
	probeTimeout := 15 * time.Second
	if cfg.Limits.MaxTimeout > 0 && cfg.Limits.MaxTimeout < probeTimeout {
		probeTimeout = cfg.Limits.MaxTimeout
	}
	s := &Server{cfg: cfg, registry: registry, operations: operations, probe: probeRunner, readiness: probe.NewCoordinator(probeRunner, time.Minute, probeTimeout), logger: logger}
	s.mcp = mcp.NewServer(&mcp.Implementation{
		Name:        "cloudinquire",
		Title:       "CloudInquire",
		Description: "Read-only queries for multi-cloud environments",
		WebsiteURL:  "https://github.com/SamuelSupe/cloudinquire",
		Version:     buildinfo.Version,
	}, &mcp.ServerOptions{Logger: logger})
	s.addTools()
	return s
}

func (s *Server) addTools() {
	mcp.AddTool(s.mcp, &mcp.Tool{Name: "cloud_help", Title: "Learn the cloud tools", Description: "Get structured, provider-aware guidance and safe examples before using the read-only cloud tools; omit topic to list help topics."}, func(_ context.Context, _ *mcp.CallToolRequest, input HelpInput) (*mcp.CallToolResult, HelpOutput, error) {
		result, err := s.help(input)
		return nil, result, err
	})
	addRowTool(s.mcp, &mcp.Tool{Name: "cloud_query", Title: "Query cloud environments", Description: "Primary interface for normal discovery: run the read-only multi-cloud pipeline DSL or continue an opaque cursor; use cloud_explain first for new queries."}, s.operations.Query)
	mcp.AddTool(s.mcp, &mcp.Tool{Name: "cloud_explain", Title: "Explain cloud query", Description: "Recommended before a new query: parse, validate, and plan the DSL without calling cloud APIs."}, func(ctx context.Context, _ *mcp.CallToolRequest, input cloudops.ExplainInput) (*mcp.CallToolResult, engine.ExplainResult, error) {
		result, err := s.operations.Explain(input)
		return nil, result, err
	})
	mcp.AddTool(s.mcp, &mcp.Tool{Name: "cloud_schema", Title: "Discover cloud query schema", Description: "Authoritative discovery for DSL fields, provider capabilities, native allow-lists, and registered typed read operations."}, func(_ context.Context, _ *mcp.CallToolRequest, input cloudops.SchemaInput) (*mcp.CallToolResult, cloudops.SchemaOutput, error) {
		result, err := s.operations.Schema(input)
		return nil, result, err
	})
	mcp.AddTool(s.mcp, &mcp.Tool{Name: "cloud_profiles", Title: "List cloud profiles", Description: "Show configured scope and credential configuration readiness without returning credentials or proving live cloud access."}, func(ctx context.Context, _ *mcp.CallToolRequest, input cloudops.ProfilesInput) (*mcp.CallToolResult, cloudops.ProfilesOutput, error) {
		result, err := s.operations.Profiles(ctx, input)
		return nil, result, err
	})
	addRowTool(s.mcp, &mcp.Tool{Name: "cloud_native_read", Title: "Run a registered cloud read", Description: "Use only when the DSL is insufficient: invoke one cloud_schema-registered typed read operation; arbitrary actions, URLs, and parameters are rejected."}, s.operations.NativeRead)
}

// The SDK applies output defaults by decoding dynamic rows into float64 and
// re-encoding them. Validate the typed row envelope directly on the hot path
// (avoiding a full json.Unmarshal + reflection tree walk over every cell) and
// transmit the original JSON in both MCP representations.
func addRowTool[In, Out any](server *mcp.Server, tool *mcp.Tool, read func(context.Context, In) (Out, error)) {
	schema, err := jsonschema.For[Out](nil)
	if err != nil {
		panic(err)
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		panic(err)
	}
	tool.OutputSchema = schema
	mcp.AddTool(server, tool, func(ctx context.Context, _ *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
		out, err := read(ctx, in)
		if err != nil {
			return nil, nil, err
		}
		return encodeRowToolOutput(out, resolved)
	})
}

func encodeRowToolOutput(out any, resolved *jsonschema.Resolved) (*mcp.CallToolResult, any, error) {
	raw, err := json.Marshal(out)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal tool output: %w", err)
	}
	if err := validateRowToolOutput(out, raw, resolved); err != nil {
		return nil, nil, fmt.Errorf("validate tool output: %w", err)
	}
	return &mcp.CallToolResult{StructuredContent: json.RawMessage(raw), Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}}, nil, nil
}

// validateRowToolOutput verifies output schema conformance without unmarshaling
// dynamic row trees for known compile-time typed outputs (QueryResult / NativeOutput).
// Because json.Marshal already validates finite JSON syntax and Go's type system
// enforces every non-Rows struct field, only dynamic row entries need inspection.
func validateRowToolOutput(out any, raw []byte, resolved *jsonschema.Resolved) error {
	switch v := out.(type) {
	case model.QueryResult:
		return validateRowSlice(v.Rows)
	case cloudops.NativeOutput:
		return validateRowSlice(v.Rows)
	default:
		var check any
		if err := json.Unmarshal(raw, &check); err != nil {
			return err
		}
		return resolved.Validate(check)
	}
}

func validateRowSlice(rows []map[string]any) error {
	for i, row := range rows {
		if row == nil {
			return fmt.Errorf("rows[%d] must be a JSON object, got null", i)
		}
	}
	return nil
}

func (s *Server) RunStdio(ctx context.Context) error { return s.mcp.Run(ctx, &mcp.StdioTransport{}) }

func (s *Server) RunHTTP(ctx context.Context) error {
	token := os.Getenv(s.cfg.Server.AuthTokenEnv)
	if token == "" {
		return fmt.Errorf("HTTP transport requires %s", s.cfg.Server.AuthTokenEnv)
	}
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s.mcp }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, Logger: s.logger, MaxRequestBodyBytes: 1 << 20, PropagateRequestCancellation: true})
	protection := http.NewCrossOriginProtection()
	for _, origin := range s.cfg.Server.AllowedOrigins {
		if err := protection.AddTrustedOrigin(origin); err != nil {
			return fmt.Errorf("allowed origin %q: %w", origin, err)
		}
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", bearer(token, hostGuard(s.cfg, protection.Handler(handler))))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.Handle("/readyz", bearer(token, hostGuard(s.cfg, protection.Handler(http.HandlerFunc(s.readyz)))))
	httpServer := &http.Server{Addr: s.cfg.Server.Listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 130 * time.Second, WriteTimeout: 130 * time.Second, IdleTimeout: 60 * time.Second}
	done := make(chan error, 1)
	go func() {
		err := httpServer.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
		return <-done
	}
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	report, err := s.readiness.Current(r.Context())
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": probe.StatusNotReady, "error_code": "probe_failed"})
		return
	}
	if report.Status == probe.StatusNotReady {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	output := ReadinessOutput{ProbeID: report.ProbeID, Status: report.Status, Cached: report.Cached, ObservedAt: report.ObservedAt, ExpiresAt: report.ExpiresAt, Profiles: len(report.Profiles)}
	for _, profile := range report.Profiles {
		switch profile.Status {
		case probe.StatusReady:
			output.Ready++
		case probe.StatusDegraded:
			output.Degraded++
		default:
			output.NotReady++
		}
	}
	_ = json.NewEncoder(w).Encode(output)
}

func bearer(token string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expected := sha256.Sum256([]byte("Bearer " + token))
		provided := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		if subtle.ConstantTimeCompare(expected[:], provided[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="cloudinquire"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
func hostGuard(cfg config.Config, next http.Handler) http.Handler {
	host, port, _ := net.SplitHostPort(cfg.Server.Listen)
	allowed := map[string]bool{net.JoinHostPort(host, port): true, net.JoinHostPort("localhost", port): true, net.JoinHostPort("127.0.0.1", port): true, net.JoinHostPort("::1", port): true}
	for _, item := range cfg.Server.AllowedHosts {
		allowed[strings.ToLower(item)] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowed[strings.ToLower(r.Host)] {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
