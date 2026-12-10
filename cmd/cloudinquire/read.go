package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/cloudops"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/engine"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

const maxNativeParamsBytes = 1 << 20

func openCloudOperations(path string, logger *slog.Logger) (*cloudops.Operations, error) {
	var cfg config.Config
	var err error
	if path == "" {
		cfg, err = load("")
	} else {
		cfg, err = config.LoadRequired(path)
	}
	if err != nil {
		return nil, err
	}
	registry, err := provider.FromConfig(cfg)
	if err != nil {
		return nil, err
	}
	return cloudops.New(registry, engine.New(registry, cfg.Limits), cfg.Limits, logger), nil
}

func (call *readInvocation) execute(ctx context.Context, args []string, stdin io.Reader, stderr io.Writer, open func(string, *slog.Logger) (*cloudops.Operations, error)) (any, error) {
	command := call.command
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", "", "configuration file path")

	var providerName, source, kind, queryFile, params, paramsFile string
	var timeout time.Duration
	var native cloudops.NativeInput
	switch command {
	case "profiles", "schema":
		flags.StringVar(&providerName, "provider", "", "filter by cloud provider")
		if command == "schema" {
			flags.StringVar(&source, "source", "", "filter by DSL source")
			flags.StringVar(&kind, "kind", "", "filter by resource kind")
		}
	case "query", "explain":
		flags.StringVar(&queryFile, "file", "", "DSL file path or - for standard input")
		if command == "query" {
			flags.DurationVar(&timeout, "timeout", 0, "override the configured query timeout")
		}
	case "native-read":
		flags.StringVar(&native.Profile, "profile", "", "configured profile name")
		flags.StringVar(&native.Operation, "operation", "", "registered read-only operation")
		flags.StringVar(&native.Region, "region", "", "operation region")
		flags.StringVar(&native.Cursor, "cursor", "", "continuation from the previous native result")
		flags.IntVar(&native.PageSize, "page-size", 0, "rows requested per page")
		flags.StringVar(&params, "params", "", "operation parameters as a JSON object")
		flags.StringVar(&paramsFile, "params-file", "", "JSON file path or - for standard input")
	default:
		return nil, fmt.Errorf("unknown read command %q", command)
	}

	if err := flags.Parse(args); err != nil {
		return nil, err
	}
	specified := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { specified[f.Name] = true })
	if specified["config"] && *configPath == "" {
		return nil, fmt.Errorf("--config path is empty")
	}

	var dsl string
	switch command {
	case "query", "explain":
		if specified["timeout"] && timeout <= 0 {
			return nil, &engine.RequestError{Code: "invalid_timeout", Message: "--timeout must be positive"}
		}
		var err error
		dsl, err = readDSL(flags.Args(), queryFile, specified["file"], stdin)
		if err != nil {
			return nil, err
		}
	default:
		if flags.NArg() != 0 {
			return nil, fmt.Errorf("%s does not accept positional arguments", command)
		}
	}
	if command == "native-read" {
		if err := native.Validate(); err != nil {
			return nil, &engine.RequestError{Code: "invalid_arguments", Message: err.Error()}
		}
		call.scope.Profiles = []string{native.Profile}
		call.scope.Operation = native.Operation
		if native.Region != "" {
			call.scope.Regions = []string{native.Region}
		}
		if specified["params"] && specified["params-file"] {
			return nil, fmt.Errorf("provide either --params or --params-file")
		}
		if specified["params"] || specified["params-file"] {
			if len(params) > maxNativeParamsBytes {
				return nil, fmt.Errorf("native parameters exceed %d bytes", maxNativeParamsBytes)
			}
			data := []byte(params)
			if specified["params-file"] {
				var err error
				data, err = readCLIFile(paramsFile, stdin, maxNativeParamsBytes)
				if err != nil {
					return nil, err
				}
			}
			if err := json.Unmarshal(data, &native.Params); err != nil || native.Params == nil {
				return nil, &engine.RequestError{Code: "invalid_parameters", Message: "native parameters must be a single JSON object"}
			}
		}
	}

	call.phase = "config"
	ops, err := open(*configPath, slog.New(slog.NewJSONHandler(stderr, nil)))
	if err != nil {
		return nil, err
	}
	call.phase = "execution"
	var result any
	switch command {
	case "profiles":
		result, err = ops.Profiles(ctx, cloudops.ProfilesInput{Provider: model.Provider(providerName)})
	case "schema":
		result, err = ops.Schema(cloudops.SchemaInput{Provider: model.Provider(providerName), Source: model.Source(source), Kind: kind})
	case "explain":
		result, err = ops.Explain(cloudops.ExplainInput{Query: dsl})
	case "query", "native-read":
		// Only provider execution handles cancellation. Input and output retain normal terminal behavior.
		ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		stopOnCancel := context.AfterFunc(ctx, stop)
		if command == "query" {
			query, scope, queryErr := ops.QueryAll(ctx, dsl, timeout)
			call.scope.Scope = scope
			result, err = query, queryErr
		} else {
			result, err = ops.NativeRead(ctx, native)
		}
		stopOnCancel()
		stop()
	}
	return result, err
}

func readDSL(args []string, file string, fromFile bool, stdin io.Reader) (string, error) {
	var input string
	switch {
	case len(args) == 1 && !fromFile:
		input = args[0]
	case len(args) == 0 && fromFile:
		data, err := readCLIFile(file, stdin, cloudops.MaxDSLBytes)
		if err != nil {
			return "", err
		}
		input = string(data)
	default:
		return "", fmt.Errorf("provide exactly one DSL argument or --file PATH")
	}
	if len(input) > cloudops.MaxDSLBytes {
		return "", fmt.Errorf("DSL exceeds %d bytes", cloudops.MaxDSLBytes)
	}
	if strings.TrimSpace(input) == "" {
		return "", fmt.Errorf("DSL is empty")
	}
	return input, nil
}

func readCLIFile(path string, stdin io.Reader, maxBytes int) ([]byte, error) {
	reader := stdin
	if path != "-" {
		if path == "" {
			return nil, fmt.Errorf("input file path is empty")
		}
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		reader = file
	}
	data, err := io.ReadAll(io.LimitReader(reader, int64(maxBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("input exceeds %d bytes", maxBytes)
	}
	return bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), nil
}
