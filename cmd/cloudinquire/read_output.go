package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"

	"github.com/SamuelSupe/cloudinquire/internal/cloudops"
	"github.com/SamuelSupe/cloudinquire/internal/dsl"
	"github.com/SamuelSupe/cloudinquire/internal/engine"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

const readSchemaVersion = 1

type readScope struct {
	dsl.Scope
	Operation string `json:"operation,omitempty"`
}

type readError struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
}

func (e *readError) Error() string { return e.Code + ": " + e.Message }

type readMetadata struct {
	SchemaVersion int        `json:"schema_version"`
	Command       string     `json:"command"`
	Scope         readScope  `json:"scope"`
	Error         *readError `json:"error,omitempty"`
}

type readQueryReply struct {
	readMetadata
	RequestID string `json:"request_id"`
	model.QueryResult
}

type readNativeReply struct {
	readMetadata
	Status string `json:"status"`
	cloudops.NativeOutput
}

type readFailureReply struct {
	readMetadata
	RequestID string `json:"request_id"`
	Status    string `json:"status"`
}

type readInvocation struct {
	command string
	phase   string
	scope   readScope
}

func runReadCLI(ctx context.Context, command string, args []string, stdin io.Reader, stdout, stderr io.Writer, open func(string, *slog.Logger) (*cloudops.Operations, error)) error {
	call := readInvocation{command: command}
	result, err := call.execute(ctx, args, stdin, stderr, open)
	if errors.Is(err, flag.ErrHelp) {
		return printCLIHelp(stdout, []string{command})
	}
	if command == "query" || command == "native-read" {
		return call.writeReply(stdout, result, err)
	}
	if err != nil {
		return err
	}
	return encodeReadJSON(stdout, result)
}

func (call *readInvocation) writeReply(output io.Writer, result any, err error) error {
	meta := readMetadata{SchemaVersion: readSchemaVersion, Command: call.command, Scope: call.scope}
	var requestID string
	var reply any
	switch value := result.(type) {
	case model.QueryResult:
		requestID = value.QueryID
		if err == nil {
			if value.Status != "ok" {
				meta.Error = &readError{
					Code: "query_" + value.Status, Message: "query completed with status " + value.Status,
					Retryable: slices.ContainsFunc(value.Errors, func(item model.QueryError) bool { return item.Retryable }),
				}
			}
			reply = readQueryReply{readMetadata: meta, RequestID: requestID, QueryResult: value}
		}
	case cloudops.NativeOutput:
		requestID = value.RequestID
		if value.Provider != "" {
			meta.Scope.Providers = []model.Provider{value.Provider}
		}
		if err == nil {
			status := "ok"
			if issue := value.Incomplete; issue != nil {
				status = "partial"
				meta.Error = &readError{Code: issue.Code, Message: issue.Message, Retryable: issue.Retryable}
			}
			reply = readNativeReply{readMetadata: meta, Status: status, NativeOutput: value}
		}
	}
	var data []byte
	if reply != nil {
		data, err = json.MarshalIndent(reply, "", "  ")
		if err != nil {
			err = &provider.Error{Code: "invalid_provider_response", Message: "cloud result contains a value that cannot be represented as JSON"}
		}
	}
	if err != nil {
		if requestID == "" {
			requestID = engine.NewCorrelationID()
		}
		meta.Error = call.describeError(err)
		data, err = json.MarshalIndent(readFailureReply{readMetadata: meta, RequestID: requestID, Status: "failed"}, "", "  ")
		if err != nil {
			return err
		}
	}
	data = append(data, '\n')
	if n, err := output.Write(data); err != nil {
		return fmt.Errorf("write JSON result: %w", err)
	} else if n != len(data) {
		return io.ErrShortWrite
	}
	if meta.Error != nil {
		return meta.Error
	}
	return nil
}

func (call *readInvocation) describeError(err error) *readError {
	var requestErr *engine.RequestError
	if errors.As(err, &requestErr) {
		message := requestErr.Message
		switch requestErr.Code {
		case "invalid_query":
			message = "invalid DSL query. Check it with cloudinquire explain"
		case "invalid_parameters":
			if call.phase == "execution" {
				message = "invalid operation parameters. Check their schema with cloudinquire schema"
			}
		}
		return &readError{Code: requestErr.Code, Message: message}
	}
	switch call.phase {
	case "config":
		switch {
		case errors.Is(err, os.ErrNotExist):
			return &readError{Code: "config_not_found", Message: "configuration file does not exist"}
		case errors.Is(err, os.ErrPermission):
			return &readError{Code: "config_unreadable", Message: "configuration file cannot be read"}
		default:
			return &readError{Code: "invalid_config", Message: "configuration could not be loaded. Check it with cloudinquire validate-config"}
		}
	case "execution":
		code, retryable := engine.ProviderErrorDetails(err)
		message := "cloud read failed"
		var providerErr *provider.Error
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			message = "provider request deadline exceeded"
		case errors.Is(err, context.Canceled):
			message = "provider request canceled"
		case errors.As(err, &providerErr):
			message = providerErr.Message
		}
		return &readError{Code: code, Message: message, Retryable: retryable}
	default:
		var inputErr *os.PathError
		if errors.As(err, &inputErr) {
			return &readError{Code: "input_unreadable", Message: "input file could not be read"}
		}
		return &readError{Code: "invalid_arguments", Message: "invalid arguments or input. Run cloudinquire help " + call.command}
	}
}

func encodeReadJSON(output io.Writer, value any) error {
	encoder := json.NewEncoder(output)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return fmt.Errorf("write JSON result: %w", err)
	}
	return nil
}
