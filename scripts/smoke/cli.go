package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
)

func cliSmoke(root string) error {
	dir, err := os.MkdirTemp("", "mcpcloud-cli-smoke-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	run := func(args ...string) *exec.Cmd {
		command := cmd(args...)
		command.Dir = dir
		command.Env = []string{
			"HOME=" + dir, "USERPROFILE=" + dir, "PATH=" + os.Getenv("PATH"),
			"SYSTEMROOT=" + os.Getenv("SYSTEMROOT"), "WINDIR=" + os.Getenv("WINDIR"),
		}
		return command
	}

	help, err := stdoutOnly(run("help"))
	if err != nil || !strings.Contains(string(help), "Quick start") {
		return fmt.Errorf("offline CLI help failed: %v", err)
	}
	for _, alias := range []struct{ topic, command string }{
		{command: "--help"},
		{topic: "profiles", command: "profiles"},
		{topic: "schema", command: "schema"},
		{topic: "explain", command: "explain"},
		{topic: "query", command: "query"},
		{topic: "native-read", command: "native-read"},
	} {
		expected := help
		args := []string{alias.command}
		if alias.topic != "" {
			expected, err = stdoutOnly(run("help", alias.topic))
			if err != nil {
				return err
			}
			args = append(args, "--help")
		}
		output, err := stdoutOnly(run(args...))
		if err != nil || !bytes.Equal(output, expected) {
			return fmt.Errorf("unexpected help alias output for %v: %v", args, err)
		}
	}
	for _, topic := range []string{"setup", "errors"} {
		if _, err := stdoutOnly(run("help", topic)); err != nil {
			return err
		}
	}
	var diagnostics bytes.Buffer
	unknown := run("help", "unknown-topic")
	unknown.Stderr = &diagnostics
	output, err := unknown.Output()
	if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 1 || len(output) != 0 ||
		!strings.Contains(diagnostics.String(), "unknown help topic") {
		return fmt.Errorf("unexpected unknown-topic status or streams: %v", err)
	}
	checks = append(checks, "standalone English help, command aliases and invalid topic")

	config := filepath.Join(root, "examples", "config.example.yaml")
	output, err = stdoutOnly(run("profiles", "--config", config))
	if err != nil {
		return err
	}
	var profiles struct {
		Profiles []json.RawMessage `json:"profiles"`
	}
	if err := json.Unmarshal(output, &profiles); err != nil || len(profiles.Profiles) != 7 {
		return fmt.Errorf("standalone profiles did not list seven configured profiles: %v", err)
	}
	output, err = stdoutOnly(run("schema", "--config", config, "--provider", "aws", "--source", "resources"))
	if err != nil {
		return err
	}
	var schema struct {
		Operations []struct {
			Name string `json:"name"`
		} `json:"operations"`
	}
	if err := json.Unmarshal(output, &schema); err != nil {
		return err
	}
	found := false
	for _, operation := range schema.Operations {
		if operation.Name == "aws.ec2.describe_instance" {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("standalone schema did not include the AWS instance operation")
	}

	dslHelp, err := stdoutOnly(run("help", "dsl"))
	if err != nil {
		return err
	}
	var sources []string
	for _, line := range strings.Split(string(dslHelp), "\n") {
		dsl, ok := strings.CutPrefix(line, "  mcpcloud query --config config.yaml '")
		if !ok {
			continue
		}
		explain := run("explain", "--config", config, "--file", "-")
		explain.Stdin = strings.NewReader(strings.TrimSuffix(dsl, "'"))
		output, err := stdoutOnly(explain)
		if err != nil {
			return fmt.Errorf("cannot explain DSL help example: %w", err)
		}
		result, err := parse(output)
		if err != nil {
			return err
		}
		source, _ := result["source"].(string)
		sources = append(sources, source)
	}
	if !reflect.DeepEqual(sources, []string{"resources", "iam", "metrics", "costs"}) {
		return fmt.Errorf("unexpected DSL help examples: %v", sources)
	}

	queryPath := filepath.Join(dir, "inventory query.dsl")
	if err := os.WriteFile(queryPath, []byte(`resources | scope profile in ("alibaba-prod") | limit 1`), 0600); err != nil {
		return err
	}
	query := run("query", "--config", config, "--file", queryPath)
	output, err = query.Output()
	if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 1 {
		return fmt.Errorf("query with credentials absent returned unexpected exit status: %v", err)
	}
	result, err := parse(output)
	if err != nil {
		return err
	}
	if result["status"] != "failed" {
		return fmt.Errorf("query with credentials absent did not return a structured failure")
	}
	checks = append(checks, "standalone seven-cloud profiles, schema, four help queries, and credential failure JSON")
	return cliProviderSmoke(dir, run)
}

func cliProviderSmoke(dir string, run func(...string) *exec.Cmd) error {
	const firstARN = "arn:aws:ec2:us-east-1:123456789012:instance/i-00000000000000001"
	const secondARN = "arn:aws:ec2:us-east-1:123456789012:instance/i-00000000000000002"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var search struct {
			QueryString string
			NextToken   string
		}
		if err := json.NewDecoder(req.Body).Decode(&search); err != nil || !strings.Contains(search.QueryString, "accountid:123456789012") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		id, next := firstARN, "smoke-page-two"
		switch search.NextToken {
		case "":
		case "smoke-page-two":
			id, next = secondARN, ""
		default:
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"Resources":[{"Arn":%q,"Service":"ec2","ResourceType":"ec2:instance","Region":"us-east-1","OwningAccountId":"123456789012"}],"NextToken":%q}`, id, next)
	}))
	defer server.Close()

	path := filepath.Join(dir, "mock-provider.yaml")
	if err := os.WriteFile(path, []byte(`profiles:
  sdk-smoke:
    provider: aws
    credential: {source: env}
    scopes: {accounts: ["123456789012"]}
    regions: [us-east-1]
    services: [compute]
limits: {max_page_size: 1}
`), 0600); err != nil {
		return err
	}
	read := func(args ...string) ([]byte, error) {
		command := run(args...)
		command.Env = append(command.Env, "AWS_ACCESS_KEY_ID=test", "AWS_SECRET_ACCESS_KEY=test",
			"AWS_ENDPOINT_URL_RESOURCE_EXPLORER_2="+server.URL)
		var stderr bytes.Buffer
		command.Stderr = &stderr
		out, err := command.Output()
		if err != nil {
			return nil, fmt.Errorf("standalone read against loopback Provider failed: %w: %s", err, stderr.String())
		}
		return out, nil
	}
	type result struct {
		Status string
		Rows   []struct{ ID string }
		Cursor string `json:"next_cursor"`
	}
	output, err := read("query", "--config", path, `resources | scope profile in ("sdk-smoke") | sort id asc | fields id | limit 10`)
	if err != nil {
		return err
	}
	var all result
	if err := json.Unmarshal(output, &all); err != nil || all.Status != "ok" || all.Cursor != "" ||
		len(all.Rows) != 2 || all.Rows[0].ID != firstARN || all.Rows[1].ID != secondARN {
		return fmt.Errorf("unexpected standalone query result from loopback Provider: %s", output)
	}

	args := []string{"native-read", "--config", path, "--profile", "sdk-smoke", "--operation", "aws.resourceexplorer.search", "--page-size", "1"}
	var cursor string
	for _, want := range []string{firstARN, secondARN} {
		pageArgs := args
		if cursor != "" {
			pageArgs = append(args, "--cursor", cursor)
		}
		output, err := read(pageArgs...)
		if err != nil {
			return err
		}
		var page result
		if err := json.Unmarshal(output, &page); err != nil || len(page.Rows) != 1 || page.Rows[0].ID != want ||
			(page.Cursor != "") != (want == firstARN) {
			return fmt.Errorf("unexpected standalone native page from loopback Provider: %s", output)
		}
		cursor = page.Cursor
	}
	checks = append(checks, "standalone DSL multi-page result and native cursor against a loopback AWS API fixture")
	return nil
}

func stdoutOnly(command *exec.Cmd) ([]byte, error) {
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	if err != nil {
		return nil, fmt.Errorf("%v: %w: %s", command.Args, err, stderr.String())
	}
	if stderr.Len() != 0 {
		return nil, fmt.Errorf("%v wrote unexpected stderr: %s", command.Args, stderr.String())
	}
	return output, nil
}
