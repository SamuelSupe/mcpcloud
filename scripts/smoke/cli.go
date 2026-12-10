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
	"slices"
	"strings"
	"sync/atomic"
)

func cliSmoke(root string) error {
	dir, err := os.MkdirTemp("", "cloudinquire-cli-smoke-*")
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
	type operationName struct {
		Name       string                     `json:"name"`
		Parameters map[string]json.RawMessage `json:"parameters"`
	}
	var schema struct {
		Operations []operationName `json:"operations"`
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
	output, err = stdoutOnly(run("schema", "--config", config, "--source", "resources", "--kind", "cluster"))
	if err != nil {
		return err
	}
	var clusterSchema struct {
		Posture map[string][]struct {
			Operation string   `json:"native_operation"`
			Fields    []string `json:"fields"`
		} `json:"resource_posture"`
	}
	if err := json.Unmarshal(output, &clusterSchema); err != nil {
		return err
	}
	for cloud, fields := range map[string][]string{
		"alibaba": {"posture.control_plane_endpoint_access", "posture.secrets_encryption_key_manager", "posture.audit_enabled"},
		"huawei":  {"posture.control_plane_source_rules", "posture.configured_public_source_cidrs", "posture.secrets_encryption_key_manager"},
		"tencent": {"posture.secrets_kms_encryption_enabled", "posture.secrets_encryption_key_manager"},
		"azure":   {"posture.audit_enabled"}, "gcp": {"posture.admin_activity_audit_enabled"},
		"volcengine": {"posture.secrets_encryption_key_manager"},
	} {
		specs := clusterSchema.Posture[cloud]
		for _, field := range fields {
			if len(specs) != 1 || specs[0].Operation == "" || !slices.Contains(specs[0].Fields, field) {
				return fmt.Errorf("standalone cluster schema did not expose %s for %s", field, cloud)
			}
		}
	}
	output, err = stdoutOnly(run("schema", "--config", config, "--source", "network_rules", "--kind", "network_rule"))
	if err != nil {
		return err
	}
	var networkSchema struct {
		Matrix []struct {
			Provider, Status  string
			QueryFields       []string `json:"query_fields"`
			Permissions       []string
			Operations        []string
			BackupOperation   string   `json:"backup_query_operation"`
			BackupPermissions []string `json:"backup_query_permissions"`
		} `json:"capability_matrix"`
		Stages []string
	}
	if err := json.Unmarshal(output, &networkSchema); err != nil || len(networkSchema.Matrix) != 7 {
		return fmt.Errorf("network rules schema does not describe all provider capabilities: %s", output)
	}
	for _, cap := range networkSchema.Matrix {
		if cap.Status != "available" || !slices.Contains(cap.QueryFields, "attributes.any_source_address") || len(cap.Permissions) == 0 {
			return fmt.Errorf("unexpected network capability: %+v", cap)
		}
	}
	output, err = stdoutOnly(run("schema", "--config", config, "--source", "storage_access"))
	if err != nil {
		return err
	}
	storageSchema := networkSchema
	storageSchema.Matrix = nil
	if err := json.Unmarshal(output, &storageSchema); err != nil || len(storageSchema.Matrix) != 7 {
		return fmt.Errorf("storage access schema does not describe all provider capabilities: %s", output)
	}
	for _, cap := range storageSchema.Matrix {
		want := "attributes.public_access_blocked"
		if cap.Provider == "tencent" || cap.Provider == "volcengine" {
			want = "attributes.policy_has_public_allow"
		}
		if cap.Status != "available" || !slices.Contains(cap.QueryFields, want) || len(cap.Permissions) == 0 {
			return fmt.Errorf("unexpected storage access capability: %+v", cap)
		}
	}
	schema.Operations = nil
	if err := json.Unmarshal(output, &schema); err != nil {
		return err
	}
	if !slices.ContainsFunc(schema.Operations, func(op operationName) bool {
		return op.Name == "alibaba.oss.get_object_acl_evidence" && op.Parameters["client_ip"] != nil &&
			op.Parameters["transport"] != nil && op.Parameters["source_vpc"] != nil
	}) {
		return fmt.Errorf("standalone schema did not expose OSS anonymous request parameters")
	}
	if !slices.ContainsFunc(schema.Operations, func(op operationName) bool {
		return op.Name == "volcengine.tos.get_object_acl_evidence" && op.Parameters["client_ip"] != nil &&
			op.Parameters["transport"] != nil && op.Parameters["network_plane"] != nil
	}) {
		return fmt.Errorf("standalone schema did not expose TOS anonymous request parameters")
	}
	output, err = stdoutOnly(run("schema", "--config", config, "--source", "database_posture", "--kind", "database"))
	if err != nil {
		return err
	}
	databaseSchema := networkSchema
	databaseSchema.Matrix = nil
	if err := json.Unmarshal(output, &databaseSchema); err != nil || len(databaseSchema.Matrix) != 7 || !slices.Contains(databaseSchema.Stages, "include backups") {
		return fmt.Errorf("database posture schema does not describe all provider capabilities: %s", output)
	}
	for _, cap := range databaseSchema.Matrix {
		if cap.Provider == "aws" || cap.Provider == "gcp" || cap.Provider == "azure" || cap.Provider == "huawei" {
			if cap.BackupOperation == "" || len(cap.BackupPermissions) == 0 || !slices.Contains(cap.QueryFields, "attributes.posture.last_successful_backup_at") {
				return fmt.Errorf("missing database backup capability: %+v", cap)
			}
		} else if cap.BackupOperation != "" || len(cap.BackupPermissions) != 0 {
			return fmt.Errorf("unexpected database backup capability: %+v", cap)
		}
		switch cap.Provider {
		case "aws", "gcp", "azure", "huawei":
			if cap.Status != "available" || !slices.Contains(cap.QueryFields, "attributes.posture.publicly_accessible") || len(cap.Permissions) == 0 {
				return fmt.Errorf("unexpected database posture capability: %+v", cap)
			}
		default:
			if cap.Status != "unsupported" {
				return fmt.Errorf("unexpected database posture capability: %+v", cap)
			}
		}
		if cap.Provider == "azure" && !slices.Contains(cap.QueryFields, "attributes.posture.entra_authentication_enabled") ||
			cap.Provider == "huawei" && !slices.Contains(cap.Operations, "huawei.rds.evaluate_postgresql_hba") {
			return fmt.Errorf("missing PostgreSQL authentication evidence in schema: %+v", cap)
		}
	}
	output, err = stdoutOnly(run("explain", "--config", config, `database_posture | scope profile in ("gcp-prod") | include backups | fields attributes.posture.last_successful_backup_at`))
	if err != nil {
		return err
	}
	backupPlan, err := parse(output)
	if err != nil || backupPlan["source"] != "database_posture" || backupPlan["include_backups"] != true {
		return fmt.Errorf("unexpected database backup query plan: %s", output)
	}
	output, err = stdoutOnly(run("schema", "--config", config, "--source", "audit_posture"))
	if err != nil {
		return err
	}
	auditSchema := networkSchema
	auditSchema.Matrix = nil
	if err := json.Unmarshal(output, &auditSchema); err != nil || len(auditSchema.Matrix) != 7 {
		return fmt.Errorf("audit posture schema does not describe all provider capabilities: %s", output)
	}
	auditOperations := map[string][]string{
		"alibaba": {"alibaba.cs.get_cluster_audit_project"},
		"azure":   {"azure.monitor.get_activity_log_archive_evidence", "azure.monitor.get_activity_log_event_hub_evidence"},
		"huawei":  {"huawei.cts.get_obs_archive_evidence", "huawei.cts.get_lts_delivery_evidence"},
		"tencent": {"tencent.cloudaudit.get_cos_archive_evidence", "tencent.cloudaudit.get_cls_delivery_evidence", "tencent.cloudaudit.get_ckafka_delivery_evidence"},
	}
	for _, cap := range auditSchema.Matrix {
		if cap.Status != "available" || !slices.Contains(cap.QueryFields, "attributes.evidence") {
			return fmt.Errorf("unexpected audit capability: %+v", cap)
		}
		for _, want := range auditOperations[cap.Provider] {
			if !slices.Contains(cap.Operations, want) {
				return fmt.Errorf("missing audit operation %q in schema: %+v", want, cap)
			}
		}
	}
	output, err = stdoutOnly(run("schema", "--config", config, "--source", "iam"))
	if err != nil {
		return err
	}
	schema.Operations = nil
	if err := json.Unmarshal(output, &schema); err != nil {
		return err
	}
	for _, name := range []string{
		"gcp.iam.troubleshoot_resource_permission", "gcp.iam.query_testable_permissions",
		"huawei.iam.get_authorization_schema", "huawei.iam.get_policy_version_evidence",
		"tencent.cam.list_role_policy_attachments", "tencent.cam.get_policy_evidence",
		"volcengine.iam.list_role_policy_attachments", "volcengine.iam.get_policy_evidence",
	} {
		if !slices.ContainsFunc(schema.Operations, func(op operationName) bool { return op.Name == name }) {
			return fmt.Errorf("missing standalone IAM operation %q", name)
		}
	}

	dslHelp, err := stdoutOnly(run("help", "dsl"))
	if err != nil {
		return err
	}
	var sources []string
	for _, line := range strings.Split(string(dslHelp), "\n") {
		dsl, ok := strings.CutPrefix(line, "  cloudinquire query --config config.yaml '")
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
	if !reflect.DeepEqual(sources, []string{"resources", "iam", "metrics", "costs", "network_rules", "storage_access", "database_posture", "audit_posture"}) {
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
	missingConfig := filepath.Join(dir, "missing.yaml")
	for _, args := range [][]string{
		{"query", "--config", missingConfig, "resources"},
		{"native-read", "--config", missingConfig, "--profile", "aws-prod", "--operation", "aws.resourceexplorer.search"},
	} {
		output, err := run(args...).Output()
		if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 1 {
			return fmt.Errorf("%s with missing configuration returned unexpected exit status: %v", args[0], err)
		}
		var failure struct {
			Version   int    `json:"schema_version"`
			RequestID string `json:"request_id"`
			Command   string
			Status    string
			Error     struct {
				Code      string
				Retryable bool
			}
		}
		if err := json.Unmarshal(output, &failure); err != nil || failure.Version != 1 || failure.RequestID == "" ||
			failure.Command != args[0] || failure.Status != "failed" || failure.Error.Code != "config_not_found" || failure.Error.Retryable {
			return fmt.Errorf("%s did not return a versioned configuration failure: %s", args[0], output)
		}
	}
	checks = append(checks, "standalone profiles, CSPM capability discovery, eight help queries, and credential failure JSON")
	if err := cliProviderSmoke(dir, run); err != nil {
		return err
	}
	if err := cliNetworkRuleSmoke(dir, run); err != nil {
		return err
	}
	if err := cliDatabasePostureSmoke(dir, run); err != nil {
		return err
	}
	if err := cliCSPMSmoke(dir, run); err != nil {
		return err
	}
	return cliStorageAccessSmoke(dir, run)
}

func cliDatabasePostureSmoke(dir string, run func(...string) *exec.Cmd) error {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		switch r.Form.Get("Action") {
		case "GetCallerIdentity":
			fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
		case "DescribeDBInstances":
			fields, marker := "", ""
			switch r.Form.Get("Marker") {
			case "":
				fields = `<DBInstanceIdentifier>db-missing</DBInstanceIdentifier><LatestRestorableTime>2026-01-01T00:00:00Z</LatestRestorableTime>`
				marker = `<Marker>db-next</Marker>`
			case "db-next":
				fields = `<DBInstanceIdentifier>db-checked</DBInstanceIdentifier><PubliclyAccessible>false</PubliclyAccessible><StorageEncrypted>false</StorageEncrypted><BackupRetentionPeriod>0</BackupRetentionPeriod>`
			default:
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fmt.Fprintf(w, `<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances><DBInstance>%s</DBInstance></DBInstances>%s</DescribeDBInstancesResult></DescribeDBInstancesResponse>`, fields, marker)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	path := filepath.Join(dir, "database-posture.yaml")
	const profileConfig = `profiles:
  db-smoke:
    provider: aws
    credential: {source: env}
    scopes: {accounts: ["123456789012"]}
    regions: [us-east-1]
    services: [database]
`
	if err := os.WriteFile(path, []byte(profileConfig), 0600); err != nil {
		return err
	}
	query := func(dsl string) *exec.Cmd {
		cmd := run("query", "--config", path, dsl)
		cmd.Env = append(cmd.Env, "AWS_ACCESS_KEY_ID=test", "AWS_SECRET_ACCESS_KEY=test", "AWS_ENDPOINT_URL_STS="+server.URL, "AWS_ENDPOINT_URL_RDS="+server.URL)
		return cmd
	}
	output, err := query(`database_posture | where attributes.posture.encryption_enabled == false | fields id, attributes.posture.backup_retention_days, attributes.evidence.last_successful_backup_at`).Output()
	if err != nil {
		return fmt.Errorf("standalone AWS database posture query failed: %w: %s", err, output)
	}
	type databaseResult struct {
		Status string
		Rows   []map[string]any
		Stats  struct {
			Requests  int
			Truncated bool
		}
		Errors []struct{ Code, Scope string }
	}
	var result databaseResult
	if err := json.Unmarshal(output, &result); err != nil || result.Status != "ok" || result.Stats.Requests != 3 || len(result.Rows) != 1 ||
		result.Rows[0]["id"] != "db-checked" || result.Rows[0]["attributes.posture.backup_retention_days"] != float64(0) || result.Rows[0]["attributes.evidence.last_successful_backup_at"] != "not_collected" {
		return fmt.Errorf("unexpected AWS database posture result: %s", output)
	}
	if err := os.WriteFile(path, []byte(profileConfig+"limits: {max_provider_requests: 2}\n"), 0600); err != nil {
		return err
	}
	cmd := query(`database_posture | sort id asc | fields id`)
	output, err = cmd.Output()
	if state := cmd.ProcessState; state == nil || state.ExitCode() != 1 {
		return fmt.Errorf("standalone AWS database posture did not report partial results at request limit: %v: %s", err, output)
	}
	var partial databaseResult
	if err := json.Unmarshal(output, &partial); err != nil || partial.Status != "partial" || !partial.Stats.Truncated || partial.Stats.Requests != 2 || len(partial.Rows) != 1 ||
		partial.Rows[0]["id"] != "db-missing" || len(partial.Errors) != 1 || partial.Errors[0].Code != "query_budget_exceeded" || partial.Errors[0].Scope != "123456789012" {
		return fmt.Errorf("unexpected partial AWS database posture result: %s", output)
	}
	checks = append(checks, "standalone RDS posture follows pages, distinguishes absent evidence, and reports request budget truncation")
	return nil
}

func cliProviderSmoke(dir string, run func(...string) *exec.Cmd) error {
	const firstARN = "arn:aws:ec2:us-east-1:123456789012:instance/i-00000000000000001"
	const secondARN = "arn:aws:ec2:us-east-1:123456789012:instance/i-00000000000000002"
	var capped atomic.Bool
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
		count := `{"Complete":true,"TotalResources":2}`
		if capped.Load() {
			count = `{"Complete":false,"TotalResources":1000}`
		}
		fmt.Fprintf(w, `{"Resources":[{"Arn":%q,"Service":"ec2","ResourceType":"ec2:instance","Region":"us-east-1","OwningAccountId":"123456789012"}],"NextToken":%q,"Count":%s}`, id, next, count)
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
	read := func(exitCode int, args ...string) ([]byte, error) {
		command := run(args...)
		command.Env = append(command.Env, "AWS_ACCESS_KEY_ID=test", "AWS_SECRET_ACCESS_KEY=test",
			"AWS_ENDPOINT_URL_RESOURCE_EXPLORER_2="+server.URL)
		var stderr bytes.Buffer
		command.Stderr = &stderr
		out, err := command.Output()
		if actual := command.ProcessState; actual == nil || actual.ExitCode() != exitCode {
			return nil, fmt.Errorf("standalone read against loopback Provider failed: %w: %s", err, stderr.String())
		}
		return out, nil
	}
	type result struct {
		Version    int    `json:"schema_version"`
		RequestID  string `json:"request_id"`
		Status     string
		Rows       []struct{ ID string }
		Cursor     string `json:"next_cursor"`
		Coverage   struct{ Incomplete, Succeeded, Failed int }
		Stats      struct{ Truncated bool }
		Errors     []struct{ Profile, Scope, Region, Code string }
		Incomplete *struct{ Profile, Code string }
	}
	queryArgs := []string{"query", "--config", path, `resources | scope profile in ("sdk-smoke") | sort id asc | fields id | limit 10`}
	output, err := read(0, queryArgs...)
	if err != nil {
		return err
	}
	var all result
	if err := json.Unmarshal(output, &all); err != nil || all.Version != 1 || all.RequestID == "" || all.Status != "ok" || all.Cursor != "" ||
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
		output, err := read(0, pageArgs...)
		if err != nil {
			return err
		}
		var page result
		if err := json.Unmarshal(output, &page); err != nil || page.Version != 1 || page.RequestID == "" || page.Status != "ok" ||
			len(page.Rows) != 1 || page.Rows[0].ID != want ||
			(page.Cursor != "") != (want == firstARN) {
			return fmt.Errorf("unexpected standalone native page from loopback Provider: %s", output)
		}
		cursor = page.Cursor
	}
	checks = append(checks, "standalone DSL multi-page result and native cursor against a loopback AWS API fixture")

	capped.Store(true)
	output, err = read(1, queryArgs...)
	if err != nil {
		return err
	}
	var partial result
	if err := json.Unmarshal(output, &partial); err != nil || partial.Status != "partial" || !partial.Stats.Truncated ||
		partial.Coverage.Incomplete != 1 || partial.Coverage.Succeeded != 0 || partial.Coverage.Failed != 0 || len(partial.Rows) != 2 ||
		len(partial.Errors) != 1 || partial.Errors[0].Code != "upstream_result_limit" || partial.Errors[0].Profile != "sdk-smoke" ||
		partial.Errors[0].Scope != "123456789012" || partial.Errors[0].Region != "us-east-1" {
		return fmt.Errorf("unexpected response at AWS Resource Explorer upstream limit: %s", output)
	}
	output, err = read(1, append(args, "--cursor", "smoke-page-two")...)
	if err != nil {
		return err
	}
	var last result
	if err := json.Unmarshal(output, &last); err != nil || last.Status != "partial" || last.Cursor != "" || len(last.Rows) != 1 ||
		last.Incomplete == nil || last.Incomplete.Code != "upstream_result_limit" || last.Incomplete.Profile != "sdk-smoke" {
		return fmt.Errorf("unexpected native final page at AWS Resource Explorer upstream limit: %s", output)
	}
	checks = append(checks, "AWS Resource Explorer cap returns scoped partial JSON with usable rows")
	return nil
}

func cliNetworkRuleSmoke(dir string, run func(...string) *exec.Cmd) error {
	var denyRules, wrongAccount atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		switch r.Form.Get("Action") {
		case "GetCallerIdentity":
			account := "123456789012"
			if wrongAccount.Load() {
				account = "222222222222"
			}
			fmt.Fprintf(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>%s</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`, account)
		case "DescribeSecurityGroupRules":
			if denyRules.Load() {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>private-diagnostic</Message></Error></Errors></Response>`)
				return
			}
			fmt.Fprint(w, `<DescribeSecurityGroupRulesResponse><securityGroupRuleSet>`)
			rule := func(id, port, cidr string) {
				fmt.Fprintf(w, `<item><securityGroupRuleId>%s</securityGroupRuleId><groupId>sg-123</groupId><isEgress>false</isEgress><ipProtocol>tcp</ipProtocol><fromPort>%s</fromPort><toPort>%s</toPort><description>do-not-print</description>%s</item>`, id, port, port, cidr)
			}
			if r.Form.Get("NextToken") == "" {
				rule("sgr-web", "443", "<cidrIpv4>0.0.0.0/0</cidrIpv4>")
				rule("sgr-private", "22", "<cidrIpv4>10.0.0.0/8</cidrIpv4>")
				fmt.Fprint(w, `</securityGroupRuleSet><nextToken>next-rules</nextToken>`)
			} else {
				rule("sgr-public-v6", "22", "<cidrIpv6>::/0</cidrIpv6>")
				fmt.Fprint(w, `</securityGroupRuleSet>`)
			}
			fmt.Fprint(w, `</DescribeSecurityGroupRulesResponse>`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	path := filepath.Join(dir, "network-rules.yaml")
	if err := os.WriteFile(path, []byte(`profiles:
  sdk-smoke:
    provider: aws
    credential: {source: env}
    scopes: {accounts: ["123456789012"]}
    regions: [us-east-1]
    services: [network]
`), 0600); err != nil {
		return err
	}
	read := func(wantExit int, command string, args ...string) ([]byte, error) {
		cmd := run(append([]string{command, "--config", path}, args...)...)
		cmd.Env = append(cmd.Env, "AWS_ACCESS_KEY_ID=test", "AWS_SECRET_ACCESS_KEY=test", "AWS_ENDPOINT_URL_EC2="+server.URL, "AWS_ENDPOINT_URL_STS="+server.URL)
		out, err := cmd.Output()
		if state := cmd.ProcessState; state == nil || state.ExitCode() != wantExit {
			return nil, fmt.Errorf("network rules %s exit mismatch: %v, stdout %s", command, err, out)
		}
		return out, nil
	}
	const selectPublicSSH = `network_rules | scope profile in ("sdk-smoke") | where attributes.direction == "ingress" and attributes.peer_cidr in ("0.0.0.0/0", "::/0") and attributes.port_from <= 22 and attributes.port_to >= 22 | fields id | limit 10`
	data, err := read(0, "query", selectPublicSSH)
	if err != nil {
		return err
	}
	var query struct {
		Status string
		Rows   []struct{ ID string }
		Stats  struct{ Requests int }
	}
	if err := json.Unmarshal(data, &query); err != nil || query.Status != "ok" || query.Stats.Requests != 3 || len(query.Rows) != 1 || query.Rows[0].ID != "sgr-public-v6" {
		return fmt.Errorf("network rules query did not match the single public SSH rule: %s", data)
	}

	args := []string{"--profile", "sdk-smoke", "--operation", "aws.ec2.describe_security_group_rules", "--page-size", "5"}
	var cursor string
	for _, wantCount := range []int{2, 1} {
		pageArgs := args
		if cursor != "" {
			pageArgs = append(args, "--cursor", cursor)
		}
		data, err := read(0, "native-read", pageArgs...)
		if err != nil {
			return err
		}
		var page struct {
			Rows   []json.RawMessage
			Cursor string `json:"next_cursor"`
		}
		if err := json.Unmarshal(data, &page); err != nil || len(page.Rows) != wantCount || (page.Cursor != "") != (wantCount == 2) || bytes.Contains(data, []byte("do-not-print")) {
			return fmt.Errorf("unexpected native network rules page: %s", data)
		}
		cursor = page.Cursor
	}
	denyRules.Store(true)
	data, err = read(1, "query", selectPublicSSH)
	var failure struct {
		Errors []struct{ Code string }
	}
	if err != nil || json.Unmarshal(data, &failure) != nil || len(failure.Errors) != 1 || failure.Errors[0].Code != "permission_denied" || bytes.Contains(data, []byte("private-diagnostic")) {
		return fmt.Errorf("network rule permission failure was not structured and redacted: %v, %s", err, data)
	}
	wrongAccount.Store(true)
	data, err = read(1, "query", selectPublicSSH)
	if err != nil || json.Unmarshal(data, &failure) != nil || len(failure.Errors) != 1 || failure.Errors[0].Code != "scope_not_allowed" {
		return fmt.Errorf("network rules query accepted a mismatched caller: %v, %s", err, data)
	}
	checks = append(checks, "AWS network rule filtering, native continuation, permission failure and caller account verification")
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
