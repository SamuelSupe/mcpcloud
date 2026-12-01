package main

import (
	"fmt"
	"io"
)

func printCLIHelp(output io.Writer, args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("usage: mcpcloud help [TOPIC]; run mcpcloud help for the topic list")
	}
	topic := ""
	if len(args) == 1 && args[0] != "--help" && args[0] != "-h" {
		topic = args[0]
	}
	page, ok := cliHelp[topic]
	if !ok {
		return fmt.Errorf("unknown help topic %q; run mcpcloud help for the topic list", topic)
	}
	_, err := fmt.Fprint(output, page)
	return err
}

var cliHelp = map[string]string{
	"": `MCPCloud CLI | Read-only multi-cloud queries from your terminal

Usage: mcpcloud COMMAND [OPTIONS]

Quick start (replace aws-prod with a configured profile name):
  mcpcloud profiles --config config.yaml
  mcpcloud schema --config config.yaml --provider aws --source resources
  mcpcloud explain --config config.yaml 'resources | scope profile in ("aws-prod") | limit 10'
  mcpcloud query --config config.yaml 'resources | scope profile in ("aws-prod") | limit 10'

Run each command directly. query and native-read contact the configured cloud
APIs. An explicit --config PATH must point to an existing file.

Help topics (mcpcloud help TOPIC):
  setup        Choose credentials and configure a profile
  profiles     List configured profiles and readiness
  schema       Discover DSL fields, capabilities, and native operations
  explain      Check a DSL query locally
  query        Execute a DSL query and return JSON
  native-read  Run a registered native operation or continue a native list
  dsl          Examples for resources, IAM, metrics, and costs
  errors       Interpret JSON results, diagnostics, and exit codes

Other commands: init, configure, doctor, validate-config, probe-profile,
client-config, serve, version. Run mcpcloud help setup for the setup workflow.
`,
	"setup": `Set up a cloud profile

Use an existing cloud identity with read permissions on the intended accounts,
projects, or subscriptions. Configure credential references such as a shared
profile name or environment variable names. Keep credential values in the
provider's credential store or the process environment.

  mcpcloud init --config config.yaml
  mcpcloud configure --input request.json --config config.yaml
  mcpcloud configure --input request.json --config config.yaml --apply --plan-id PLAN_ID
  mcpcloud doctor --config config.yaml --profile PROFILE --json

init walks you through identity, scope selection, and a connection check.
configure previews a request offline by default. Review the preview and replace
PLAN_ID with the approved preview's plan.id to save the profile.
doctor checks configuration and a narrow inventory read. Use --offline to
check local prerequisites only.

Replace PROFILE with the configured profile name. Use --config PATH before a
positional DSL argument. The default path is ~/.config/mcpcloud/config.yaml.
`,
	"profiles": `Usage: mcpcloud profiles [--config PATH] [--provider PROVIDER]

Lists enabled profiles, their configured scopes and regions, and credential
configuration readiness. Verify actual access with a narrow query or doctor.

  mcpcloud profiles --config config.yaml --provider aws

PROVIDER: aws, gcp, azure, alibaba, huawei, tencent, volcengine.
`,
	"schema": `Usage: mcpcloud schema [--config PATH] [--provider PROVIDER] [--source SOURCE] [--kind KIND]

Use schema to find DSL fields and what each configured profile can read.
profile_capabilities reports profile-specific prerequisites. operations lists
the registered native operation names and their allowed JSON parameters.

  mcpcloud schema --config config.yaml --provider aws --source resources

SOURCE: resources, iam, metrics, costs. KIND selects a normalized resource kind.
`,
	"explain": `Usage: mcpcloud explain [--config PATH] (DSL | --file PATH)

Parses the DSL and shows target profiles, filters, fields, and capability
requirements without contacting cloud APIs. Use --file - for standard input.

  mcpcloud explain --config config.yaml 'resources | scope profile in ("aws-prod") | limit 10'
  mcpcloud explain --config config.yaml --file inventory.dsl

Replace aws-prod with a configured profile name. Put options before a DSL argument.
`,
	"query": `Usage: mcpcloud query [--config PATH] [--timeout DURATION] (DSL | --file PATH)

Executes the DSL using configured cloud profiles. Set --timeout only within
the configured maximum. Use --file - for standard input. A single result
contains all matching rows within DSL and execution bounds.

  mcpcloud query --config config.yaml --timeout 60s 'resources | scope profile in ("aws-prod", "gcp-prod") | fields provider, id | limit 20'
  mcpcloud query --config config.yaml --file inventory.dsl
  mcpcloud query --config config.yaml --file - < inventory.dsl

Replace aws-prod and gcp-prod with configured profile names. Put options before
a DSL argument. See mcpcloud help errors before processing results in a script.
`,
	"native-read": `Usage: mcpcloud native-read [--config PATH] --profile NAME --operation NAME
       [--region REGION] [--params JSON | --params-file PATH]
       [--page-size N] [--cursor CURSOR]

Discover the exact operation name and accepted parameters with mcpcloud schema.
Use --params-file - to supply a JSON object through standard input.

  mcpcloud schema --config config.yaml --provider aws
  mcpcloud native-read --config config.yaml --profile aws-prod --operation aws.ec2.describe_instance --region ap-southeast-1 --params '{"instance_id":"INSTANCE_ID"}'

A paginated operation returns one page and may include next_cursor. Repeat the
original request with the same profile, operation, region, parameters and page
size, adding --cursor with the returned value. Treat cursor values as opaque.

  mcpcloud native-read --config config.yaml --profile tencent-prod --operation tencent.cvm.list_instances --region ap-singapore --page-size 50
  mcpcloud native-read --config config.yaml --profile tencent-prod --operation tencent.cvm.list_instances --region ap-singapore --page-size 50 --cursor 'NEXT_CURSOR'

Replace profile names, regions, INSTANCE_ID, and NEXT_CURSOR with your values.
`,
	"dsl": `DSL examples

Put options before the quoted DSL. Replace example profile names, metric
selectors, resource IDs and billing dates with values from your configuration.
Use schema to check available fields and explain to validate the query.

DSL and native parameter files accept UTF-8 with an optional BOM, including
when read from standard input.

Resources:
  mcpcloud query --config config.yaml 'resources | scope profile in ("aws-prod", "gcp-prod") | fields provider, profile, id, region | limit 20'

IAM metadata:
  mcpcloud query --config config.yaml 'iam | scope profile in ("aws-prod") | fields profile, principal, principal_type, roles | limit 10'

Metrics (provider-specific selector and a time range):
  mcpcloud query --config config.yaml 'metrics | scope profile in ("aws-prod") | range last 6h | where metric == "AWS/EC2::CPUUtilization?InstanceId=INSTANCE_ID" | step 5m | fields timestamp, value | limit 20'

Costs (group amount aggregates by currency):
  mcpcloud query --config config.yaml 'costs | scope profile in ("aws-prod", "gcp-prod") | range "2026-08-01" to "2026-08-08" | summarize sum(amount) by provider, currency, service'
`,
	"errors": `Read results and exit codes

The read commands write one JSON result to stdout. Logs and diagnostics go to
stderr. Capture stdout and the exit code separately in scripts.

  mcpcloud query --config config.yaml --file inventory.dsl > result.json

For query, exit code 0 means status "ok". A "partial" or "failed" query writes
the result and exits 1. Check coverage and errors before using rows. Check
stats.truncated even on success: a result limit or an execution budget can
restrict the returned rows. stats.returned counts the rows in the JSON result.

A repeated pagination cursor from a cloud API produces invalid_provider_response.
The result keeps rows from earlier pages and marks the affected target as failed.

Input, configuration, and native read errors exit 1 with a diagnostic on stderr.
A command that fails before producing a result leaves stdout empty. A help
command writes English text to stdout and exits 0 for a known topic.
`,
}
