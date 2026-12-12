package main

import (
	"fmt"
	"io"
)

func printCLIHelp(output io.Writer, args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("usage: cloudinquire help [TOPIC]; run cloudinquire help for the topic list")
	}
	topic := ""
	if len(args) == 1 && args[0] != "--help" && args[0] != "-h" {
		topic = args[0]
	}
	page, ok := cliHelp[topic]
	if !ok {
		return fmt.Errorf("unknown help topic %q; run cloudinquire help for the topic list", topic)
	}
	_, err := fmt.Fprint(output, page)
	return err
}

var cliHelp = map[string]string{
	"": `CloudInquire CLI | Read-only multi-cloud queries from your terminal

Usage: cloudinquire COMMAND [OPTIONS]

Quick start (replace aws-prod with a configured profile name):
  cloudinquire profiles --config config.yaml
  cloudinquire schema --config config.yaml --provider aws --source resources
  cloudinquire explain --config config.yaml 'resources | scope profile in ("aws-prod") | limit 10'
  cloudinquire query --config config.yaml 'resources | scope profile in ("aws-prod") | limit 10'

Run each command directly. query and native-read contact the configured cloud
APIs. An explicit --config PATH must point to an existing file.

Help topics (cloudinquire help TOPIC):
  setup        Choose credentials and configure a profile
  profiles     List configured profiles and readiness
  schema       Discover DSL fields, capabilities, and native operations
  explain      Check a DSL query locally
  query        Execute a DSL query and return JSON
  native-read  Run a registered native operation or continue a native list
  dsl          Examples for resources, IAM, metrics, costs, and network rules
  errors       Interpret JSON results, diagnostics, and exit codes

Other commands: init, configure, doctor, validate-config, probe-profile,
client-config, serve, version. Run cloudinquire help setup for the setup workflow.
`,
	"setup": `Set up a cloud profile

Use an existing cloud identity with read permissions on the intended accounts,
projects, or subscriptions. Configure credential references such as a shared
profile name or environment variable names. Keep credential values in the
provider's credential store or the process environment.

  cloudinquire init --config config.yaml
  cloudinquire configure --input request.json --config config.yaml
  cloudinquire configure --input request.json --config config.yaml --apply --plan-id PLAN_ID
  cloudinquire doctor --config config.yaml --profile PROFILE --json

init walks you through identity, scope selection, and a connection check.
configure previews a request offline by default. Review the preview and replace
PLAN_ID with the approved preview's plan.id to save the profile.
doctor checks configuration and a narrow inventory read. Use --offline to
check local prerequisites only.

Replace PROFILE with the configured profile name. Use --config PATH before a
positional DSL argument. The default path is ~/.config/cloudinquire/config.yaml.
`,
	"profiles": `Usage: cloudinquire profiles [--config PATH] [--provider PROVIDER]

Lists enabled profiles, their configured scopes and regions, and credential
configuration readiness. Verify actual access with a narrow query or doctor.

  cloudinquire profiles --config config.yaml --provider aws

PROVIDER: aws, gcp, azure, alibaba, huawei, tencent, volcengine.
`,
	"schema": `Usage: cloudinquire schema [--config PATH] [--provider PROVIDER] [--source SOURCE] [--kind KIND]

Use schema to find DSL fields and what each configured profile can read.
profile_capabilities reports profile-specific prerequisites. operations lists
the registered native operation names and their allowed JSON parameters.

  cloudinquire schema --config config.yaml --provider aws --source resources

SOURCE: resources, iam, metrics, costs, network_rules, storage_access,
        database_posture or audit_posture.
KIND selects a normalized resource kind.
`,
	"explain": `Usage: cloudinquire explain [--config PATH] (DSL | --file PATH)

Parses the DSL and shows target profiles, filters, fields, and capability
requirements without contacting cloud APIs. Use --file - for standard input.

  cloudinquire explain --config config.yaml 'resources | scope profile in ("aws-prod") | limit 10'
  cloudinquire explain --config config.yaml --file inventory.dsl

Replace aws-prod with a configured profile name. Put options before a DSL argument.
`,
	"query": `Usage: cloudinquire query [--config PATH] [--timeout DURATION] (DSL | --file PATH)

Executes the DSL using configured cloud profiles. Set --timeout only within
the configured maximum. Use --file - for standard input. A single result
contains all matching rows within DSL and execution bounds. Without sort or
summarize, each target can stop after finding enough matches for limit. Check
stats.truncated before treating the result as a complete inventory.

  cloudinquire query --config config.yaml --timeout 60s 'resources | scope profile in ("aws-prod", "gcp-prod") | fields provider, id | limit 20'
  cloudinquire query --config config.yaml --file inventory.dsl
  cloudinquire query --config config.yaml --file - < inventory.dsl

Replace aws-prod and gcp-prod with configured profile names. Put options before
a DSL argument. See cloudinquire help errors before processing results in a script.
`,
	"native-read": `Usage: cloudinquire native-read [--config PATH] --profile NAME --operation NAME
       [--region REGION] [--params JSON | --params-file PATH]
       [--page-size N] [--cursor CURSOR]

Discover the exact operation name and accepted parameters with cloudinquire schema.
Use --params-file - to supply a JSON object through standard input.

  cloudinquire schema --config config.yaml --provider aws
  cloudinquire native-read --config config.yaml --profile aws-prod --operation aws.ec2.describe_instance --region ap-southeast-1 --params '{"instance_id":"INSTANCE_ID"}'

A paginated operation returns one page and may include next_cursor. Repeat the
original request with the same profile, operation, region, parameters and page
size, adding --cursor with the returned value. Treat cursor values as opaque.

  cloudinquire native-read --config config.yaml --profile tencent-prod --operation tencent.cvm.list_instances --region ap-singapore --page-size 50
  cloudinquire native-read --config config.yaml --profile tencent-prod --operation tencent.cvm.list_instances --region ap-singapore --page-size 50 --cursor 'NEXT_CURSOR'

Replace profile names, regions, INSTANCE_ID, and NEXT_CURSOR with your values.

For source-specific CSPM evidence, use client_public_ipv4 with
azure.storage.blob_containers.get or gcp.sql.instances.get. It evaluates
reported configuration for a direct public connection. Read attributes.evidence
to distinguish a collected result from unknown.
`,
	"dsl": `DSL examples

Put options before the quoted DSL. Replace example profile names, metric
selectors, resource IDs and billing dates with values from your configuration.
Use schema to check available fields and explain to validate the query.

DSL and native parameter files accept UTF-8 with an optional BOM, including
when read from standard input.

Resources:
  cloudinquire query --config config.yaml 'resources | scope profile in ("aws-prod", "gcp-prod") | fields provider, profile, id, region | limit 20'

IAM metadata:
  cloudinquire query --config config.yaml 'iam | scope profile in ("aws-prod") | fields profile, principal, principal_type, roles | limit 10'

Metrics (provider-specific selector and a time range):
  cloudinquire query --config config.yaml 'metrics | scope profile in ("aws-prod") | range last 6h | where metric == "AWS/EC2::CPUUtilization?InstanceId=INSTANCE_ID" | step 5m | fields timestamp, value | limit 20'

Costs (group amount aggregates by currency):
  cloudinquire query --config config.yaml 'costs | scope profile in ("aws-prod", "gcp-prod") | range "2026-08-01" to "2026-08-08" | summarize sum(amount) by provider, currency, service'

Amounts and totals are JSON numbers. Use a decimal-aware JSON reader for billing
amounts and an integer-aware reader for large IDs or byte counts.

Network rules (all seven providers):
  cloudinquire query --config config.yaml 'network_rules | scope profile in ("aws-prod") | where attributes.direction == "ingress" | fields id, region, attributes.group_id, attributes.peer_cidr, attributes.protocol, attributes.port_from, attributes.port_to | limit 20'

Discover supported cloud scopes, fields, and permissions with
schema --source network_rules. GCP firewall rules use global project scope.
Group read errors include errors[].resource_id when available.

Storage access (all seven providers):
  cloudinquire query --config config.yaml 'storage_access | scope profile in ("azure-prod") | where attributes.anonymous_read == true | fields id, attributes.container_public_access | limit 20'

Discover fields and permissions with schema --source storage_access. Replace
azure-prod with an Azure profile. Use attributes.evidence with ACL and
policy fields to distinguish collected grants from effective access.
AWS and Tencent Cloud require an exact region per storage target.

Managed database posture (AWS, GCP, Azure, Huawei Cloud):
  cloudinquire query --config config.yaml 'database_posture | scope profile in ("aws-prod", "gcp-prod") | where attributes.posture.publicly_accessible == true | fields provider, id, region, attributes.posture, attributes.evidence | limit 20'

Use schema --source database_posture to find the fields and permissions for
each cloud. Public endpoint evidence describes configuration. A missing
posture field requires checking its evidence state before classifying it.

Add | include backups to collect completion times for AWS Backup recovery
points, standard Cloud SQL, Azure PostgreSQL Flexible Server, or Huawei Cloud
RDS. For Cloud SQL Enhanced the stage reports backup consistency time in
last_successful_backup_consistency_at. Discover extra permissions in
backup_query_permissions. Scope by profile and region to bound the reads.

  cloudinquire explain --config config.yaml 'database_posture | scope profile in ("gcp-prod") | include backups | fields id, attributes.posture.last_successful_backup_at, attributes.evidence.last_successful_backup_at'

Resource detail evidence:
  cloudinquire explain --config config.yaml 'resources | scope profile in ("aws-prod") | include posture | where kind == "cluster" | fields id, attributes.posture, attributes.evidence'

IAM evidence uses iam | include posture. Discover supported role and
assignment fields with schema --source iam.

Audit posture across clouds:
  cloudinquire query --config config.yaml 'audit_posture | scope profile in ("aws-prod", "gcp-prod") | fields provider, id, attributes.posture, attributes.evidence'

Replace aws-prod and gcp-prod with configured profiles. Use schema --source
audit_posture to inspect scopes and permissions. Check delivery_status and
inherited_configuration in attributes.evidence.

Replace aws-prod with a configured profile. Use schema --source resources
--kind cluster or --kind instance to inspect resource_posture coverage.
`,
	"errors": `Read results and exit codes

The read commands write one JSON result to stdout. Logs and diagnostics go to
stderr. Capture stdout and the exit code separately in scripts.

  cloudinquire query --config config.yaml --file inventory.dsl > result.json

query and native-read write schema_version, command, request_id, status, and
scope. Exit code 0 means status "ok". On "partial" or "failed", read
error.code and error.retryable and expect exit code 1. A completed query
keeps its rows, coverage, and per-target errors even on exit code 1. Check
stats.truncated before using rows: stats.input_truncated indicates incomplete
input (such as query_budget_exceeded, upstream_result_limit, or a failed
target) and yields status "partial" with coverage.incomplete or
coverage.failed; stats.limit_truncated indicates output bounded by limit
(which stays "ok" when all required input was scanned). stats.returned counts
the rows in the result.
If every target fails before returning a page, query returns no count. A successful
empty inventory returns zero for an ungrouped count. An unencodable cloud
result returns invalid_provider_response and the original request_id.

A repeated pagination cursor from a cloud API produces invalid_provider_response.
The result keeps rows from earlier pages and marks the affected target as failed.

If AWS Resource Explorer reaches its upstream limit or Azure Resource Graph
truncates a result without a continuation, query reports
stats.truncated, coverage.incomplete, and errors[].code upstream_result_limit.
Native pages report the same condition in incomplete and keep any next_cursor.
Narrow the region, scope or resource type, or use direct inventory.

Input, configuration, and native read errors also produce versioned JSON for
query and native-read. Scope lists known selectors. An empty scope means the
selectors could not be determined. Stderr carries audit logs and diagnostics.
A help command writes English text to stdout and exits 0 for a known topic.
`,
}
