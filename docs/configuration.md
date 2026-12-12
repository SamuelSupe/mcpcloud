# Configuration and runtime

`cloudinquire` uses a YAML configuration containing named, non-secret provider profiles. The exact schema is validated by `validate-config`; use [examples/config.example.yaml](../examples/config.example.yaml) as the starting shape and keep the installed binary's schema output as authoritative.

## Credential rules

Do not put an access key, secret key, bearer token, private key, password, connection string, or service-account JSON in YAML or MCP tool arguments. A profile may refer to a provider-native shared profile, workload identity, instance/task identity, or the name of an environment variable. The value stays outside the MCP process configuration and is resolved by the official SDK/default chain.

The server reports only whether a profile is configured and whether credential discovery is ready. It never echoes secret material. Treat process environments, shell history, logs, crash dumps, and debug output as sensitive.

## Profile shape

`profiles` is a YAML map keyed by stable local profile name. Each value has a `provider`, a nested `credential` reference, provider-specific `scopes`, and optional `regions`, `services`, and `options`. Restrict `scopes.accounts`, `scopes.projects`, `scopes.subscriptions`, and `regions` to the smallest read-only set that the deployment needs. `services` is enforced by `scopedAdapter` on normalized rows and pre-checked before upstream API calls by posture, IAM, audit, network, storage, and database security operations; it is still not a replacement for provider IAM, so enforce the same restriction in provider IAM. The profile name is what the DSL uses in `scope profile ...`; it is not a cloud credential.

The example shows seven provider references, not credential values. Official releases register all seven provider adapters by default (custom source builds can omit unused clouds with `no_aws`, `no_gcp`, `no_azure`, `no_alibaba`, `no_huawei`, `no_tencent`, or `no_volcengine` build tags); before a live query, keep only the scopes/regions and credential sources available in your environment, inspect configuration readiness with `cloud_profiles`, and use the fixed `probe-profile` command when live scope evidence is required:

```yaml
profiles:
  aws-prod:
    provider: aws
    credential:
      source: profile
      profile: readonly
    scopes:
      accounts: ["123456789012"]
    regions: ["ap-southeast-1"]
    services: [compute, storage, network, iam]
```

`credential.source` is one of `default`, `profile`, `env`, or `workload`. `profile` is supported only for AWS and names an AWS shared profile. Use `credential.env` only as a map from logical credential names to environment-variable names; the values are names such as `GOOGLE_APPLICATION_CREDENTIALS`, never secret contents. For GCP service-account JSON, keep the file in the provider credential environment and reference it with an env mapping, for example `GOOGLE_APPLICATION_CREDENTIALS: GOOGLE_APPLICATION_CREDENTIALS`; do not put the JSON or a file-content blob in YAML. Use provider-native configuration outside this file for the actual shared profile or workload identity. Never replace these references with an access key, token, private key, or JSON document.

The supported provider IDs are `aws`, `gcp`, `azure`, `alibaba`, `huawei`, `tencent`, and `volcengine`. A profile can be syntactically valid but still report `missing_credentials`, `configured_unverified`, `not_configured`, or a provider capability error at runtime; use `cloud_schema` and `cloud_profiles` before issuing broad queries. Every configured adapter registers the nine shared inventory product suffixes, for 63 product-level native operations across seven providers; `cloud_schema.operations` is the authoritative list for the current profile set. These operations remain inventory/resource-graph-backed metadata reads and do not imply live credentials, permissions, indexing, or service-detail SDK coverage. All seven adapters also expose metric and cost connector paths; those paths remain live-unverified until a real profile and representative data are checked. For metrics, Alibaba, Tencent, and Volcengine require exactly one `scopes.accounts` entry; missing or multiple entries make the metric capability `not_configured`. Tencent metrics additionally require a non-`*` exact profile region, and Tencent costs require that same single account plus `options.billing_currency`. AWS metrics pass a selected account scope to CloudWatch as `AccountId`. Huawei metrics require `scopes.projects`, bind the selected project as CES `project_id`, and report `not_configured` when the project scope is missing; they do not substitute an account scope. Azure subscription metrics require at least one exact profile region; `*` is not sufficient and the selected region is sent as the required API parameter; missing exact region reports `not_configured`. GCP metrics require `scopes.projects` or a project-level `options.asset_scope`; missing project scope reports `not_configured`. GCP costs also require a project scope so the Billing Export query filters `project.id`; organization- and folder-only scopes are unavailable for costs. GCP IAM/metrics calls are global for the selected scope and do not fan out by region. All costs use one potentially paginated billing query per expanded target, with explicit DSL/profile region constraints applied locally to normalized rows rather than guaranteed billing API pushdown.

## Metric and cost options

The `services` list filters normalized results by domain or service name. If you start with the inventory example, include `monitoring` for metrics and `cost` for billing when you want all rows from these domains. Setup adds those domains when you select the corresponding features. A configured connector can still return no matching rows under a narrower service filter.

For Huawei inventory, RMS uses configured `scopes.projects` first. With only `scopes.accounts`, it checks the SDK's resolved domain against the selected accounts and reports that domain as `scope.account_id`. Each resource keeps its own `scope.project_id`. A domain mismatch returns `scope_not_allowed`. An unrestricted region selection leaves the [RMS region filter](https://support.huaweicloud.com/api-rms/rms_04_0104.html) unset. Metrics still need a project and billing uses an account.

Provider options are identifiers and declarations, not credentials. They do not create external resources or enable billing exports.

```yaml
profiles:
  gcp-prod:
    provider: gcp
    options:
      asset_scope: projects/example-project
      # This project-level scope is required for GCP metrics; Monitoring/IAM are global calls.
      # Existing standard Billing Export table; project.dataset.table.
      billing_table: billing-project.billing_export.gcp_billing_export_v1_example
      # Optional BigQuery query-job project and dataset location.
      billing_project: billing-project
      billing_location: US

  huawei-prod:
    provider: huawei
    options:
      # Required for Huawei costs; explicitly choose china or intl (there is no default).
      billing_site: china

  tencent-prod:
    provider: tencent
    options:
      # The cost API does not return currency; declare the source currency.
      billing_currency: CNY
```

For the example's GCP and Azure profiles, configured regions remain useful result filters, but their metric semantics differ: GCP Monitoring and IAM do not fan out by region, whereas Azure subscription metrics require an exact region and send it to Azure Monitor. Cost APIs for every provider remain global/account/project-level per expanded target; configured or DSL regions filter normalized cost rows locally.

GCP inventory scopes use qualified identifiers such as `projects/42`, `folders/42`, and `organizations/42`. A row must match the selected scope type as well as its identifier. GCP fixed detail reads accept projects explicitly allowed by the profile. With only a folder or organization scope, each read first resolves the requested project through Resource Manager `projects.getAncestry`, requires a matching ancestor, and attaches the verified ancestry to result rows. This adds one read request and requires `resourcemanager.projects.get`; unavailable ancestry fails the request, and an outside project is rejected before its service details are read. Nested folders are supported. Billing and metrics still require explicit project scopes.

`gcp.options.billing_table` must name a preconfigured standard [Billing Export](https://cloud.google.com/billing/docs/how-to/export-data-bigquery) table (`project.dataset.table` using valid identifiers, validated statically by `validate-config` alongside `asset_scope`, `audit_folder_ids`, `billing_project`, and `billing_location`), and the profile must provide `scopes.projects` or a project-level `options.asset_scope`; the query always filters `project.id` to that project. Organization- and folder-only profiles cannot query the full billing table. The service only submits a parameterized read-only BigQuery query job and reads its result; it does not create or modify the export. `billing_project` defaults to the project part of `billing_table`, and `billing_location` is optional. The caller needs BigQuery query-job and table-data permissions described in [permissions.md](permissions.md). `huawei.options.billing_site` is required for Huawei cost queries and must be explicitly set to `china` or `intl`; omission reports the cost capability as `not_configured` and a query as `capability_unavailable`. Huawei OBS reads the optional `HUAWEICLOUD_SDK_SECURITY_TOKEN` environment variable for temporary credentials. `tencent.options.billing_currency` must be a three-letter uppercase code such as `CNY`; it is a configuration declaration because the Tencent cost summary response has no currency field. Tencent cost queries also require exactly one `scopes.accounts` entry because the API neither selects nor returns a target account.

## GCP audit ancestry

For `azure.monitor.get_ancestor_activity_log_settings`, set `options.audit_management_group_ids: "production,root-group"` and list the subscription in `scopes.subscriptions`. Each call verifies the requested group in that subscription’s Resource Graph ancestry before reading its diagnostic settings. [Resource Graph hierarchy example](https://learn.microsoft.com/en-us/azure/governance/resource-graph/samples/samples-by-category)

For `gcp.audit.get_effective_project_config`, set `options.audit_folder_ids: "123456789,234567890"` to allow reads of those folders in the requested project's ancestry. Set `scopes.organizations` for the organization and `scopes.projects` for the project. An exact folder in `options.asset_scope` also qualifies. The audit folder option applies to this operation and preserves the existing inventory query scopes. [GCP folder hierarchy](https://docs.cloud.google.com/resource-manager/docs/creating-managing-folders)

## Runtime commands

Version 0.2.0 provides these setup commands:

```sh
./cloudinquire init --config ~/.config/cloudinquire/config.yaml
./cloudinquire doctor --config ~/.config/cloudinquire/config.yaml --json
./cloudinquire client-config --config ~/.config/cloudinquire/config.yaml --output ./cloudinquire-client.json
```

`init` has two steps: reference an existing identity, then explicitly select scopes/regions/domains and optional metrics/cost prerequisites. It previews the new profile before confirmation and adds it without replacing an existing profile. Online setup discovers scope candidates and runs a bounded inventory diagnosis after saving; `--offline` skips both cloud phases. A failed post-save diagnosis leaves the profile saved and exits non-zero. Both cloud phases default to 30 seconds and accept `--timeout` up to two minutes; interactive input is not timed.

When the top-level `profiles` map comes from a YAML merge (`<<`), setup appends to the effective mapping and checks the saved configuration before replacing the file. An explicit `profiles` map takes priority over inherited maps.

`doctor` checks all enabled profiles by default, or one with `--profile NAME`. It reports local prerequisites, one inventory read operation, scope evidence, and static capability prerequisites separately. `configured_unverified`, `not_configured`, and `not_checked` never imply cloud permissions passed. Optional metrics/cost prerequisites do not gate basic resource readiness. `ready` and locally valid `offline` reports exit zero; `degraded` and `not_ready` exit non-zero. Unlike the reachability-oriented `probe-profile` aggregation, doctor reports `not_ready` if any selected profile has a hard failure. `--json` emits completed reports; argument/configuration errors go to stderr. `--offline` never performs a cloud probe. See [setup and diagnosis](setup.zh-CN.md) for individual checks and next steps.

`client-config` emits stdio `mcpServers` JSON by default, or native Codex TOML with `--client codex`, using shared executable/profile validation and absolute paths. `--binary` and `--name` customize the registration; `--output` only creates a new snippet file. Codex output includes `env_vars` for enabled profiles' standard credential references and common AWS/Azure identity selectors; repeat `--env-var NAME` for additional SDK/default-chain environment variables. No values are read or copied. The variables must exist in the process that starts Codex; this does not inject the current shell's environment into an already running app.

`client-config --client codex --install` merges into `$CODEX_HOME/config.toml`, falling back to `~/.codex/config.toml`. `--codex-config PATH` explicitly selects another file, including a project `.codex/config.toml` or Codex profile file. It reuses the YAML writer's lock, concurrent-content check and atomic save, preserving existing TOML bytes/comments and all other MCP entries. A matching command/args and sufficient `env_vars` is a no-op; local policy, extra variables and `enabled = false` remain intact. Conflicting names, malformed TOML, symlinks, or inline parent tables that cannot be extended without rewriting are rejected. Use another `--name`, or review the existing entry manually; no force overwrite is provided.

Installation prints JSON with `status` (`installed` or `unchanged`), `config_path`, `server_name`, `enabled`, `restart_required: true` and `connection_verified: false`; failures exit nonzero with an error on stderr. `--install` cannot be combined with `--output`; `--codex-config` requires install, and install/environment forwarding flags require the Codex format. Both generation and installation are offline. Installing settings does not reload Codex, enable a disabled entry, trust a project, or test cloud permissions. Restart/reconnect in Codex and verify the expected profile and query; see [setup](setup.zh-CN.md#codex-原生配置与自动接入) and [Agent setup](agent-setup.md).

`configure --input request.json --config PATH` is the non-interactive equivalent for local agents. Requests contain `name`, the existing `profile` schema, and optional `features` (`resources`, `metrics`, `costs`). File input and `--input -` accept one JSON object up to 64 KiB and reject unknown fields. Like init, this entry point requires enabled profiles, explicit scopes/regions and normalized service domains. Preview is always offline and writes nothing; it returns `plan.id`, the normalized request, destination and local doctor report. `--apply --plan-id ID` requires the same reviewed request and unchanged configuration, preserves existing settings, and then runs doctor (or local checks with `--offline`). `--discover` performs only the existing fixed scope discovery using credential references and never saves; it cannot be combined with apply/offline.

Configure prints one JSON report, including safe `error.code`, `error.field` and `error.message` when applicable. A successful preview exits zero even when local credentials are missing; inspect its doctor report. After an apply, `saved: true` remains true even if doctor fails and the command exits non-zero. `restart_required: true` means running servers must restart/reconnect; saving does not reload the in-memory registry. Plan IDs are content checks, not authorization credentials, and a same-name retry never overwrites a profile. See [Agent setup](agent-setup.md) for the complete workflow and error handling.



Validate a configuration without contacting cloud APIs:

```sh
./cloudinquire validate-config --config ~/.config/cloudinquire/config.yaml
```

Run a fixed read-only profile probe:

```sh
./cloudinquire probe-profile --profile aws-prod --config ~/.config/cloudinquire/config.yaml
./cloudinquire probe-profile --all --config ~/.config/cloudinquire/config.yaml --timeout 45s
```

`probe-profile` requires exactly one of `--profile NAME` and `--all`. Its timeout defaults to 30 seconds and may not exceed two minutes. It first checks each profile's configured readiness, then calls only the first registered `resources` inventory operation with a bounded page size of 100 and follows at most 10 provider cursors, stopping as soon as the declared scope is observed. The JSON report exposes profile/provider, authentication completion, declared and observed scope evidence, capability statuses, operation/region, `scope_verified`, `identity_status`, and sanitized error codes. It does not expose resource rows, request/response bodies, credentials, or principal identity details. A successful fixed read means `authenticated`; it is not proof that a principal identity API was called.

Scope evidence is deliberately conservative: `ready` requires exactly one configured resources scope and a match in the single probe result. If multiple resources scopes are configured, one matching scope is only partial evidence: the profile is `degraded` with `identity_status` `authenticated_partial_scope_evidence`. A successful read without a matching scope is `degraded` with `authenticated_scope_unverified`. Scope matching is declaration-type strict, including Huawei project scopes matching only observed `project_id` and Huawei account scopes matching only observed `account_id`. For `--all`, all profiles must be `ready` for aggregate `ready`; any reachable but incomplete profile yields `degraded`, and no reachable profile yields `not_ready`. The command still prints JSON for degraded/not-ready reports but exits non-zero.

Probe concurrency is bounded across profiles. A panic in a provider probe marks that profile `not_ready` with `internal_error` and leaves other profile results available. Cancellation stops new inventory reads, including requests for subsequent pages.

Start stdio (the default for desktop MCP clients):

```sh
./cloudinquire serve --transport stdio --config ~/.config/cloudinquire/config.yaml
```

Start local Streamable HTTP:

```sh
export CLOUDINQUIRE_AUTH_TOKEN='provided by the process secret environment'
./cloudinquire serve --transport http --config ~/.config/cloudinquire/config.yaml
```

HTTP endpoints:

- `/mcp`: MCP Streamable HTTP transport.
- `/healthz`: process health check.
- `/readyz`: requires the same Bearer token and Host/Origin checks as `/mcp`. It caches both fixed profile reports and probe errors for one minute from probe completion. Concurrent requests share one refresh; the first request after expiry starts a new bounded inventory probe. The refresh is independent of the initiating request cancellation and has its own timeout. Reports contain only aggregate `profiles`, `ready`, `degraded`, and `not_ready` counts plus probe/cache timestamps, and never profile rows or credentials. `ready` and `degraded` return HTTP 200; `not_ready` or a probe failure returns HTTP 503. A probe error returns only `status=not_ready` and `error_code=probe_failed`, without the underlying error message.

Loopback binding, a non-empty Bearer token, and Host/Origin validation are the safe defaults. Configure the token environment variable with `server.auth_token_env` (default `CLOUDINQUIRE_AUTH_TOKEN`); configure `server.allowed_hosts` and `server.allowed_origins` for the deployment. If remote access is required, terminate TLS and enforce network policy in an external reverse proxy. Keep the MCP process bound to a private interface unless the deployment explicitly supplies that boundary.

## Limits and lifecycle

The process also bounds pending MCP query pages by count, rows and estimated memory. If one continuation exceeds the store capacity, reduce the requested fields or row limit and start a new query. See [bounds and pagination](dsl.md#bounds-and-pagination).

The engine applies fixed upper bounds to execution targets, provider requests, scanned items, total execution time, page size, concurrency, and cursor TTL. Configuration may tighten these values; it cannot loosen them through a query. The current YAML keys are `limits.max_targets`, `max_provider_requests`, `max_scanned_items`, `max_page_size`, `default_timeout`, `max_timeout`, `cursor_ttl`, and `concurrency`; duration values use Go duration syntax such as `30s` and `10m`. Cursor state is in process memory, bounded by TTL, and is lost on restart. HTTP readiness uses a one-minute cache TTL and a 15-second probe timeout, tightened by `limits.max_timeout` when that configured maximum is lower.

SDK diagnostics go to stderr. Structured provider-call audit records contain correlation ID, provider, profile, source/operation, scope, region, attempt/request counts, duration, rows/scanned counts, status, and safe error code/retryability. `cloud_native_read` also returns the correlation as `request_id`. Audit records must not contain credentials, request bodies, raw cloud responses, object contents, database rows, messages, log events, secret values, or connection details. Probe and readiness evidence does not replace the seven-provider live resource matrix or provider-audit acceptance.
