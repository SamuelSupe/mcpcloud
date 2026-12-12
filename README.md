![CloudInquire logo](assets/brand/cloudinquire.svg)

# CloudInquire

CloudInquire is a read-only query tool for multi-cloud environments. Use one query language to inspect cloud resources, IAM, security configuration, metrics, and costs from a terminal or an MCP client. The same binary runs both interfaces and reads from **AWS, Google Cloud, Azure, Alibaba Cloud, Huawei Cloud, Tencent Cloud, and Volcengine**.

[Download v0.6.2](https://github.com/SamuelSupe/cloudinquire/releases/tag/v0.6.2) · [中文安装指南](docs/install.zh-CN.md) · [DSL reference](docs/dsl.md) · [MCP tools](docs/tools.md) · [Logo](assets/brand/README.md)

**Upgrading to v0.6.2?** This release reduces MCP startup work and fixes incomplete metric and billing reads. Restart the server and reconnect your client after replacing the binary. Review queries that mix wildcard and named regions or refer to detail columns after `summarize`. [Upgrade notes](https://github.com/SamuelSupe/cloudinquire/blob/v0.6.2/docs/releases/v0.6.2.md)

## Install

| Platform | Intel / AMD 64-bit | ARM64 |
| --- | --- | --- |
| Linux | [amd64 · tar.gz](https://github.com/SamuelSupe/cloudinquire/releases/download/v0.6.2/cloudinquire_v0.6.2_linux_amd64.tar.gz) | [arm64 · tar.gz](https://github.com/SamuelSupe/cloudinquire/releases/download/v0.6.2/cloudinquire_v0.6.2_linux_arm64.tar.gz) |
| Windows | [amd64 · zip](https://github.com/SamuelSupe/cloudinquire/releases/download/v0.6.2/cloudinquire_v0.6.2_windows_amd64.zip) | [arm64 · zip](https://github.com/SamuelSupe/cloudinquire/releases/download/v0.6.2/cloudinquire_v0.6.2_windows_arm64.zip) |

Verify the archive against the [SHA256 checksums](https://github.com/SamuelSupe/cloudinquire/releases/download/v0.6.2/SHA256SUMS), extract it, and open a terminal in the extracted directory. The examples below use `./cloudinquire`. In PowerShell use `.\cloudinquire.exe`.

To build from source with only specific clouds linked (reducing binary size, compile time, and SDK surface), pass any combination of `no_aws`, `no_gcp`, `no_azure`, `no_alibaba`, `no_huawei`, `no_tencent`, and `no_volcengine`:

```sh
# Example: AWS-only build (default build enables all seven clouds)
go build -tags "no_gcp no_azure no_alibaba no_huawei no_tencent no_volcengine" ./cmd/cloudinquire
```

Upgrading from MCPCloud? See the [migration steps](docs/install.zh-CN.md#upgrade-from-mcpcloud) for existing profiles, scripts, and MCP clients.

## Run your first query

**1. Explore offline.** English help is built into the binary and works before you configure an account.

```sh
./cloudinquire help
./cloudinquire help dsl
```

**2. Connect a read-only identity.** The setup wizard records a profile name, credential reference, and allowed scope. Keep credentials in the provider's SDK credential store, workload identity, or environment. Use `init --offline` to prepare the configuration before you have cloud access. [Configuration examples](examples/config.example.yaml) · [Required permissions](docs/permissions.md)

```sh
./cloudinquire init --config config.yaml
./cloudinquire doctor --config config.yaml --json
```

**3. Discover, plan, and read.** Replace `aws-prod` with the profile you created. The first three commands inspect your configuration and plan locally. Only the last command contacts the cloud. The standalone CLI runs each query directly in its own process.

```sh
./cloudinquire profiles --config config.yaml
./cloudinquire schema --config config.yaml --provider aws --source resources
./cloudinquire explain --config config.yaml 'resources | scope profile in ("aws-prod") | fields region, kind, name | limit 10'
./cloudinquire query --config config.yaml 'resources | scope profile in ("aws-prod") | fields region, kind, name | limit 10'
```

## What can I query?

| Question | DSL source | What to inspect |
| --- | --- | --- |
| Which resources exist, and how are they configured? | `resources` | Inventory, tags, and optional per-resource details from `include posture` |
| Who has a role or policy binding? | `iam` | Principals, roles, bindings, and supported trust or policy details |
| Which firewall rules allow a given source or port? | `network_rules` | Direction, peer ranges, protocol, ports, and provider-specific rule semantics |
| Which storage resources have public grants? | `storage_access` | ACLs, policy grants, public-access blocks, and evidence of effective access |
| Which databases expose public access or lack a backup? | `database_posture` | Public access, TLS, encryption, backup settings, and optional `include backups` history |
| Where is audit logging configured? | `audit_posture` | Trail or sink settings, destinations, and available delivery evidence |
| How did usage and spend change? | `metrics`, `costs` | Time series and billing records over an explicit range, with cost aggregates grouped by currency |

For example, find storage resources where the adapter has established anonymous read access. Replace the profile name with yours.

```sh
./cloudinquire schema --config config.yaml --source storage_access
./cloudinquire query --config config.yaml 'storage_access | scope profile in ("azure-prod") | where attributes.anonymous_read == true | fields id, region, attributes.anonymous_read | limit 20'
```

> [!IMPORTANT]
> For CSPM decisions, check both the field's evidence and the completeness of the scan. A missing field is unknown. An empty result with target errors or `stats.truncated=true` cannot establish that every resource passed. Available fields and required permissions vary by provider. [Provider coverage](docs/providers.md) · [CSPM evidence gaps](https://github.com/SamuelSupe/cloudinquire/blob/v0.6.2/docs/cspm-todo.md)

## Use the CLI in a script or agent

`query` and `native-read` write one versioned JSON object to stdout. Diagnostics and audit records go to stderr. Exit code `0` means `ok`. Exit code `1` can still carry usable rows. Preserve the result, inspect `status`, `error.code`, `error.retryable`, and `request_id`, and check DSL `coverage`, `errors`, and `stats.truncated` before making a decision. When `stats.input_truncated` is true, any aggregate covers only the input read. When only `stats.limit_truncated` is true, the requested `limit` bounded the output.

```sh
# inventory.dsl contains the DSL for your query.
rc=0
./cloudinquire query --config config.yaml --file inventory.dsl >result.json 2>audit.log || rc=$?
jq '{status, request_id, coverage, truncated: .stats.truncated, errors, error}' result.json
exit "$rc"
```

For a service-specific read, use an operation listed in `schema.operations`. A paginated `native-read` returns one page. Reuse the original parameters and page size with the returned `next_cursor` until it is empty. [Agent setup](docs/agent-setup.md) · [CLI response contract](docs/install.zh-CN.md#cli-机器接口)

```sh
./cloudinquire help native-read
./cloudinquire help errors
```

## Connect an MCP client

```sh
./cloudinquire serve --transport stdio --config config.yaml
```

Configure the client to launch that command. For Codex, preview the native TOML with `./cloudinquire client-config --client codex --config config.yaml`. Add `--install` to register it, then reconnect the client. For HTTP transport, bearer authentication, and readiness probes, see the [runtime configuration](docs/configuration.md) and [setup guide](docs/setup.zh-CN.md).

| Task | MCP tools |
| --- | --- |
| Learn the interface and discover configured capabilities | `cloud_help`, `cloud_profiles`, `cloud_schema` |
| Preview a plan and execute a bounded query | `cloud_explain`, `cloud_query` |
| Read a registered service operation with typed parameters | `cloud_native_read` |

Both interfaces enforce configured scopes, operation allowlists, and execution limits. Audit records identify the request, target, outcome, and request counts. The read interfaces expose normalized metadata and evidence while keeping secrets and raw provider responses out of results. [MCP input and output schemas](docs/tools.md) · [Release notes](https://github.com/SamuelSupe/cloudinquire/releases/tag/v0.6.2)
