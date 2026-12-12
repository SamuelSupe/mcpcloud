# MCP tool reference

The MCP layer exposes six read-only tools. The exact JSON schema advertised by a running binary is authoritative; the examples below match the current CLI and `internal/mcpserver` tool handlers. `cloud_help` provides structured guidance without a cloud call. Resource and IAM queries dispatch to the seven inventory adapters, including 63 product-level native operations (seven providers × nine shared suffixes). The same native tool also exposes seven service-level compute-instance detail operations, 16 managed database/cache/Kubernetes/storage detail operations, and two Volcengine VKE topology list operations. `metrics` and `costs` dispatch through the seven read-only DSL connectors described in [docs/providers.md](providers.md). Connector/configuration status is not proof of live credentials, permissions, or data.

Agent onboarding is available through the CloudInquire CLI command `configure`, with JSON preview/apply/discovery modes; see [Agent setup](agent-setup.md). Codex registration is available through `client-config --client codex --install`, which preserves existing client settings and reports registration separately from connection verification. Both require local command access and are not additional MCP tools. The server still loads profiles at startup, so a saved profile needs restart/reconnection before `cloud_profiles` can see it.

## `cloud_help`

`cloud_help` returns structured, provider-aware guidance before using the other read-only tools. Its input is strictly `{topic?, provider?, source?}`; no `query`, `operation`, `params`, `cursor`, credentials, URL, or provider action is accepted as part of the help contract. `topic` is optional and accepts only `quickstart`, `dsl`, `profiles`, `resources`, `iam`, `metrics`, `costs`, `native`, `pagination`, `errors`, or `security`. An omitted or blank topic returns the `index`. `provider` and `source` are optional filters for the guidance and generated examples; they do not authorize, select, or execute a cloud request. Invalid topic/provider/source values return a safe error.

The returned `HelpOutput` has these meanings:

| Field | Meaning |
| --- | --- |
| `topic` | Selected topic, or `index` when topic is empty. |
| `summary` | Short explanation of the selected topic. |
| `topics` | Topic catalog, populated by the index response. |
| `recommended_flow` | Ordered `{tool, purpose, arguments}` guidance steps. The index and quickstart flow is `cloud_profiles` → `cloud_schema` → `cloud_explain` → `cloud_query`. |
| `rules` | Read-only, DSL, scope, pagination, or security rules for the topic. |
| `examples` | Named `{tool, arguments}` examples using placeholders where a runtime value is required. |
| `related_topics` | Topic names for the next relevant help page. |

`cloud_help` itself does not access a cloud API. Its text and examples are guidance, not live readiness evidence. Minimal MCP inputs are:

```json
{}
```

```json
{"topic":"metrics","provider":"aws"}
```

```json
{"topic":"native"}
```

Metrics and costs remain DSL-only sources. The `metrics` and `costs` help topics show only restricted DSL selector examples or resource-dimension placeholders and prerequisites; they do not accept original-provider query language or arbitrary actions. The `native` topic is only a fallback when normalized DSL fields are insufficient: first call `cloud_schema`, select an operation already registered in `cloud_schema.operations`, and use exactly its declared `params`. Never copy the placeholder `OPERATION_FROM_CLOUD_SCHEMA` or invent parameters. Dynamic operation availability remains authoritative in `cloud_schema.operations`.

The help guidance also preserves the pagination and safety boundaries: `cloud_query` continuation accepts only the opaque, short-lived cursor returned by a prior result; native inventory cursors are passed back only as returned; fixed service-detail operations reject cursors unless cloud_schema describes pagination. Do not put credentials, tokens, private keys, passwords, connection strings, user data, object/database/log/message bodies, kubeconfigs, certificates, secrets, arbitrary URLs/actions, or complete SDK responses into help input or examples. `cloud_help`, `cloud_profiles`, `cloud_schema`, and `cloud_explain` do not call cloud APIs.

## `cloud_query`

Use the DSL as the primary query interface. The first request contains a `query` and may set a bounded `page_size` and `timeout_ms`:

```json
{
  "query": "resources | scope provider in (\"aws\") | where domain == \"compute\" | fields provider, profile, region, id, name | limit 25",
  "page_size": 25,
  "timeout_ms": 30000
}
```

Omitting `page_size` uses the smaller of 100 and the configured maximum.

The result contains `query_id`, `status`, `columns`, `rows`, `coverage`, `errors`, `stats`, and an optional `next_cursor`. `status` is `ok`, `partial`, or `failed`. A partial result preserves successful rows and returns a safe per-target error with provider/profile/region, code, operation when known, and retryability.

For DSL queries, `stats.input_truncated` means some required input was unavailable. Use any returned aggregates as subtotals and inspect `errors` and `coverage`. `stats.limit_truncated` means the DSL output limit was applied. Both flags can be true and are omitted when false. `stats.truncated` remains the logical OR of the two. If every target fails before returning a page, the status is `failed`.

Both `cloud_query` and `cloud_native_read` emit the same JSON numbers in structured content and in their text fallback. Use a decimal-aware JSON decoder for billing amounts and retain integer precision for large counters.

A repeated pagination cursor from a provider produces `invalid_provider_response`. The target counts as failed and the engine keeps rows from its earlier pages.

For a subsequent page, send the opaque cursor according to the running tool schema:

```json
{"cursor":"<short-lived-server-token>"}
```

The cursor is single-use, bounded by TTL, and held in process memory. It becomes invalid after expiry or process restart. If the remaining result exceeds the [cursor storage budget](dsl.md#bounds-and-pagination), the initial call returns a tool error. Project fewer columns or lower the DSL limit and retry. Keep native provider cursors separate from `cloud_query` cursors.

## `cloud_explain`

`cloud_explain` accepts the same DSL query and performs parse, validation, target expansion, and capability planning without a cloud API call:

```json
{
  "query": "costs | scope profile in (\"aws-prod\") | range last 168h | summarize sum(amount) by currency"
}
```

The result identifies `source`, target `profiles`, concrete `targets` (profile/provider/optional scope/region), the filter, requested fields, limit, capabilities, and any `capability_errors`. `pushdown` and `residual` identify source/provider target planning versus local stages when present. Region semantics are source-specific: Azure subscription metrics require an exact region and pass it as the provider `region` parameter; GCP IAM/metrics do not fan out by region; and all costs use one potentially paginated billing query per expanded target, with explicit DSL region constraints applied to normalized rows locally. Filter expressions are residual and evaluated after normalization.

## `cloud_schema`

This no-credential tool returns the supported providers, sources (`resources`, `iam`, `metrics`, `costs`, `network_rules`, `storage_access`, `database_posture`, `audit_posture`), domains, resource kinds, expression operators, the complete DSL field directory, pipeline stages, and native field allow-lists. `fields` is a union directory for all sources; source applicability comes from the capability metadata and the source-aware DSL validator. IAM-only fields are `principal`, `principal_type`, `resource_id`, `roles`, `actions`, `effect`, and `condition`; metrics-only fields are `metric`, `timestamp`, `value`, `unit`, and `dimensions`; costs-only fields are `date`, `amount`, and `currency`. Cross-source references are rejected before explain/query. `native_fields` is generated from the shared `model.NativeFields` map that the DSL validator uses; it is the authoritative per-provider allow-list for `native.*` references. It separates three capability/operation views:

- `resource_posture` lists the per-resource detail fields, permissions, and native operations for `resources | include posture` and `iam | include posture`. Field paths are relative to `attributes`.
- Registered specialized operations can expose `result_fields` and `permissions`. The schema also defines `evidence_states` used by field-level collectors.
- `capability_matrix` describes the seven-cloud product baseline by provider and source. In v0.6.2, custom builds using `no_<cloud>` tags still list excluded clouds here. Use `validate-config` to confirm the binary can load a profile and `operations` to discover registered reads. Entries for supported `network_rules`, `storage_access`, `database_posture`, and `audit_posture` providers list `query_fields`, required DSL `permissions`, and related native operations. Supported database backup connectors advertise `backup_query_operation` and `backup_query_permissions` for `include backups`. Profile prerequisites are reported by `profile_capabilities`.
- `profile_capabilities`: capabilities for currently configured profiles. Each entry includes `profile` and can report `not_configured` or provider-specific notes for missing scopes/options such as exact regions, project scopes, or billing settings.
- `operations`: deduplicated typed read operations registered by the currently configured profile adapters. With all seven adapters configured, this includes the 63 product-level operations, seven compute-instance detail operations, and 16 managed database/cache/Kubernetes/storage detail operations documented below, in addition to the base inventory operations. It is not a static promise for every provider; an operation must be present here before `cloud_native_read` can call it. The optional `source`, `provider`, and `kind` inputs filter capability views; `provider` filters the operation list.

The profile capabilities and registered operations describe the profiles loaded by this process. Resource capabilities are marked `inventory` (metadata coverage, not comprehensive service coverage); metrics and costs are marked `available` or `not_configured` with an explanatory note. Neither the static baseline nor profile capabilities proves live credentials, permissions, service enablement, or data; inspect the notes and confirm with a narrow query.

The DSL requires `include native` before a `native.*` path can be used in `fields`, `where`, `sort`, or `summarize`. The path must match the shared `native_fields` allow-list; unknown or deeper paths such as `native.password`, `native.unknown`, or `native.foo.bar` are rejected during parsing/validation. For each row, predicates and projections can see only the native keys listed for its provider in `native_fields`. This gate applies to DSL expressions and projections independently of the registered `cloud_native_read` operation schemas.

## `cloud_profiles`

This no-credential tool returns configured profile names, provider IDs (`aws`, `gcp`, `azure`, `alibaba`, `huawei`, `tencent`, `volcengine`), scopes, regions, and readiness/status. An optional `provider` input limits readiness checks to profiles for that cloud. It must not return credential values, environment contents, private keys, SDK responses, or raw provider errors. A profile can be configured but not ready because credentials, permissions, provider-side inventory services, or representative resources are missing.

## `cloud_native_read`

Use this only when a normalized DSL field is insufficient and `cloud_schema` lists the operation. The request identifies a profile, a registered operation, bounded parameters, a top-level region, and page size. For example, the AWS product operation has no provider parameters; its region is the top-level `region` field:

```json
{
  "profile": "aws-prod",
  "operation": "aws.compute.list_instances",
  "region": "ap-southeast-1",
  "params": {},
  "page_size": 25
}
```

The operation name and parameter shape are selected from the registry. Arbitrary URLs, HTTP methods, API action names, SDK method names, provider-native query strings, and write operations are rejected before a provider call. The 63 product-level operation names and their exact `params` schemas are:

An exact top-level `region` filters native resource inventory, including the shared product lists. Alibaba, Huawei, Tencent and Volcengine also accept `params.region`. Azure Resource Graph accepts `params.location` and keeps its IAM inventory global unless a location is explicitly supplied in `params`. Conflicting exact regions on a regional inventory request return `invalid_parameter` before a provider call. Keep the region and other filters unchanged on continuation.

Volcengine Resource Center rejects `ProjectName` and `Service` as API filter keys. The adapter applies `params.project_name` and the internal product service selector to each normalized page. Continue the returned cursor to obtain a complete project result.

| Provider | Product-level operation names | `params` schema for each listed operation |
| --- | --- | --- |
| AWS | `aws.compute.list_instances`, `aws.compute.list_disks`, `aws.storage.list_buckets`, `aws.network.list_resources`, `aws.iam.list_resources`, `aws.database.list_resources`, `aws.kubernetes.list_resources`, `aws.monitoring.list_alarms`, `aws.logging.list_resources` | No parameters. `region` is the top-level native-read region. |
| GCP | `gcp.compute.list_instances`, `gcp.compute.list_disks`, `gcp.storage.list_buckets`, `gcp.network.list_resources`, `gcp.iam.list_resources`, `gcp.database.list_resources`, `gcp.kubernetes.list_resources`, `gcp.monitoring.list_alarms`, `gcp.logging.list_resources` | `scope`: string |
| Azure | `azure.compute.list_instances`, `azure.compute.list_disks`, `azure.storage.list_buckets`, `azure.network.list_resources`, `azure.iam.list_resources`, `azure.database.list_resources`, `azure.kubernetes.list_resources`, `azure.monitoring.list_alarms`, `azure.logging.list_resources` | `subscriptions`: array of strings; `resource_group`: string; `name`: string; `location`: string |
| Alibaba Cloud | `alibaba.compute.list_instances`, `alibaba.compute.list_disks`, `alibaba.storage.list_buckets`, `alibaba.network.list_resources`, `alibaba.iam.list_resources`, `alibaba.database.list_resources`, `alibaba.kubernetes.list_resources`, `alibaba.monitoring.list_alarms`, `alibaba.logging.list_resources` | `view`: string; `resource_id`: string; `resource_name`: string; `resource_group_id`: string; `region`: string |
| Huawei Cloud | `huawei.compute.list_instances`, `huawei.compute.list_disks`, `huawei.storage.list_buckets`, `huawei.network.list_resources`, `huawei.iam.list_resources`, `huawei.database.list_resources`, `huawei.kubernetes.list_resources`, `huawei.monitoring.list_alarms`, `huawei.logging.list_resources` | `region`: string; `id`: string; `name`: string; `enterprise_project_id`: string |
| Tencent Cloud | `tencent.compute.list_instances`, `tencent.compute.list_disks`, `tencent.storage.list_buckets`, `tencent.network.list_resources`, `tencent.iam.list_resources`, `tencent.database.list_resources`, `tencent.kubernetes.list_resources`, `tencent.monitoring.list_alarms`, `tencent.logging.list_resources` | `view_id`: string; `resource_id`: string; `resource_alias`: string; `region`: string; `zone`: string; `vpc_id`: string; `subnet_id`: string |
| Volcengine | `volcengine.compute.list_instances`, `volcengine.compute.list_disks`, `volcengine.storage.list_buckets`, `volcengine.network.list_resources`, `volcengine.iam.list_resources`, `volcengine.database.list_resources`, `volcengine.kubernetes.list_resources`, `volcengine.monitoring.list_alarms`, `volcengine.logging.list_resources` | `resource_id`: string; `region`: string; `project_name`: string |

All declared parameters are typed filters. Omitted parameters use the provider or profile defaults where supported. Undeclared parameters are rejected. The [product list table](providers.md#provider-capability-and-readiness) specifies the accepted domain and kinds for each suffix, including AWS network interfaces and Tencent NAT gateways.

These are inventory/resource-graph-backed read-only control-plane metadata operations, not service-detail SDK operations. Each product operation delegates to the provider's fixed inventory backend and filters normalized rows for its domain/kinds after the provider returns a page. Therefore a response can contain an empty `rows` array while `next_cursor` is non-empty; continue with that cursor to scan the next provider page. The request remains constrained by the configured profile scope, registered operation, and declared parameter types/allow-list. Unknown profiles, unregistered operations, oversized pages, and provider errors are returned as safe errors. Metrics and costs are DSL-only connectors and intentionally have no `cloud_native_read` operation.

### Service-level compute instance detail operations

These seven operations are distinct from the 63 inventory product operations. Each accepts only the required typed parameters below, performs one fixed provider compute read, and returns at most one normalized compute row. The top-level `region` is part of the `cloud_native_read` input; it is not a provider `params` key unless listed below. A detail operation rejects unknown parameters, requires its listed fields, and rejects a continuation `cursor`; it is not a list or pagination surface.

| Provider | Exact operation name | Required `params` | Scope and region rule |
| --- | --- | --- | --- |
| AWS | `aws.ec2.describe_instance` | `instance_id`: string | Top-level `region` must be exact; profile must contain exactly one `scopes.accounts` entry. |
| GCP | `gcp.compute.instances.get` | `project_id`: string; `zone`: string; `instance`: string | `project_id` must be explicitly allowed or have verified ancestry within the profile folder/organization; `zone` is required. |
| Azure | `azure.compute.virtual_machines.get` | `subscription_id`: string; `resource_group`: string; `name`: string | `subscription_id` must be in the profile subscription allowlist. |
| Alibaba Cloud | `alibaba.ecs.describe_instance_attribute` | `instance_id`: string | Top-level `region` must be exact; profile must contain exactly one `scopes.accounts` entry. |
| Huawei Cloud | `huawei.ecs.show_server` | `project_id`: string; `server_id`: string | `project_id` must be in the profile project allowlist; top-level `region` must be exact. |
| Tencent Cloud | `tencent.cvm.describe_instances` | `instance_id`: string | Top-level `region` must be exact; profile must contain exactly one `scopes.accounts` entry. |
| Volcengine | `volcengine.ecs.describe_instances` | `instance_id`: string | Top-level `region` must be exact; profile must contain exactly one `scopes.accounts` entry. |

Example with a project-scoped provider:

```json
{
  "profile": "gcp-prod",
  "operation": "gcp.compute.instances.get",
  "params": {
    "project_id": "example-project",
    "zone": "asia-southeast1-a",
    "instance": "web-1"
  }
}
```

The normalized detail row contains common identity/scope/state fields and only provider-supplied stable compute attributes. The documented attribute categories are `instance_type`, CPU and memory when supplied, image, network/VPC/subnet and private/public IPs, security-group information when supplied, OS, and billing mode. Provider-specific normalized keys may be absent when the response does not provide that value; the implementation never falls back to arbitrary metadata. UserData/customData, arbitrary metadata, admin/password fields, console/VNC material, credentials, and other data-plane or sensitive fields are excluded, and a complete SDK response is never serialized.

### Managed database, cache, Kubernetes, and storage service-level detail operations

These 16 operations are distinct from the 63 inventory product operations and the seven compute-instance detail operations. Each returns at most one normalized metadata row for one named resource. Cluster posture can make additional fixed reads for its bound endpoint, key or audit settings. Partial reads preserve independently collected fields and include the resource error. The public operation names and parameter schemas below are the exact registry contract; each listed parameter is a required string and no other parameter is accepted.

| Provider | Managed service operation, fixed read API, and `params` | Kubernetes operation, fixed read API, and `params` | Scope and region rule |
| --- | --- | --- | --- |
| AWS | `aws.rds.describe_db_instance` → RDS `DescribeDBInstances`; `db_instance_identifier`: string | `aws.eks.describe_cluster` → EKS `DescribeCluster`; `name`: string | Top-level `region` must be exact; profile must contain exactly one account. |
| GCP | `gcp.sql.instances.get` → Cloud SQL Admin `instances.get`; `project_id`: string, `instance`: string | `gcp.container.clusters.get` → GKE Container `clusters.get`; `project_id`: string, `location`: string, `cluster`: string | `project_id` must be explicitly allowed or have verified ancestry within the profile folder/organization. GKE `location` is required and validated; these operations do not require an exact top-level region or account. |
| Azure | `azure.dbforpostgresql.flexible_servers.get` → ARM `Microsoft.DBforPostgreSQL/flexibleServers` GET (`api-version=2025-08-01`); `subscription_id`: string, `resource_group`: string, `name`: string | `azure.containerservice.managed_clusters.get` → ARM `Microsoft.ContainerService/managedClusters` GET (`api-version=2025-10-01`); `subscription_id`: string, `resource_group`: string, `name`: string | `subscription_id` must be in the profile subscription allowlist; no exact top-level region or account is required by these adapters. |
| Alibaba Cloud | `alibaba.rds.describe_db_instance_attribute` → RDS `DescribeDBInstanceAttribute`; `db_instance_id`: string | `alibaba.cs.describe_cluster_detail` → Container Service `DescribeClusterDetail`. For the endpoint rules, bound Secrets key and audit switch use `alibaba.cs.get_control_plane_posture`. Both take `cluster_id`: string | Top-level `region` must be exact; profile must contain exactly one account. |
| Huawei Cloud | `huawei.rds.list_instances` reads RDS `ListInstances` with the `instance_id` ID filter using `project_id` and `instance_id`. | `huawei.cce.show_cluster` reads `ShowCluster`, its control-plane security group, referenced KMS key and audit configuration using `project_id` and `cluster_id`. | `project_id` must be in the profile project allowlist. Top-level `region` must be exact. |
| Tencent Cloud | `tencent.cdb.describe_db_instances` reads TencentDB `DescribeDBInstances` with `InstanceIds:[instance_id]` and `Limit:1`. | `tencent.tke.describe_cluster` reads `DescribeClusters` by `cluster_id`. `tencent.tke.describe_cluster_endpoint_status` reads endpoint and audit configuration, the installed Secrets KMS plugin and its key metadata for the same `cluster_id`. | Top-level `region` must be exact. The profile must contain exactly one account. |
| Volcengine | `volcengine.rdsmysql.describe_db_instance_detail` → RDS MySQL `DescribeDBInstanceDetail`; `instance_id`: string. `volcengine.redis.describe_db_instance_detail` → Cache for Redis `DescribeDBInstanceDetail`; `instance_id`: string. `volcengine.tos.get_bucket_info` → TOS `GetBucketInfo` without object listing; `bucket_name`: string | `volcengine.vke.list_clusters` → VKE `ListClusters` with `Filter.Ids:[cluster_id]`, page 1, size 1; `cluster_id`: string | Top-level `region` must be exact; profile must contain exactly one account. |

The request schema is closed: undeclared parameters and a continuation `cursor` are rejected. These are fixed read APIs, not arbitrary SDK method, action, URL, HTTP path, or provider-query injection. They issue fixed service reads with no continuation cursor. GCP folder/organization-only profiles first make one Resource Manager `projects.getAncestry` read to authorize the project and populate verified `folder_ids`/`organization_id`; denied or unverifiable ancestry prevents the detail read. Explicit project scopes retain their existing checks. `attributes.posture` is an allow-listed map of provider-supplied posture values; keys are provider-specific and optional, not a universal field set. In particular, GCP Cloud SQL uses `customer_managed_encryption_key_enabled`, while AWS RDS `logging_enabled` and `audit_enabled` are emitted only when the primary response contains CloudWatch log-export entries, with the latter requiring an audit export. `attributes.related` contains only unique identifiers taken from the primary response, with a maximum of 100 identifiers per key.

The normalized result never returns a password, connection string, database endpoint, storage endpoint, bucket owner, KMS key ID, kubeconfig, certificate, token, secret, `user_data`, logs, database rows, message/body, or a complete SDK response. Provider-supplied stable identity, state, network, billing, version, and posture metadata may be absent when the primary response does not provide it. The 16 managed database/cache/Kubernetes/storage detail operations are live-unverified in this repository; live acceptance remains blocked / not started. Existing 63 inventory operations and seven compute-instance detail operations remain compatible. Metrics and costs remain DSL-only and are not registered native operations.

The seven storage providers offer typed native operations to verify the evidence advertised by `storage_access`. The GCP operation requires an explicit project and verifies bucket ownership before reading IAM. Huawei Cloud OBS uses a configured account domain ID. See [native storage verification](dsl.md#storage-access) for operation names, parameters, and coverage.

### Volcengine VKE topology list operations

`volcengine.vke.list_node_pools` and `volcengine.vke.list_nodes` call the fixed VKE `ListNodePools` and `ListNodes` APIs. Both require only `params.cluster_id`, an exact top-level `region`, and exactly one profile account. The cluster ID is pushed into `Filter.ClusterIds`; results are paginated through the normal opaque MCP cursor and filtered again to the requested cluster. Output contains bounded normalized identity, state, node-pool association, capacity, instance/image/network identifiers, and posture metadata. Initialization scripts, labels, taints, private addresses, kubeconfigs, certificates, tokens, and complete SDK responses are excluded.

### Volcengine network and TOS configuration operations

Volcengine registers ten fixed reads: CLB instance, listeners, listener health and server-group membership; EIP attributes; NAT list, instance, SNAT and DNAT; and TOS bucket configuration. List operations use the provider's numeric pagination behind the opaque MCP cursor. `volcengine.nat.list_nat_gateways` requires `params.project_name` and accepts `network_type=internet|intranet`; both are pushed into `DescribeNatGateways`, making it the authoritative public/private empty-project check because Resource Center does not index the observed NAT gateway. TOS configuration returns ACL public-access posture, versioning, lifecycle counts, and delayed bucket statistics without listing or reading objects. NAT address/port mappings, backend addresses, ACL principals, owner identifiers, credentials, certificates, and object bodies are excluded.

Example database detail read:

```json
{
  "profile": "gcp-prod",
  "operation": "gcp.sql.instances.get",
  "params": {
    "project_id": "example-project",
    "instance": "orders-db"
  }
}
```

## Sensitive-data contract

None of the tools accept credentials as arguments. `cloud_query` and `cloud_native_read` return normalized fields for the requested source or operation. Object bodies, database rows, database endpoints, connection strings, messages, message bodies, log events, kubeconfigs, certificates, tokens, secret values, connection credentials, `user_data`, and raw Kubernetes responses are outside the contract. Explicit AKS and GKE Node and Pod reads return allow-listed metadata. Native output is opt-in and restricted to adapter-controlled normalized fields; a complete SDK response must never be returned.

Alibaba Redis fixed detail: `alibaba.redis.describe_instance_attribute` takes only `instance_id`, requires one configured account and an exact allowed region, and calls R-kvstore `DescribeInstanceAttribute` (2015-01-01). It returns one matching cache row with status, engine version, memory capacity in MB, instance class, architecture, node type and billing mode. Connection endpoints, IPs, ports, security-IP lists and raw configuration are not returned. Cursors and arbitrary request parameters are rejected.

### ACK metrics-server collection configuration

`alibaba.cs.get_metrics_server_config` takes only `params.cluster_id`, one configured account, and an exact allowed top-level region. It first verifies cluster ID and region using `DescribeClusterDetail`, then calls `GetClusterAddonInstance` for the fixed `metrics-server` component. The returned cluster row includes `attributes.metrics_server` with name, version, component state and `cloudmonitor_collection` (`enabled`, `disabled`, or `unknown`). Missing, null or unrecognized `CmsEnabled` values stay unknown. This is the registered component configuration, not proof of runtime health or metric availability. Raw configuration and credentials are excluded. No kubeconfig or Kubernetes API access is used by this operation.

ACK CloudMonitor metrics use namespace `acs_k8s`, dimensions `userId` and `cluster`, and metrics `cluster.cpu.utilization` and `cluster.memory.utilization` (percent). For example, use `acs_k8s::cluster.cpu.utilization?userId=ACCOUNT_ID&cluster=CLUSTER_ID` as the metric selector. Empty results are not zero utilization. Legacy `acs_kubernetes` group metrics are a different interface.

## Tencent direct reads and verified metrics

Tencent direct reads below bypass Resource Center inventory. They require one configured account, an exact allowed region, and separate service read permissions. Resource Center still needs activation for unified inventory; billing visibility is independent.

| Operation | Required parameter | Scope |
| --- | --- | --- |
| `tencent.tke.describe_cluster_instances` | `cluster_id` | Paginated node metadata |
| `tencent.redis.describe_instance` | `instance_id` | Redis instance metadata |
| `tencent.vpc.describe_address` | `address_id` | EIP metadata and binding |
| `tencent.vpc.describe_nat_gateway` | `nat_gateway_id` | NAT metadata and EIP IDs |
| `tencent.vpc.describe_snat_rules` | `nat_gateway_id` | Paginated SNAT metadata |
| `tencent.vpc.describe_dnat_rules` | `nat_gateway_id` | Paginated DNAT protocol and ports |
| `tencent.clb.describe_load_balancer` | `load_balancer_id` | CLB instance metadata |
| `tencent.clb.describe_listeners` | `load_balancer_id` | Listener metadata |
| `tencent.clb.describe_targets` | `load_balancer_id` | Target bindings |
| `tencent.clb.describe_target_health` | `load_balancer_id` | Binding health observations |
| `tencent.cos.describe_bucket_config` | `bucket` | ACL public-group flags, versioning and lifecycle counts |

Direct detail output excludes raw addresses, certificates, domains, URLs and embedded rule bodies. COS uses the official COS SDK, validates the ACL owner against the configured account and checks bucket location. It only reads bucket ACL/location/versioning/lifecycle; absence of public ACL grants does not establish that bucket policies or object ACLs are private. Only the explicit lifecycle-not-configured error is treated as missing configuration. Redirects and automatic host switching are disabled.

TKE and NAT use upstream offset pagination; CLB lists are read again and paginated locally. Cursors bind to the applicable scope and, for target and NAT operations, the operation. Pagination is not a consistent snapshot during resource changes. DNAT and address-only target references use a random process key and change on restart; do not persist them as cloud IDs. Function and Polaris targets return an unsupported-type error rather than being silently omitted. A health record represents a binding, not a unique machine or end-to-end service health.

Network (`QCE/NAT_GATEWAY`, `QCE/LB_PUBLIC`, `QCE/LB_PRIVATE`) and COS (`QCE/COS`) metrics use provider-default `Values` and label `native.statistic=ProviderDefault`; other Tencent metric behavior is retained. This avoids forcing averages on sum/max/last metrics. Units are supplied only for explicitly documented metrics. Examples:

- NAT: `QCE/NAT_GATEWAY::InBandwidth?natId=nat-...`, `OutBandwidth` (Mbps), `WanInDropPkg`/`WanOutDropPkg` (pps), `Conns` (count).
- CLB: `QCE/LB_PUBLIC::InTraffic?loadBalancerId=lb-...`, `OutTraffic` (Mbps), `ClientConnum` (count). Use `QCE/LB_PRIVATE` for internal CLBs.
- COS: `QCE/COS::StdStorage?bucket=example-12345&appid=12345` (MB, minimum 5-minute period), `TotalRequestsPs` (count/s).

Live verification in a Jakarta test account covered these direct reads, non-empty pagination, negative parameter/scope checks, and fixed-window metric timestamp/value comparison. This is not console reconciliation, a claim that every metric is available, or confirmation of billing currency/visibility. No cloud resources were modified.

Tencent EIP bandwidth uses QCE/LB::VipIntraffic?eip=IP_ADDRESS and VipOuttraffic (Mbps), with provider-default Values. Unlike CLB, the eip dimension requires an address, not an eip- resource ID; selectors and full metric rows therefore contain this address. Project timestamp/value/unit/native fields when address output is unnecessary.

### PolarDB fixed cluster detail

`alibaba.polardb.describe_db_cluster_attribute` accepts only `params.db_cluster_id`, requires exactly one configured account and an exact allowed top-level region, and calls PolarDB `DescribeDBClusterAttribute`. The response cluster ID and region must match. The normalized database row includes engine/version, billing mode and a `nodes` list containing node ID, role, state and instance class. Blank/duplicate node IDs and conflicting node regions are rejected. Connection configuration and raw API fields are excluded; cursors and arbitrary parameters are rejected.

For PolarDB PostgreSQL, tested CloudMonitor selectors use `acs_polardb::pg_cpu_total?userId=ACCOUNT_ID&clusterId=CLUSTER_ID&instanceId=NODE_ID` and `pg_mem_usage` with the same dimensions. Both are percentages; `instanceId` is the database node ID, not the cluster ID. Other engine variants require their own metric catalog.



Tencent `tencent.clb.list_load_balancers` lists CLB instances directly through DescribeLoadBalancers, without Cloud Resource Center. Pass one exact configured `region`, an empty `params` object and `page_size` (up to 100); continue using the returned cursor. It requires one configured account and returns the same safe fields as `tencent.clb.describe_load_balancer`. Cursors are scoped to profile/account/region/operation; a changed total returns `inventory_changed` and requires restarting. Offset pagination is not a snapshot: same-count replacements can still cause omissions or duplicates during concurrent changes. This native operation does not replace `resources` queries or the existing Resource Center product list operations.

Tencent `tencent.vpc.list_addresses` and `tencent.vpc.list_nat_gateways` directly list EIP and NAT instances in one exact configured region, without Resource Center. Use empty `params`, `page_size` up to 100 and the returned cursor. Both require one configured account and reuse their single-instance detail field projections, omitting raw IP addresses and embedded NAT rules. Cursors bind profile/account/region/operation; changing totals require restarting. Offset pagination is not a snapshot. These native lists do not replace the `resources` DSL or include private NAT gateways.

Tencent direct lists `tencent.cvm.list_instances`, `tencent.cdb.list_instances`, `tencent.redis.list_instances` and `tencent.tke.list_clusters` use their product APIs without Cloud Resource Center. Specify one exact configured `region`, empty `params`, and `page_size` up to 100; continue with `cursor`. They require one configured account and reuse existing detail mappings, including CVM IP addresses. Unknown fields and credentials are not forwarded. Cursors bind profile/account/region/operation; changing totals require restarting. Offset pagination is not a snapshot. These native lists do not replace the `resources` DSL.

Tencent `tencent.cos.list_buckets` directly calls COS GetService with one exact configured region, empty `params` and `page_size` up to 100. Continue using `cursor`; cursors bind profile/account/region/operation. The response owner and each bucket region must match the configured scope. Returns bucket ID/name, region and creation time, without objects or ACL/configuration reads. Requires GetService permission. Marker pagination is not a snapshot. This native list does not replace the `resources` DSL.

Tencent unified `resources` queries can opt into `options.resource_mode: direct` (default: `cloudrc`). Direct mode enumerates CVM, MySQL, Redis, TKE, CLB, EIP, NAT and COS through the native lists, one product API page per adapter call. It requires exactly one account and configured exact regions. It cannot be combined with `resource_view_id`. Coverage is limited to these eight product types; IAM still uses Resource Center. Existing detail projections apply, including CVM addresses. Use `fields id, service, region` to omit addresses. Filters, sorting and summaries remain engine-side. Provider errors remain errors; request/scan limits can truncate results. Pagination is not a snapshot. Existing resource-center native operations remain unchanged.

### Azure and GCP backend and Kubernetes detail reads

These operations are available in CloudInquire v0.6.2. Use `cloud_schema` to discover the schemas available to your configured profiles.

| Operation | Required parameters | Read scope |
|---|---|---|
| `gcp.compute.global_backend_services.get` | `project_id`, `name` | One global BackendService configuration |
| `gcp.compute.backend_services.get_health` | `project_id`, `location`, `name` | Latest health for all supported groups of one regional BackendService |
| `gcp.compute.global_backend_services.get_health` | `project_id`, `name` | Latest health for all supported groups of one global BackendService |
| `azure.kubernetes.nodes.list` | `subscription_id`, `resource_group`, `cluster` | Node metadata in one AKS cluster |
| `gcp.kubernetes.nodes.list` | `project_id`, `location`, `cluster` | Node metadata in one GKE cluster |
| `azure.kubernetes.pods.list` | `subscription_id`, `resource_group`, `cluster` | Pod metadata in one AKS cluster |
| `gcp.kubernetes.pods.list` | `project_id`, `location`, `cluster` | Pod metadata in one GKE cluster |

Backend health first reads the named BackendService and then invokes the fixed read-only POST `getHealth` endpoint for each distinct configured group. No group URL is accepted from callers. References must be HTTPS Google Compute v1 instance/endpoint groups in the configured project; redirects, cross-project references, unsupported group types and more than 100 groups fail explicitly. Responses contain backend/group/instance identity, IP, port and health state; annotations and unknown fields are omitted. Global detail and health reads have representative live evidence from the October 13, 2026 Azure/GCP validation follow-up.

Node and Pod lists use the configured cloud identity and verify the cluster CA. Node listing has a fixed 500-item limit and rejects continuation. Azure requires Entra exec configuration; admin/local kubeconfig is rejected and exec plugins are never executed. GCP currently requires a public cluster IP endpoint. Pod responses contain namespace/name/UID, node, phase, Ready, container status counts and restart count only. They omit annotations, labels, env, commands, Secret references and complete Pod specs. For Pod lists, use `page_size` up to 100 and continue through `cloud_native_read` with the returned cursor and the same profile, operation, region, params and page size. Continuations are bound to this context and encoded as a bounded opaque cursor; they only affect the fixed Pod endpoint's query string. Every page rechecks authorization scope and obtains cluster authentication using the configured identity. Invalid/repeated continuations and oversized responses fail explicitly; HTTP 410 requires restarting the list instead of silently accepting a replacement snapshot. Other fixed detail operations still reject cursors unless their discovered schema/description specifies pagination.

### Alibaba OSS detail reads and Tencent second-level metrics

CloudInquire registers `alibaba.oss.get_bucket_acl`, `alibaba.oss.get_bucket_versioning`, `alibaba.oss.get_bucket_lifecycle` and `alibaba.oss.get_bucket_stat`. Each requires one configured account, one exact allowed region, and only `params.bucket_name`. Ownership and region are checked against scoped inventory before a fixed HTTPS OSS GET. Redirects, cursors and additional parameters are rejected. Results expose ACL, versioning status, lifecycle rule counts, or aggregate storage bytes/object count. They omit object content, owner information, lifecycle prefixes and raw XML. Only the explicit `NoSuchLifecycle` response means no lifecycle configuration; access errors remain errors. Statistics follow the provider's update cadence.

Tencent metrics may use `step 5s` or `step 10s` only with explicit `scope provider in ("tencent")`. Metric support varies: the validation samples are CVM `CpuUsage` at 10 seconds and CDB `CpuUseRate` at 5 seconds. Unsupported periods remain provider errors; CloudInquire does not synthesize points. Other providers retain the one-minute minimum.

Huawei `huawei.ces.list_metrics` discovers metric definitions with CES marker pagination. Continue with the returned cursor until it is absent. `Total` counts all matching definitions, while `Count` counts only the current page; a final page remains valid when `Total` is larger than `Count`. Repeated markers and empty pages with a continuation marker fail explicitly.

## IAM and audit evidence

Use `cloudinquire schema --provider PROVIDER` for typed parameters and `cloudinquire native-read` to collect the configured evidence. The AWS IAM report operation reads an existing report and publishes metadata such as MFA, access key activity and last use. The AWS role trust operation publishes effect, actions, principals and condition keys. Azure role definition and assignment reads expose permission statements, assignable scopes, and assignment scope and condition. The GCP `iam` DSL enumerates policy bindings visible to Cloud Asset. `gcp.iam.get_custom_role` resolves permission names for one custom role in an allowed project or organization.

`aws.iam.simulate_principal_policy` takes an owned IAM `principal_arn`, an `action` such as `rds:DescribeDBInstances`, and an exact owned `resource_arn`. Optional `source_ip`, `transport` (http or https) and RFC3339 `at_time` supply typed IAM context entries for the simulation. It returns the IAM simulator's decision and available organizational or permissions-boundary decisions. Missing context yields `simulation_decision: "unknown"`. Check `attributes.evidence.effective_access` separately. [IAM SimulatePrincipalPolicy](https://docs.aws.amazon.com/IAM/latest/APIReference/API_SimulatePrincipalPolicy.html)

`gcp.iam.get_predefined_role` reads the global definition for a Google-managed `role_name` such as `roles/storage.objectViewer`. The CLI returns the role's permissions and any reported launch stage. [IAM roles.get](https://cloud.google.com/iam/docs/reference/rest/v1/roles/get)

`gcp.iam.troubleshoot_project_permission` evaluates visible IAM allow and deny policies for an exact `project_id`, `principal_email` and `permission`. Set `request_time` in RFC3339 for time-based conditions. Check `attributes.policy_decision` and `attributes.evidence.allow_deny_policies` together for unknown cases. Principal access boundaries and runtime service controls remain uncollected. [Policy Troubleshooter v3](https://docs.cloud.google.com/policy-intelligence/docs/reference/policytroubleshooter/rest/v3/iam/troubleshoot)

`gcp.iam.troubleshoot_resource_permission` applies the same check to an exact `full_resource_name` for a Compute Engine instance, VPC network, subnetwork, Cloud Run service or Pub/Sub topic. The embedded project must be allowed. Regional targets must match the profile's allowed regions. When Google returns policy explanations, both operations count evaluations by target, project, folder and organization. A withheld scope name is counted as `unreported`. Ancestor IDs and policy bodies stay out of the result. [Full resource names](https://docs.cloud.google.com/iam/docs/full-resource-names) · [Policy explanations](https://docs.cloud.google.com/policy-intelligence/docs/reference/policytroubleshooter/rest/v3/iam/troubleshoot)

`azure.authorization.get_provider_operations` takes a resource provider namespace, for example `{"namespace":"Microsoft.Storage"}`. The global catalog returns provider-level and resource-type operations with the reported `is_data_action` flag. Use `azure.authorization.list_caller_permissions` for the caller's permissions on a particular ARM resource. [ARM provider operation metadata](https://learn.microsoft.com/en-us/rest/api/authorization/provider-operations-metadata/get?view=rest-authorization-2022-04-01)

`gcp.iam.query_testable_permissions` lists permission definitions testable on an exact project or one of the supported resources above. Use the same profile, region, page size and `full_resource_name` with `--cursor` to continue. Each row identifies the target and permission, with launch stage, custom role support, alias and API status when reported. Use a Troubleshooter operation to check a specific principal. [IAM permission catalog](https://docs.cloud.google.com/iam/docs/reference/rest/v1/permissions/queryTestablePermissions)

Use `azure.authorization.list_role_assignments_at_scope` or `azure.authorization.list_deny_assignments_at_scope` with a resource-group-scoped `resource_id` in an allowed subscription. ARM returns assignments at or above that resource. Follow the cursor to continue. Each entry identifies the assignment scope and whether it is inherited. Role entries indicate any condition. Deny entries include principals, exceptions, permissions and whether the scope extends to this resource. Determining access for a group member also requires transitive membership and evaluation of applicable conditions. [Role assignments](https://learn.microsoft.com/en-us/rest/api/authorization/role-assignments/list-for-scope?view=rest-authorization-2022-04-01) · [Deny assignments](https://learn.microsoft.com/en-us/rest/api/authorization/deny-assignments/list-for-scope?view=rest-authorization-2022-04-01)

`azure.authorization.list_caller_permissions` reads ARM's permission statements for the authenticated caller on one `resource_id`. Each page preserves management actions, data actions and their exclusions. Continue with the same resource and the returned cursor. Conditions and data-plane authorization remain separate evidence. [ARM Permissions List for Resource](https://learn.microsoft.com/en-us/rest/api/authorization/permissions/list-for-resource)

`alibaba.ram.list_role_policy_attachments` accepts an exact `role_name` and returns the attached policy names, types and default versions. Pass those three fields unchanged to `alibaba.ram.get_policy_version_evidence`. The policy result contains Allow and Deny statements, action and resource selectors, and condition operators and keys. Condition values and effective authorization remain uncollected. Both operations verify the single configured account through STS. [RAM ListPoliciesForRole](https://www.alibabacloud.com/help/en/ram/developer-reference/api-ram-2015-05-01-listpoliciesforrole) · [RAM GetPolicyVersion](https://www.alibabacloud.com/help/en/ram/developer-reference/api-ram-2015-05-01-getpolicyversion)

| Provider | Native IAM operation | Evidence |
| --- | --- | --- |
| Huawei Cloud | `huawei.iam.get_policy_version_evidence` | Takes `policy_id` and an optional `version_id`. Defaults to the reported active version. Preserves an omitted resource selector and returns only normalized statement fields. |
| Huawei Cloud | `huawei.iam.get_authorization_schema` | Takes `service_code`, such as `vpc`. Returns its action names, access levels, resource templates, condition keys and operation dependencies. |
| Tencent Cloud | `tencent.cam.list_role_policy_attachments` | Takes decimal `role_id` as a string. Reuse the role, profile and page size with the returned cursor. The operation detects a changed reported total and asks the caller to restart the inventory. |
| Tencent Cloud | `tencent.cam.get_policy_evidence` | Takes decimal `policy_id` as a string. Add decimal `version_id` for a named version. |
| Volcengine | `volcengine.iam.list_role_policy_attachments` | Takes `role_name`. Returns assigned global or project scopes when present on each attachment. |
| Volcengine | `volcengine.iam.get_policy_evidence` | Takes `policy_name` and `policy_type`, either `System` or `Custom`. |

These operations verify the single configured account through caller identity. Huawei uses an allowed STS region, selected with `--region` when the profile has multiple regions. Tencent and Volcengine IAM operations use global scope. Statement reads include condition keys and omit condition values. The IAM DSL and these native operations provide inventory, policy configuration and evaluation evidence as described by each operation. [Huawei authorization schema](https://support.huaweicloud.com/api-iam5/GetAuthorizationSchemaV5.html) · [Tencent CAM attachments](https://cloud.tencent.com/document/api/598/36220) · [Volcengine IAM attachments](https://docs.volcengine.com/docs/IAM/ListAttachedRolePoliciesGetalistofpoliciesforrolebinding?lang=zh)

```sh
cloudinquire native-read --config config.yaml --profile REPLACE_PROFILE --operation alibaba.ram.list_role_policy_attachments --params '{"role_name":"REPLACE_ROLE"}'
cloudinquire native-read --config config.yaml --profile REPLACE_PROFILE --operation alibaba.ram.get_policy_version_evidence --params '{"policy_name":"REPLACE_POLICY","policy_type":"Custom","version_id":"v2"}'
cloudinquire native-read --config config.yaml --profile REPLACE_GCP_PROFILE --operation gcp.iam.query_testable_permissions --page-size 50 --params '{"full_resource_name":"//cloudresourcemanager.googleapis.com/projects/REPLACE_PROJECT"}'
cloudinquire native-read --config config.yaml --profile REPLACE_GCP_PROFILE --operation gcp.iam.troubleshoot_resource_permission --params '{"full_resource_name":"//compute.googleapis.com/projects/REPLACE_PROJECT/zones/us-central1-a/instances/REPLACE_INSTANCE","principal_email":"REPLACE_EMAIL","permission":"compute.instances.get"}'
```

Use `query 'audit_posture | fields provider, scope, id, attributes.posture, attributes.evidence'` for batch audit configuration and available delivery status. [Audit DSL](dsl.md#audit-posture)

| Provider | Native audit operation | Evidence scope |
| --- | --- | --- |
| AWS | `aws.cloudtrail.get_trail_evidence` | One owned trail in its home region. Includes status, event selectors, configured destinations, and delivery error indicators. The audit DSL also shows organization configuration visible to member accounts. |
| GCP | `gcp.audit.get_project_config`, `gcp.audit.get_parent_config` | Audit logging directly configured on an explicit project, folder, or organization. Parent reads require exact scope allowlisting. |
| GCP | `gcp.audit.get_effective_project_config` | One `project_id` and `service` such as `storage.googleapis.com` or `k8s.io` for Kubernetes API audit logs. Reports the union of service and default settings when all ancestors are allowed and readable. Use `options.audit_folder_ids` for folder ancestors and `allServices` for the default settings alone. Partial results report observed scopes and types with deduplicated exemption counts. The operation omits principal names. |
| Azure | `azure.monitor.list_diagnostic_settings` | Log categories and destinations configured on the supplied ARM resource. Delivery status remains uncollected. |
| Azure | `azure.monitor.get_ancestor_activity_log_settings` | Set `subscription_id` and `management_group_id`. The group must appear in both the profile audit allowlist and the subscription's Resource Graph ancestry. Reads one page of management group diagnostic settings, including categories and destinations. Subscription events propagate only when the source includes hierarchy information. A group settings permission failure retains verified membership. [Management group settings](https://learn.microsoft.com/en-us/rest/api/monitor/management-group-diagnostic-settings/list?view=rest-monitor-2020-01-01-preview) · [Activity Log propagation](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log) |
| Azure | `azure.monitor.get_activity_log_delivery_evidence` | Counts observed subscription Activity Log events from the last 24 hours in a configured Log Analytics workspace. Use the exact subscription and workspace resource IDs. Add `event_data_id` to count records with the UUID of one known source event. When available, `latest_activity_ingested_at` reports its approximate workspace ingestion time. A zero count records no matching events in the window. [AzureActivity fields](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity) · [Ingestion time](https://learn.microsoft.com/en-us/kusto/query/ingestion-time-function) |
| Azure | `azure.monitor.get_activity_log_event_hub_evidence` | Supply `subscription_id` and `event_hub_resource_id`. An enabled diagnostic log category and the namespace rule must belong to the same setting. An explicit entity name takes priority. With the name omitted, the subscription Activity Log uses `insights-operational-logs`. Reports incoming messages over the last 24 complete UTC hours, plus `metric_hours_observed`. Missing samples have no count. Both subscriptions and the namespace region must be allowed. [Azure Monitor default entity](https://learn.microsoft.com/en-us/azure/data-explorer/ingest-data-no-code) · [Event Hubs metrics](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/supported-metrics/microsoft-eventhub-namespaces-metrics) |
| Azure | `azure.monitor.get_activity_log_archive_evidence` | Observes one UTC day in a Blob account named by the subscription's diagnostic settings. Use `subscription_id`, `storage_account_resource_id`, and `utc_day`. Both subscriptions must be allowed. |
| Alibaba Cloud | `alibaba.actiontrail.get_trail_evidence` | One owned regional trail, its configured destination and logging status. |
| Alibaba Cloud | `alibaba.cs.get_cluster_audit_project` | Reads the API Server audit switch and configured SLS project for an account- and region-verified `cluster_id`. |
| Huawei Cloud | `huawei.cts.list_trackers` | Management and data trackers in one configured regional project. |
| Huawei Cloud | `huawei.cts.get_lts_delivery_evidence` | Supply `project_id`, `tracker_id`, `utc_day` and one alphanumeric `keyword` such as `createServer`. The CLI verifies the CTS LTS switch and resolves the exact group and stream in the regional project. A partial LTS histogram retains its observed count. [LTS histogram](https://support.huaweicloud.com/api-lts/ListLogHistogram.html) |
| Huawei Cloud | `huawei.cts.get_obs_archive_evidence` | Observes trace archive metadata in the owned OBS bucket configured for one regional tracker. Use `project_id`, `tracker_id`, and `utc_day`. |
| Tencent Cloud | `tencent.cloudaudit.describe_audit_track` | One tracking configuration, its status and destination. |
| Tencent Cloud | `tencent.cloudaudit.get_cls_delivery_evidence` | Supply `track_id`, `utc_day` and the track region. The track must report the verified account as destination. The CLI checks the topic ID in its allowed region, then reads `cls_records_observed` from the CLS histogram. A current-day result covers UTC midnight through `cls_window_end`. [CloudAudit destinations](https://cloud.tencent.com/document/api/629/35353) · [CLS histogram](https://cloud.tencent.com/document/api/614/71726) |
| Tencent Cloud | `tencent.cloudaudit.get_ckafka_delivery_evidence` | Supply `track_id`, `utc_day` and the track region. Uses the same account check as CLS. Resolves the exact configured topic across CKafka search pages and reports produced messages and observed hours for that instance and topic. [CKafka topic lookup](https://cloud.tencent.com/document/api/597/40847) · [CKafka topic metrics](https://cloud.tencent.com/document/product/248/45120) |
| Tencent Cloud | `tencent.cloudaudit.get_cos_archive_evidence` | Observes archive objects under the configured prefix in an owned COS bucket. Use `track_id` and `utc_day`. Pass the exact `bucket` name with APPID when the track omits `StorageAppId`. |
| Volcengine | `volcengine.cloudtrail.describe_trails` | One owned regional trail and its configured status and destination. |

Audit reads return configuration and available delivery indicators. Error text and audit event bodies are excluded. Compare coverage at the account, resource, and organization levels as required by the scan.

Archive observations accept a UTC date in `YYYY-MM-DD` format and report distinct nonempty matching object counts and the latest object modification time. A partial count covers the pages already read. Zero on a completed read means no matching objects were observed. Shared destinations can contain objects from multiple tracks. Metadata establishes the observation at the destination and leaves event attribution and current delivery health open. [Azure Activity Log archive](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log) · [Huawei CTS trace paths](https://support.huaweicloud.com/qs-cts/cts_02_0004.html) · [Tencent CloudAudit archive paths](https://cloud.tencent.com/document/product/629/11933)
