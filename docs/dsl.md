# Pipeline DSL

The DSL is intentionally small. It lets an MCP client ask the same question of multiple cloud profiles without passing an SDK action, URL, or provider-native query string.

When using [the example configuration](../examples/config.example.yaml), add the relevant domains to each selected profile’s `services` list before running the examples. Cluster, database, audit, metric, and billing queries use `kubernetes`, `database`, `logging`, `monitoring`, and `cost`, respectively. The example enables `compute`, `storage`, `network`, and `iam` by default.

## Sources and stages

The first token selects one source:

```text
resources | ...
iam       | ...
metrics   | ...
costs     | ...
network_rules | ...
storage_access | ...
database_posture | ...
audit_posture | ...
```

Supported stages are:

| Stage | Meaning |
| --- | --- |
| `scope` | Select named profiles and optional provider/account/region scope |
| `where` | Filter normalized fields using the supported predicates |
| `range` | Select a time interval for metrics or costs |
| `step` | Select a metrics grouping interval when supported by the provider adapter |
| `include native` | Required opt-in for adapter-controlled native metadata and any `native.*` field reference |
| `include posture` | Collect supported resource or IAM configuration through fixed per-resource reads |
| `include backups` | Collect the latest successful backup on supported `database_posture` instances |
| `fields` | Project normalized fields, tag lookups, and allow-listed adapter-controlled native metadata |
| `summarize` | Aggregate with `count`, `sum`, `avg`, `min`, or `max`, optionally `by` dimensions; native aggregate inputs/group keys are subject to the same opt-in and allow-list |
| `sort` | Stable ascending/descending ordering; native sort keys are subject to the same opt-in and allow-list |
| `limit` | Bound returned rows; server-side scan and request limits still apply |

The parser rejects unknown stages and unsupported constructs such as joins, subqueries, unions, regular-expression execution, custom functions, and provider-native query injection.

## Example resource query

```text
resources
| scope profile in ("aws-prod", "gcp-prod")
| where domain == "compute" and kind == "instance" and state == "running"
| include native
| fields provider, profile, region, id, name, state, tags["env"], native.instance_type
| sort provider asc, name asc
| limit 100
```

`scope.account_id` is available when a provider exposes it. Scope selectors currently use `profile`, `provider`, `account`, and `region`; each clause uses `in (...)`. Field availability is resource-kind and provider dependent; use `cloud_schema` or `cloud_explain` rather than assuming every provider has every field.

Use either `scope region in ("*")` or a list of exact regions. Combining the wildcard and a named region in one scope is rejected because the targets can overlap.

### Native field contract

`native.*` is a controlled projection/filter namespace, not a raw SDK response. A query must contain `| include native` before `native.*` may appear in `fields`, `where`, `sort`, or `summarize` (including aggregate inputs and `by` keys). Every native field name must be present in `cloud_schema.native_fields`, which is generated from the same shared `model.NativeFields` allow-list used by DSL validation. Allow-listed native metadata is optional: a provider may omit a field on an individual inventory row, and that absence is not permission to inspect the raw SDK response. Unknown names or unapproved paths such as `native.password`, `native.unknown`, or `native.foo.bar` are rejected during parse/validation; the server never falls back to serializing an unlisted provider field. Without `include native`, any native reference is rejected even if the name is otherwise allow-listed.

### Fields and source-aware types

`cloud_schema.fields` is a complete field directory for the DSL, not a promise that every field applies to every source. The parser applies the source boundary before `cloud_explain` or `cloud_query` proceeds:

- Common resource/result fields across the sources are `provider`, `profile`, `domain`, `service`, `kind`, `id`, `name`, `scope`, `region`, `zone`, `state`, `tags`, `created_at`, `updated_at`, `observed_at`, `attributes`, and the opt-in `native` namespace.
- IAM-only fields are `principal`, `principal_type`, `resource_id`, `roles`, `actions`, `effect`, and `condition`.
- Metrics-only fields are `metric`, `timestamp`, `value`, `unit`, and `dimensions`.
- Costs-only fields are `date`, `amount`, and `currency`.

Nested lookups are supported on `scope`, `tags`, `attributes`, `native`, `dimensions`, and IAM `condition`. Paths through scalar columns such as `region.name` and `amount.total` are invalid.

The source-specific lists apply to `fields`, `where`, `sort`, and `summarize` group keys or aggregate inputs. A cross-source reference such as `resources | fields amount` or `costs | where metric == "cpu"` is rejected during parse/validation, even though both names remain visible in the global `cloud_schema.fields` directory. Use the source capability metadata and `cloud_explain` to determine which directory entries are applicable to a query.

Aggregate input types are deliberately narrow: `sum`, `avg`, `min`, and `max` accept only `value`, `amount`, `attributes.*`, or allow-listed `native.*` fields; `count` accepts `*` or any field allowed for the selected source. Native aggregate inputs still require `include native` and the shared native allow-list. For example, `avg(value)` is a metrics aggregate, while `sum(amount)` is a costs aggregate; using either source-specific field under another source is rejected before execution.

For finite numeric inputs, `sum`, `min`, and `max` retain the decimal value supplied by the adapter. A terminating average is exact. A repeating average is rounded to the nearest float64. A non-finite amount or an aggregate outside the supported finite float64 range produces `invalid_provider_response`. When an upstream SDK supplies only a floating-point value, its precision limits the input.

A query with `summarize` sorts and projects the aggregate result. Its `sort` and `fields` stages can use group keys and generated columns such as `count`, `count_id`, and `sum_amount`. For example, `resources | summarize count() by region | sort count desc | fields region, count` is valid. Adding `id` to that projection is an error. Aggregate outputs cannot be inputs to `where`, grouping, or another aggregate.

Quoted map keys preserve literal dots, spaces, delimiters and escaped quotes. For example, `tags["app.kubernetes.io/name"]` reads a single tag. Use the same key expression for grouping and sorting, as in `resources | summarize count() by tags["cost center"] | sort tags["cost center"] asc`. If you group by the entire `tags` map, you can project individual keys from that map.

## Predicates

Boolean expressions support `and`, `or`, `not`, and parentheses. Comparisons support `==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `contains`, `starts_with`, `ends_with`, and `exists`.

Examples:

```text
resources
| scope provider in ("aws"), region in ("ap-southeast-1")
| where tags["environment"] exists and name starts_with "prod-"
| fields provider, region, id, name
| limit 50
```

Numeric comparisons distinguish adjacent integers above 2^53. Quoted identifiers retain their spelling in equality and `in` predicates, including leading zeroes. Multiple `where` stages are combined with `and`; `explain` shows each stage in parentheses when combining them.

String literals use double quotes. Scalar literals are validated by the parser; timestamps are accepted in the `range` stage as RFC3339 or `YYYY-MM-DD`. Account/project/subscription scope selects the provider target and remains constrained by the profile allow-list. Region handling is source/provider-specific: Azure subscription metrics require an exact region and pass it as the API's required `region` parameter; GCP IAM/metrics calls are global for their selected scope and do not fan out by region; and all cost connectors make one potentially paginated billing query per expanded target, then apply an explicit DSL region scope locally to normalized rows. In the current engine, `where` predicates are evaluated locally against normalized rows (and `cloud_explain` reports them as residual filters), subject to the server scan limit.

## Metrics and costs

Check the profile's `services` filter before using the examples below. Include `monitoring` to see all selected metrics and `cost` to see all selected charges. The inventory-only service list in `config.example.yaml` excludes those domains by default. The filter also accepts individual service names. An empty filtered result does not establish zero usage or spend.

`metrics` and `costs` are implemented as read-only provider connectors and are DSL-only sources. They are not registered `cloud_native_read` operations, and the 63 product-level native operations do not expose metric or billing APIs. Their capability entries describe the connector and configuration state; they do not prove that the selected profile has credentials, permissions, enabled services, or data. Use `cloud_schema` and `cloud_explain` before executing a query.

Metric selectors are intentionally provider-specific, but are still ordinary DSL string values rather than provider query languages:

| Provider | Selector form | Notes |
| --- | --- | --- |
| AWS | `namespace::metric?dim=value` | Two `::` parts; dimensions are optional. A selected account scope is sent to CloudWatch as `AccountId` when one is available. |
| Alibaba Cloud | `namespace::metric?dim=value` | Two `::` parts; dimensions are optional. The profile must contain exactly one `scopes.accounts` entry; missing or multiple accounts report `not_configured`. |
| Huawei Cloud | `namespace::metric?dim=value` | Two `::` parts; one to four dimensions are required by CES. The selected `scopes.projects` target is bound as the CES `project_id`; an account scope is not a substitute, and a missing project scope is `not_configured`. |
| Tencent Cloud | `namespace::metric?dim=value` | Two `::` parts and at least one dimension. The profile must contain exactly one `scopes.accounts` entry and a non-`*` exact region; missing prerequisites report `not_configured`. |
| Azure | `namespace::metric?dim=value` | Two `::` parts; dimensions become Azure Monitor metric filters. |
| GCP | `metric.type?metric.label=v&resource.label=v` | One metric type; dimensions must be `metric.<label>` or `resource.<label>`. |
| Volcengine | `namespace::subnamespace::metric?dim=value` | Three `::` parts and at least one instance dimension. The profile must contain exactly one `scopes.accounts` entry; missing or multiple accounts report `not_configured`. |

Metric target and region semantics are separate from selector syntax. Azure subscription metrics require one exact profile region (a `*` region is not sufficient) and push that region into the provider request; missing exact region reports `not_configured`. GCP metrics require a project scope from `scopes.projects` or a project-level `options.asset_scope`; missing project scope reports `not_configured`. The Monitoring call is project-global, so a DSL `scope region` is a local filter on normalized rows and does not create regional API calls. GCP IAM follows the same global/no-region-fan-out rule. Other metric adapters may use their provider-specific region contract; inspect `cloud_explain` and `cloud_schema` for the selected targets.

Dimension names and values are single URL-query pairs. A dimension name is a strict ASCII selector identifier matching `[A-Za-z0-9][A-Za-z0-9._/-]{0,127}`. The parser URL-decodes each value before validation; the decoded literal must be non-empty, at most 256 bytes, have no leading or trailing whitespace, and contain no control characters. Values may therefore contain ARN/URI punctuation such as `:` (for example, encode the colon as `%3A` in the selector when needed). The parser accepts up to 16 dimensions per selector. A metric query must contain an exact `metric == "selector"` predicate, or a finite `metric in ("selector-a", "selector-b")` predicate on every OR branch. At most 20 selectors are allowed per query. Registered provider constructors receive dimensions as structured SDK fields/maps or correctly escaped provider filter values; these literals are never treated as an original-provider query string or query injection.

Metric queries require `range` and support up to 31 days. The default `step` is five minutes. An explicit step cannot exceed the range and is normally at least one minute. A query scoped to `provider in ("tencent")` also accepts `5s` or `10s`. Provider APIs can impose stricter limits. Normalized metric rows expose `metric`, `timestamp`, `value`, `unit`, and `dimensions`.

Huawei, Tencent and Volcengine divide large reads into time windows. Each window includes its exact start and excludes its end, even when the provider rounds request timestamps. A boundary point belongs to the next window. The adapters preserve valid observations when a provider reports partial data. Check `errors` before using a subtotal. Invalid samples are excluded, and an incomplete terminal page with no usable points fails the read. An empty series from a successful API response remains valid.

```text
metrics
| scope profile in ("aws-prod")
| range "2026-08-01T00:00:00Z" to "2026-08-02T00:00:00Z"
| where metric == "AWS/EC2::CPUUtilization?InstanceId=i-0123456789abcdef0"
| step 1h
| summarize avg(value) by provider, profile, region
| sort provider asc, profile asc
| limit 100
```

The GCP form uses the metric type as the part before `?`, for example:

```text
metrics
| scope profile in ("gcp-prod")
| range last 6h
| where metric == "compute.googleapis.com/instance/cpu/utilization?metric.instance_name=web-1&resource.project_id=example-project"
| summarize avg(value) by profile, region
| limit 100
```

```text
costs
| scope profile in ("aws-prod", "gcp-prod")
| range "2026-08-01" to "2026-08-08"
| summarize sum(amount) by provider, currency, service
| sort provider asc, currency asc
```

Cost queries require `range`; the maximum range is 400 days. Cost rows expose `date`, `amount`, and `currency`, with amount preserved in the provider-reported currency. The engine rejects a non-count amount aggregate unless `currency` is included in the grouping and never performs implicit exchange-rate conversion. Cost connectors issue one billing query per expanded target, without regional fan-out. A query can span multiple API requests. A DSL `scope region` therefore filters returned cost rows locally; it is not a promise that the provider cost API receives a region filter. Tencent's cost API does not return a currency, so its profile must declare `options.billing_currency`; that declaration is attached to normalized rows and is not inferred from the API.

All billing rows require a valid date, a finite amount and a currency. Providers normalize the billing date to `YYYY-MM-DD` before grouping. AWS monthly results use the period start. Azure Cost Management can return HTTP 204 for a valid empty result. A response with a missing rows array or invalid usage date fails the affected read. Huawei and Volcengine advance billing offsets by the number of upstream entries received, before local filtering.

GCP costs read a user-prepared standard Billing Export table through the BigQuery query API. Set `options.billing_table` to `project.dataset.table` and configure `scopes.projects` or a project-level `options.asset_scope`; every query filters `project.id` to that project. Organization- and folder-only profiles cannot query costs. `billing_project` and `billing_location` are optional query-job settings. The service does not enable Billing Export, create datasets, or write billing data. See [configuration](configuration.md) and [permissions](permissions.md) for the required read-only setup. Huawei's `options.billing_site` is required and explicitly selects the `china` or `intl` BSS endpoint; omission is `not_configured` in capabilities and `capability_unavailable` for a cost query. Tencent costs additionally require exactly one `scopes.accounts` entry and the declared `options.billing_currency`.

## Network rules

`network_rules` reads configured security group and firewall rules across all seven providers. `schema --source network_rules --kind network_rule` shows `query_fields`, required DSL `permissions`, and the corresponding native operations. AWS, Alibaba Cloud, Tencent Cloud, and Volcengine require one configured account per profile and an exact region per target. Azure enumerates each configured subscription once and filters regions locally. GCP requires an explicit project and reads global rules, so omit the region or select `global` for GCP. Huawei Cloud requires configured projects and exact regions.

```text
network_rules
| scope profile in ("aws-prod"), region in ("ap-southeast-1")
| where attributes.direction == "ingress" and attributes.action == "allow" and attributes.enabled == true and attributes.any_source_address == true
| where attributes.protocol == "all" or (attributes.protocol == "tcp" and attributes.port_from <= 22 and attributes.port_to >= 22)
| fields id, scope.account_id, region, attributes.group_id, attributes.peer_cidr, attributes.protocol, attributes.port_from, attributes.port_to
| limit 100
```

Rules with multiple protocol or port ranges can expand into separate rows. Group or deduplicate by `attributes.rule_id` to count logical rules. A few APIs omit a rule ID. CloudInquire generates IDs from the normalized evidence it receives, and Tencent exposes its policy index and version separately for correlation within a snapshot. `attributes.peer_cidr` is emitted when the rule has a single address prefix on the source side for ingress or destination side for egress. `any_source_address` identifies an explicit wildcard address or a provider-defined default. Address-group, prefix-list, and service-template references remain separately queryable. For Alibaba, Tencent, and Volcengine a reference-only rule leaves the direct address match unset. `protocol == "all"` represents an all-protocol rule. Internet reachability also depends on resource attachments, addressing, routing, rule precedence, and other policies.

Use `native-read --profile aws-prod --region us-east-1 --operation aws.ec2.describe_security_group_rules` to read one page of the same evidence. Use `next_cursor` with the original request for continuation. Each page verifies the AWS account via STS before reading EC2 rules, using two provider requests.

Use `azure.network.security_groups.get` or `gcp.compute.firewalls.get` to inspect a single Azure NSG or GCP firewall. `gcp.compute.networks.get_effective_firewalls` uses `project_id` and `name` to retrieve evidence from the global effective-firewall API for one network. Regional Network Firewall Policies have their own API. `huawei.vpc.list_security_group_rules` accepts `project_id` and an exact region for a native page. If a rule list lacks essential data or reports incomplete coverage, `query` retains the usable rows and reports a scoped `partial` result.

Alibaba, Tencent, and Volcengine enumerate security groups directly in each selected region. Each inventory or rule page costs two requests, one identity check and one product read. Unavailable groups are reported in `errors` with `resource_id`; the scan continues for other groups. If the request or scan budget runs out while pages remain, the result is also `partial`. Inventory pages represent reads over time, so a scan over changing groups can require a rerun.

For single-group verification, pass `--params '{"security_group_id":"sg-REPLACE_ME"}'` and `--region` to `native-read` using one of the following operations:

| Cloud | Operation | Paging behavior |
| --- | --- | --- |
| Alibaba Cloud | `alibaba.ecs.describe_security_group_attribute` | `--page-size` of 10–1000 within the configured maximum. Reuse `next_cursor` with the original profile, region and group. |
| Tencent Cloud | `tencent.vpc.describe_security_group_policies` | One provider response for the group. |
| Volcengine | `volcengine.vpc.describe_security_group_attributes` | One provider response for the group. |

The topology reads available through `native-read` include AWS VPC route tables and network interfaces, Azure NICs, public IPs and route tables, and GCP routes, addresses and forwarding rules. The AWS operations require `vpc_id`. Azure uses the exact ARM subscription, resource group, and name. GCP uses the project and name, plus location for regional reads. Use these IDs with the VM or load-balancer relationships and the rules evidence. A route or allow rule alone only establishes that configuration. [AWS route tables](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeRouteTables.html) · [Azure NICs](https://learn.microsoft.com/en-us/rest/api/virtualnetwork/network-interfaces/get?view=rest-virtualnetwork-2024-05-01) · [GCP routes](https://docs.cloud.google.com/compute/docs/reference/rest/v1/routes/get)

## Storage access

`storage_access` reports object storage evidence across all seven providers. AWS and Tencent Cloud require one configured account per profile and an exact region per target. Alibaba Cloud, Huawei Cloud and Volcengine enumerate buckets at account scope. Azure and GCP enumerate each subscription or project once. Region filters use normalized resource locations, including the GCP multi-region name when applicable. Discover fields, permissions, and native operations with `cloudinquire schema --source storage_access`.

```sh
cloudinquire query --config config.yaml 'storage_access | scope profile in ("aws-prod"), region in ("ap-southeast-1") | where kind == "bucket" and (attributes.policy_is_public == true or attributes.acl_anonymous_grant == true) | fields id, attributes.policy_is_public, attributes.effective_public_access_block, attributes.evidence'
cloudinquire query --config config.yaml 'storage_access | scope profile in ("azure-prod") | where attributes.anonymous_read == true | fields id, attributes.container_public_access, attributes.public_network_access, attributes.evidence'
cloudinquire query --config config.yaml 'storage_access | scope profile in ("gcp-prod") | where attributes.policy_grants_anonymous == true or attributes.acl_anonymous_write == true | fields id, attributes.public_access_blocked, attributes.policy_anonymous_roles, attributes.acl_anonymous_write, attributes.evidence'
cloudinquire query --config config.yaml 'storage_access | scope profile in ("alibaba-prod") | where attributes.acl_anonymous_read == true or attributes.policy_is_public == true | fields id, region, attributes.bucket_acl, attributes.policy_is_public, attributes.public_access_blocked, attributes.evidence'
cloudinquire query --config config.yaml 'storage_access | scope profile in ("tencent-prod", "volcengine-prod") | where attributes.policy_has_public_allow == true or attributes.policy_has_cross_account_allow == true | fields provider, id, attributes.policy_statements, attributes.evidence'
```

Replace the example names with configured profiles that allow storage. Read the evidence fields before classifying a resource. An absent field represents an unknown or inapplicable setting. The per-component `attributes.evidence` map distinguishes `collected`, `not_configured`, `permission_denied`, `unavailable`, `not_applicable` and `not_collected`. When an expected API read fails, the scan retains usable rows and returns a scoped `partial` result.

- AWS reports `GetBucketAcl` permissions for `AllUsers` and `AuthenticatedUsers` separately. Bucket ACL read allows listing and bucket ACL write allows creating objects. Individual object ACLs are outside this read. The account- and bucket-level block maps expose all four S3 settings where available. Effective flags take the stricter of the two settings. A bucket-level anonymous denial is emitted when public ACLs are ignored and the bucket policy is absent or a policy AWS classifies as public is restricted. `policy_is_public == false` can still describe a policy with network-conditioned access. [AWS Block Public Access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html) · [AWS ACL semantics](https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html)
- AWS regional access point rows report policy classification, network origin, their own public access block config, and the backing bucket's account ID when supplied. Access points require authenticated requests. The scan lists standard regional access points owned by the configured account. Multi-Region Access Points, Object Lambda, Outposts, directory buckets, and access points owned by other accounts are outside the scan. [AWS access point restrictions](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-restrictions-limitations-naming-rules.html)
- Azure derives `anonymous_read` for the Blob service from the container ACL and `account_allows_public_access`. `container_public_access` is `none`, `blob`, or `container`. Azure uses `blob` to permit anonymous reads of individual blobs and `container` to also permit listing. `anonymous_write` is false for this access mechanism. Network restrictions and TLS are separate fields. Static websites and delegated access through SAS are outside the Blob ACL evaluation. [Azure anonymous access](https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-overview) · [Azure storage accounts API](https://learn.microsoft.com/en-us/rest/api/storagerp/storage-accounts/list)
- GCP exposes roles granted directly to `allUsers` and `allAuthenticatedUsers` separately. The `policy_grants_*` flags identify matching bindings, including conditional bindings. `acl_anonymous_list` refers to listing objects. With uniform bucket-level access enabled, ACLs are inapplicable. For fine-grained buckets the scan reads bucket-level ACLs and reports individual object ACLs as `not_collected`. Bucket-level or effective project public access prevention establishes that public principals are blocked. If the prevention setting is false or unknown, the effective `anonymous_read` and `anonymous_write` fields are absent. Inherited IAM grants, IAM Deny, object ACLs, and signed URLs are outside this assessment. [GCP public access prevention](https://docs.cloud.google.com/storage/docs/using-public-access-prevention) · [GCP ACL semantics](https://docs.cloud.google.com/storage/docs/access-control/lists)
- Alibaba Cloud OSS reports the `bucket_acl` setting, `policy_is_public`, and account- and bucket-level Block Public Access separately. Either block setting can independently establish that public access is blocked on the bucket endpoint. With blocking disabled or unknown, use ACL and policy fields as evidence. Per-object ACLs and individual policy conditions are outside the read. [OSS Block Public Access](https://www.alibabacloud.com/help/en/oss/user-guide/block-public-access) · [OSS policy status](https://www.alibabacloud.com/help/en/oss/developer-reference/getbucketpolicystatus)
- Huawei Cloud OBS uses one account domain ID from `scopes.accounts` and checks the inventory owner. Standard buckets report ACL grants to everyone, whether any public ACL grant is delivered to objects, direct cross-account ACL grants, the four bucket-level block settings, and the provider's policy public status. A provider rejection of the block API remains a collection error. Dotted names yield a partial result when the regional HTTPS endpoint cannot be used. [OBS bucket list](https://support.huaweicloud.com/intl/en-us/api-obs/obs_04_0020.html) · [OBS public access block](https://support.huaweicloud.com/intl/en-us/api-obs/obs_04_0175.html) · [OBS policy public status](https://support.huaweicloud.com/intl/en-us/api-obs/obs_04_0178.html)
- Tencent Cloud COS reports bucket ACL groups and auditable policy statement evidence. COS applies object or folder ACLs before inherited bucket ACLs. Use the named-object native read for direct ACL evidence. [COS bucket ACL](https://cloud.tencent.com/document/product/436/7733) · [COS bucket policy](https://cloud.tencent.com/document/api/436/8276) · [COS anonymous access](https://cloud.tencent.com/document/product/436/68285)
- Volcengine TOS reports public ACL grants, whether objects inherit bucket ACLs, policy statement evidence, and the configured server-side encryption algorithm when reported. It distinguishes ACL `READ_NON_LIST` and `READ`. `attributes.evidence.public_access_block` is `not_collected`. [TOS bucket ACL](https://docs.volcengine.com/docs/torch-object-storage/get-bucket-acl?lang=en) · [TOS policy parameters](https://docs.volcengine.com/docs/torch-object-storage/bucket-policy-templates-and-parameters?lang=en) · [TOS API overview](https://docs.volcengine.com/docs/torch-object-storage/api-overview?lang=en)

For COS and TOS, `policy_statements` groups effects, explicit account IDs or all-users markers, actions, and conditions by statement. `conditions` retains operator and key names, while `condition_source_ips` contains validated addresses and CIDRs. Other condition values, object paths, opaque principal IDs, and KMS key identifiers are outside the projection. The `policy_has_public_allow`, `policy_has_public_deny`, and `policy_has_cross_account_allow` fields indicate the presence of explicit statements. They do not evaluate conditions, exclusions, policy precedence, or effective object access.

```sh
cloudinquire native-read --config config.yaml --profile aws-prod --region ap-southeast-1 --operation aws.s3.get_bucket_access --params '{"bucket_name":"REPLACE_BUCKET"}'
cloudinquire native-read --config config.yaml --profile aws-prod --region ap-southeast-1 --operation aws.s3control.get_access_point_access --params '{"access_point_name":"REPLACE_ACCESS_POINT"}'
cloudinquire native-read --config config.yaml --profile azure-prod --operation azure.storage.blob_containers.get --params '{"subscription_id":"REPLACE_SUBSCRIPTION","resource_group":"REPLACE_RESOURCE_GROUP","account":"REPLACE_STORAGE_ACCOUNT","container":"REPLACE_CONTAINER"}'
cloudinquire native-read --config config.yaml --profile gcp-prod --operation gcp.storage.buckets.get_access --params '{"project_id":"REPLACE_PROJECT","bucket":"REPLACE_BUCKET"}'
cloudinquire native-read --config config.yaml --profile alibaba-prod --region cn-hangzhou --operation alibaba.oss.get_bucket_access --params '{"bucket_name":"REPLACE_BUCKET"}'
cloudinquire native-read --config config.yaml --profile huawei-prod --operation huawei.obs.get_bucket_access --params '{"bucket_name":"REPLACE_BUCKET"}'
cloudinquire native-read --config config.yaml --profile tencent-prod --region ap-singapore --operation tencent.cos.get_bucket_access --params '{"bucket":"REPLACE_BUCKET_WITH_APPID"}'
cloudinquire native-read --config config.yaml --profile volcengine-prod --operation volcengine.tos.get_bucket_access --params '{"bucket_name":"REPLACE_BUCKET"}'
```

Where an explicit external ACL grant, policy Allow statement, or access point bucket association is observed, `attributes.cross_account_sharing.evidence_sources` identifies the evidence and `attributes.evidence.cross_account_sharing` is `collected`. Without one of those observations the status is `not_collected`. Effective permissions depend on the applicable policies and conditions.

Use `aws.s3.get_object_acl_evidence` or `gcp.storage.objects.get_acl_evidence` with an exact bucket and `object_key` to verify public ACL grants for an object. GCP also requires `project_id`. The operations read access-control metadata. GCP skips the ACL read under uniform bucket-level access, and AWS separately reports Object Ownership. For GCP, add `"access_check":"anonymous_read"` to check the bucket's own or inherited public access prevention. Enforced prevention yields `anonymous_read=false` even when the object ACL grants public read. With prevention disabled, a public object ACL or a recognized unconditional bucket role with `storage.objects.get` can establish `bucket_configuration_allows_anonymous_read=true`. With uniform access enabled and no recognized bucket grant, the CLI checks the exact managed folder prefixes of the object. A matching grant sets `managed_folder_configuration_allows_anonymous_read=true`. A missing parent folder does not rule out a child grant. The result describes direct anonymous requests to Cloud Storage. [Public access prevention](https://docs.cloud.google.com/storage/docs/public-access-prevention) · [Cloud Storage IAM roles](https://docs.cloud.google.com/storage/docs/access-control/iam-roles) · [S3 object ACL](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObjectAcl.html) · [Cloud Storage object ACL](https://docs.cloud.google.com/storage/docs/json_api/v1/objectAccessControls/list)

For explicit deny evidence, use `"access_check":"anonymous_read_with_deny"`. After checking public access prevention, the CLI lists and reads IAM v2 deny policies on the project and its explicitly allowed ancestors. An unconditional public deny for `storage.googleapis.com/objects.get` or a matching permission group sets `anonymous_read=false`, `anonymous_read_denial_reason=iam_deny` and `iam_deny_scope`. A public principal or permission exemption excludes the rule. Tag conditions can use `resource.matchTag`, `resource.matchTagId`, `resource.hasTagKey` and `resource.hasTagKeyId` with literal arguments, including parentheses, `!`, `&&` and `||`. For example, `resource.matchTag('123/env', 'prod') && !resource.hasTagKey('123/exception')` reads the bucket’s paginated effective tags once. Other CEL expressions and unresolved principal exceptions leave the decision unknown. Unreadable policies produce a partial result with the object row. A completed deny-policy read alone cannot establish an anonymous grant. [Managed folder inheritance](https://docs.cloud.google.com/storage/docs/managed-folders) · [IAM deny rules](https://docs.cloud.google.com/iam/docs/deny-overview)

Set `access_check` to `anonymous_read_with_hierarchy` to also inspect v3 allow policies on allowed folder or organization ancestors of the verified project. Resource Manager rejects public principals in project-level role bindings. For an unconditional `allUsers` binding, the CLI reads the role definition and checks for `storage.objects.get`. A matching grant includes `inherited_iam_allow_scope`. A false inherited-grant result requires a complete hierarchy read. Google disallows conditional allow bindings to public principals. [Project policy restrictions](https://docs.cloud.google.com/resource-manager/reference/rest/v3/projects/setIamPolicy) · [IAM Conditions](https://docs.cloud.google.com/iam/docs/conditions-overview) · [Effective tags](https://docs.cloud.google.com/resource-manager/reference/rest/v3/effectiveTags/list)


For a direct anonymous S3 request, add `client_ip` and `transport` (`http` or `https`) to the object ACL operation. It reads the scoped bucket policy and checks supported action and resource selectors, source-IP conditions and secure transport. An applicable Deny or the absence of both a policy and an effective ACL grant can establish `attributes.anonymous_read == false`. The evaluator also checks bucket and account IgnorePublicAcls when an ACL is the only potential grant. An Allow remains policy evidence. Unsupported conditions or unresolved access controls leave the effective result unknown. [S3 permissions and policy evaluation](https://docs.aws.amazon.com/AmazonS3/latest/userguide/how-s3-evaluates-access-control.html) · [S3 Block Public Access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)

`alibaba.oss.get_object_acl_evidence` takes an exact allowed region, `bucket_name`, and `object_key`. For an object ACL of `default`, it resolves the inherited bucket ACL and reports `acl_source` as `bucket`. `acl_anonymous_read` and `acl_anonymous_write` describe ACL grants. [OSS GetObjectACL](https://www.alibabacloud.com/help/en/oss/developer-reference/getobjectacl)

To evaluate a direct anonymous `GetObject` request, supply both `client_ip` and `transport` (`http` or `https`). Supply `source_vpc` as `public` or an exact `vpc-*` ID when the policy uses source VPC conditions. The operation reads the bucket policy and both public access block settings. `policy_decision` reports `allows`, `explicit_deny`, `no_match`, or `unknown`. A conclusive denial sets `anonymous_read` to `false` and includes `anonymous_read_denial_reason`. A source-restricted policy can survive Block Public Access. When the available bucket and account settings establish a grant, `bucket_configuration_allows_anonymous_read` is `true`. Resource Directory control policies apply to member RAM identities. An unsigned anonymous request has no RAM identity, and its evidence reports `resource_directory_control_policy=not_applicable`. The operation reads signed metadata only. [RAM policy scope](https://www.alibabacloud.com/help/en/ram/policy-evaluation-process) · [OSS authorization](https://www.alibabacloud.com/help/en/oss/user-guide/authentication) · [Bucket policy conditions](https://www.alibabacloud.com/help/en/oss/user-guide/oss-bucket-policy) · [Block Public Access](https://www.alibabacloud.com/help/en/oss/user-guide/block-public-access)

```sh
cloudinquire native-read --config config.yaml --profile REPLACE_PROFILE --region REPLACE_REGION --operation alibaba.oss.get_object_acl_evidence --params '{"bucket_name":"REPLACE_BUCKET","object_key":"REPLACE_OBJECT_KEY","client_ip":"192.0.2.10","transport":"https","source_vpc":"public"}'
```

`tencent.cos.get_object_acl_evidence` takes `bucket` including the APPID suffix, an exact allowed region, and `object_key`. It reports object ACL grants separately for anonymous and authenticated users on the current version. [COS GET Object acl](https://cloud.tencent.com/document/product/436/7744)

For COS or OBS, add `client_ip` and `transport` to the object ACL operation to evaluate one anonymous GetObject. COS matches the APPID-qualified object, bucket policy and closest applicable ACL. OBS combines delivered ACL grants, bucket policy and its public access block settings. Both evaluate source IP and secure transport conditions and report `policy_decision`. An explicit Deny establishes `anonymous_read=false`. A positive `bucket_configuration_allows_anonymous_read` describes the collected configuration. [COS ACL precedence](https://cloud.tencent.com/document/product/436/68285) · [COS conditions](https://cloud.tencent.com/document/product/436/71307) · [OBS bucket policies](https://support.huaweicloud.com/intl/en-us/perms-cfg-obs/obs_40_0041.html)

```sh
cloudinquire native-read --config config.yaml --profile REPLACE_PROFILE --region REPLACE_REGION --operation tencent.cos.get_object_acl_evidence --params '{"bucket":"REPLACE_BUCKET_WITH_APPID","object_key":"REPLACE_OBJECT_KEY"}'
```

The AWS native reads verify the caller account before reading the resource. The bucket read also verifies the bucket's owner and region. It needs six provider requests, while the access point read needs four. The Azure operation rechecks the account and container. The GCP operation verifies project ownership and reads direct bucket settings and IAM evidence within three requests. It marks inherited public access prevention as `not_collected`. Use the DSL to refresh inherited evidence at project scope. The OSS operation uses an exact bucket name and region, checks the bucket against owned inventory, and collects evidence in five requests. OBS and TOS verify ownership and region through the bucket inventory and use four requests. COS verifies the bucket ACL owner and location and uses three requests.

Azure Blob's `attributes.unrestricted_public_endpoint_anonymous_read` combines account and container public access with the public endpoint firewall's default action. A default Deny rules out unrestricted access and can still allow selected sources. A network security perimeter or missing settings can leave this field absent. `attributes.anonymous_read` describes the account and container authorization settings. [Azure storage firewall](https://learn.microsoft.com/en-us/azure/storage/common/storage-network-security)

To check one external IPv4 source, pass `client_public_ipv4` to `azure.storage.blob_containers.get`. `attributes.source_ipv4_firewall_decision` considers the account's public endpoint and IP rules. `attributes.source_ipv4_anonymous_blob_read` also considers account and container anonymous authorization. The check models an external client reaching the public Blob HTTPS endpoint by its public source IP. Perimeter enforcement or unavailable firewall rules can yield an unknown decision. [Azure storage firewall limitations](https://learn.microsoft.com/en-us/azure/storage/common/storage-network-security-limitations)

```sh
cloudinquire native-read --config config.yaml --profile REPLACE_PROFILE --operation azure.storage.blob_containers.get --params '{"subscription_id":"REPLACE_SUBSCRIPTION","resource_group":"REPLACE_GROUP","account":"REPLACE_ACCOUNT","container":"REPLACE_CONTAINER","client_public_ipv4":"192.0.2.10"}'
```

`azure.storage.get_path_acl_evidence` reads access and default POSIX ACLs for an exact path in a hierarchical namespace account. `huawei.obs.get_object_acl_evidence` reads an exact object ACL and reports bucket grants marked `Delivered`. When checking a named request with `client_ip` and `transport`, optionally supply the initiating VPC UUID in `source_vpc` or endpoint UUID in `source_vpce` for literal `StringEquals` and `StringNotEquals` conditions. An omitted selector leaves that condition unknown. `tencent.cos.list_parent_folder_acl_evidence` walks the folder ACL chain from the closest parent toward the bucket, one parent per page. Repeat the exact `bucket`, `object_key`, profile and region with the returned cursor. Use `schema --source storage_access` to discover the full request for each operation. [Azure DFS Get Properties](https://learn.microsoft.com/en-us/rest/api/storageservices/datalakestoragegen2/path/get-properties) · [OBS GetObjectAcl](https://support.huaweicloud.com/api-obs/obs_04_0090.html) · [COS anonymous access](https://cloud.tencent.com/document/product/436/68285)

`volcengine.tos.evaluate_anonymous_get_policy` evaluates `GetObject` for one owned bucket, exact object key, client IP and HTTP or HTTPS transport. It supports literal and trailing-wildcard selectors, source IP conditions and secure transport. Set `network_plane` to `public` to evaluate the policy's `NetPlane` condition. The possible policy decisions are `allows`, `explicit_deny`, `no_match`, and `unknown`. A possibly applicable Deny with unsupported conditions can make the result unknown. [TOS bucket policy conditions](https://docs.volcengine.com/docs/torch-object-storage/bucket-policy-templates-and-parameters?lang=zh)

`volcengine.tos.get_object_acl_evidence` reads the current object ACL and resolves the bucket grant when TOS returns `IsDefault: true`. Add `client_ip` and `transport` to combine that ACL with the bucket policy for a direct anonymous request. This command also accepts `network_plane`. An applicable policy Deny or the absence of both a matching policy and an ACL grant sets `anonymous_read` to `false`. A grant can set `bucket_configuration_allows_anonymous_read` to `true` with effective access unconfirmed. Public access block settings and data-plane reachability remain `not_collected`. [TOS GetObjectACL](https://docs.volcengine.com/docs/torch-object-storage/get-object-acl?lang=en) · [TOS authorization](https://docs.volcengine.com/docs/torch-object-storage/how-tos-authenticatesrequests?lang=en) · [TOS Block Public Access](https://docs.volcengine.com/docs/torch-object-storage/prevent-public-access?lang=en)

```sh
cloudinquire native-read --config config.yaml --profile REPLACE_PROFILE --region REPLACE_REGION --operation volcengine.tos.evaluate_anonymous_get_policy --params '{"bucket_name":"REPLACE_BUCKET","object_key":"REPLACE_OBJECT_KEY","client_ip":"192.0.2.10","transport":"https"}'
cloudinquire native-read --config config.yaml --profile REPLACE_PROFILE --region REPLACE_REGION --operation volcengine.tos.get_object_acl_evidence --params '{"bucket_name":"REPLACE_BUCKET","object_key":"REPLACE_OBJECT_KEY","client_ip":"192.0.2.10","transport":"https","network_plane":"public"}'
```

## Resource posture

Place inventory conditions first when requesting detail. For example, `resources | include posture | where kind == "cluster" and attributes.posture.audit_enabled == true` scans inventory and reads posture only for candidate clusters. A condition that can match another kind through an `or` branch still requires detail for that kind. The same evaluation order applies to `include backups`.

`resources | include posture` enriches supported inventory rows using the fixed native operation advertised by `cloudinquire schema --source resources --kind cluster` or `--kind instance`. The schema's `resource_posture` entries list fields relative to `attributes`, detail permissions, and the native operation. The same discovery covers supported `disk` and `snapshot` inventory types across the seven providers and supported `database` rows. Each kind lists the native operation and permissions. Disk encryption and key-management coverage varies by provider. Alibaba Cloud, Huawei Cloud, and Tencent Cloud expose documented encryption flags and relationships. Volcengine uses EBS Describe APIs for attachment, lineage and the encryption fields returned with the resource. CloudControl supplements missing encryption metadata for the same resource. [Alibaba ECS](https://api.alibabacloud.com/document/Ecs/2014-05-26/DescribeDisks) · [Huawei EVS](https://support.huaweicloud.com/api-evs/evs_04_2019.html) · [Tencent CBS](https://cloud.tencent.com/document/api/362/15669) · [Volcengine CloudControl resource types](https://docs.volcengine.com/docs/loading-2/faqs?lang=zh)

```sh
cloudinquire query --config config.yaml 'resources | scope profile in ("aws-prod", "gcp-prod") | include posture | where kind == "cluster" | fields provider, id, region, attributes.posture, attributes.evidence'
cloudinquire query --config config.yaml 'resources | scope profile in ("aws-prod") | include posture | where kind == "disk" or kind == "snapshot" | fields id, attributes.encrypted, attributes.encryption_key_manager, attributes.related, attributes.evidence'
```

Replace the example profile names. Inventory predicates can exclude rows before a detail read. Predicates on posture fields run after enrichment. Detail requests share the inventory query's timeout and request budget. `attributes.evidence` mirrors the added fields. Use explicit false only when the status is `collected`. `unavailable` means the detail did not establish the value, `permission_denied` means a required read was rejected, and `not_applicable` marks cases such as the key manager on an unencrypted EBS volume. Collection errors preserve the inventory row and appear in `errors`. Unsupported inventory types have no detail coverage. Kubernetes endpoint configuration and VM network IDs are inputs to a reachability assessment.

Huawei CCE verifies the control-plane security group in the cluster's project. `posture.control_plane_source_rules` contains inbound TCP or all-protocol rules covering port 5443, with priority, action, enabled state and source. A source security group or address group retains its provider ID. `posture.configured_public_source_cidrs` holds the CIDRs in the cluster specification. Current endpoint types come from cluster status. Default local encryption reports a platform manager. KMS mode uses the referenced key's default-key flag to establish ownership. `ShowClusterConfig` supplies the audit switch and retention. [CCE cluster](https://support.huaweicloud.com/api-cce/cce_02_0238.html) · [VPC security group](https://support.huaweicloud.com/api-vpc/vpc_apiv3_0012.html) · [KMS key details](https://support.huaweicloud.com/intl/en-us/api-dew/ListKeyDetail.html)

Tencent TKE reports external endpoint ACL CIDRs, security-group and subnet references, the audit switch and its CLS destination. An open Secrets encryption status triggers a read of the installed `tke-kms-plugin`. When its rendered configuration binds Secrets to a key in an allowed region, `posture.secrets_encryption_key_manager` reports the manager verified by KMS. A closed switch makes the manager inapplicable. In-progress status, missing binding and denied reads retain their own evidence states. [TKE endpoints](https://cloud.tencent.com/document/product/457/78051) · [TKE KMS plugin configuration](https://cloud.tencent.com/document/product/457/34527) · [Installed add-on values](https://cloud.tencent.com/document/api/457/94182) · [KMS key metadata](https://cloud.tencent.com/document/api/573/34431)

Huawei EVS standard snapshots can report `snapshot_category` and `encryption_algorithm` when returned, with key reference presence and the source volume relationship. [EVS ShowSnapshotV5](https://support.huaweicloud.com/intl/zh-cn/api-evs/ShowSnapshotV5.html)

Alibaba ECS, Huawei EVS and Tencent CBS can report `attributes.encryption_key_manager` from verified KMS ownership metadata. Values are `customer` and `platform`. A failed KMS read preserves the disk or snapshot row and its encryption flag. [Alibaba key aliases](https://www.alibabacloud.com/help/en/kms/key-management-service/user-guide/manage-a-key-alias) · [Huawei KMS key details](https://support.huaweicloud.com/intl/en-us/api-dew/ListKeyDetail.html) · [Tencent KMS key details](https://cloud.tencent.com/document/api/573/34431)

AKS reports Key Vault KMS settings and reads diagnostic settings for the exact cluster. An enabled `kube-audit`, `kube-audit-admin` or `allLogs` establishes `posture.audit_enabled=true`. Reporting false requires a complete settings enumeration with known category states. Use `azure.containerservice.list_control_plane_audit` with the cluster ARM `resource_id` for categories and destinations. [AKS monitoring](https://learn.microsoft.com/en-us/azure/aks/monitor-aks)

Volcengine VKE maps an explicitly empty IPv4 allowlist on an enabled public API server to `0.0.0.0/0`. An omitted list remains unavailable. VKE also reports explicit source CIDRs, the audit switch, and TLS log project and audit topic IDs when returned. The public cluster response provides no binding between Kubernetes Secrets and a KMS key. The manager's evidence state is `unavailable`. [VKE ListClusters](https://docs.volcengine.com/docs/vke/listclusters?lang=zh)

Alibaba ACK uses `alibaba.cs.get_control_plane_posture` to read the cluster's bound API-server endpoints, audit switch, SLS project and Secrets key manager. For a Network Load Balancer, `posture.control_plane_endpoint_access` groups the bound load balancer’s TCP listeners and matching ingress rules by the attached security group. Rules can reference a group or port list by ID. For a classic load balancer it includes the port 6443 listener's ACL switch, allowlist or denylist mode, and all source entries. Older clusters require an unambiguous match between the cluster endpoint address and a cluster-owned load balancer. If one endpoint fails, `posture.observed_control_plane_endpoint_access` retains the successful endpoints. When ACK returns a Secrets key reference, its regional KMS metadata and system aliases establish the manager. [ACK endpoint controls](https://www.alibabacloud.com/help/en/ack/ack-managed-and-ack-dedicated/user-guide/configure-network-acls-for-the-api-server-of-an-ack-cluster) · [ACK audit project](https://www.alibabacloud.com/help/en/ack/ack-managed-and-ack-dedicated/developer-reference/api-cs-2015-12-15-getclusterauditproject) · [Alibaba's ACK capability reader](https://github.com/aliyun/terraform-provider-alicloud/blob/master/alicloud/service/cs/resource_cs_managed_kubernetes.go)

```sh
cloudinquire schema --provider alibaba --source resources --kind cluster
cloudinquire query --config config.yaml 'resources | scope profile in ("alibaba-prod", "huawei-prod", "tencent-prod") | include posture | where kind == "cluster" | fields provider, id, attributes.posture.secrets_encryption_key_manager, attributes.evidence.posture.secrets_encryption_key_manager'
cloudinquire native-read --config config.yaml --profile alibaba-prod --region cn-shanghai --operation alibaba.cs.get_control_plane_posture --params '{"cluster_id":"REPLACE_WITH_CLUSTER_ID"}'
```

EKS 1.28 and later report the platform default API-data envelope encryption. An explicit KMS key configuration can establish customer-managed encryption. GKE reports the underlying platform-encrypted control-plane storage separately from a configured customer-managed application-layer key for Secrets. Cluster posture includes mandatory Admin Activity audit logging. For Data Access log types and exemption counts, run `gcp.audit.get_effective_project_config` with the cluster project and `service: "k8s.io"`. This includes applicable `allServices` settings across authorized project ancestry. [GKE audit logging](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/audit-logging) [EKS default envelope encryption](https://docs.aws.amazon.com/eks/latest/userguide/envelope-encryption.html) · [GKE application-layer encryption](https://docs.cloud.google.com/kubernetes-engine/docs/troubleshooting/troubleshoot-secrets)

Volcengine reads `Encrypted` and `KMSKeyId` directly from `DescribeVolumes` and `DescribeSnapshots` when the product returns them. It recognizes the documented EBS service key and verifies key IDs through `DescribeKey` and the referenced `QueryKeyring`. A verified `CustomKeyring` establishes customer management even if the key shares a name with the default key. A `ManagedKeyring` establishes platform management. For a `ServiceKeyring`, the documented EBS service key establishes platform management. Other entries of that type retain the type only. When the direct response lacks required metadata, CloudControl can supplement the exact resource. For missing flags or missing encrypted-resource key references, `attributes.encryption_schema` describes regional property availability. [Volume response](https://github.com/volcengine/volcengine-csi-driver/blob/3773498d7923/pkg/ebs/types/volume.go#L223) · [Snapshot response](https://github.com/volcengine/volcengine-csi-driver/blob/3773498d7923/pkg/ebs/types/snapshot.go#L135) · [KMS keyring](https://docs.volcengine.com/docs/key-management-system/query-keyring-query-key-ring?lang=en) · [KMS management responsibilities](https://docs.volcengine.com/docs/key-management-system/key-management-billing-description?lang=zh)

### Interface routing evidence

The AWS `network_interface` resource posture also resolves the explicit subnet route table or the VPC main table when no explicit association exists. It reports public IPv4 address association, attached security-group IDs, and whether the selected table has an active IPv4 default route to an Internet gateway. Use the security group IDs with `network_rules`. Match `attributes.subnet_id` to a `subnet` posture row in the same account, region, and VPC to inspect `posture.network_acl_rules`. Entries report direction, priority, action, protocol number, CIDR, and available port or ICMP selectors. A specific subnet can also be queried with `aws.ec2.get_subnet_network_acl_evidence` and `subnet_id`. End-to-end reachability also depends on gateway routing, load balancer entry points, return traffic, and host or application filtering. [EC2 route tables](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeRouteTables.html) · [EC2 network ACLs](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeNetworkAcls.html)

Use `aws.ec2.get_network_insights_analysis_evidence` with `analysis_id` or `gcp.networkmanagement.get_connectivity_test_evidence` with `project_id` and `test_id` to read an existing analysis. AWS reports the start time, recorded configuration path and scoped resource references from the forward and return paths. The component counts cover the provider result, including components whose identifiers fall outside the profile. To verify a referenced ELBv2 load balancer, pass its exact `load_balancer_arn` together with `analysis_id`. The CLI checks the forward and return paths before reading the current scheme, state, listener protocols and ports. A failed continuation keeps the load balancer and any confirmed listeners in `observed_load_balancer_listeners`. GCP reports configuration traces and historical probe evidence separately. Both operations leave current reachability `not_collected`. [AWS DescribeNetworkInsightsAnalyses](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeNetworkInsightsAnalyses.html) · [GCP Connectivity Tests](https://docs.cloud.google.com/network-intelligence-center/docs/connectivity-tests/concepts/overview)

Pass `return_route_table_id` with `analysis_id` to re-read recorded return destinations on that table. Each `attributes.current_return_routes` entry reports whether the same destination still exists and the current matching route entries, including their states. A `blackhole` route may appear alongside a successful historical analysis. [EC2 route tables](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeRouteTables.html)

## IAM posture

`iam | include posture` collects AWS role trust and Azure role definitions and assignments from supported indexed records. Use `cloudinquire schema --source iam` for available fields. Azure assignment conditions are `not_configured` when the verified assignment has no condition. AWS role trust uses the region selected for the regional API call. For profiles without exactly one configured AWS region, use an exact region with the native trust operation. Policy and assignment evidence is scoped to the returned records.

For a GCP custom role from an IAM binding, pass the full role resource name from `roles` to `gcp.iam.get_custom_role` as `role_name`. The project or organization must be in the profile. `attributes.included_permissions` describes the role definition. Evaluating a principal's permissions also requires bindings, conditions, deny policies and scope inheritance. [GCP project role definitions](https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.roles)

Use `cloudinquire schema --source iam` to discover native policy reads for Huawei, Tencent and Volcengine and the GCP resource-level permission check. For Tencent role attachments follow the cursor with the original role and page size. Huawei can also return the authorization catalog of a named cloud service. [Native IAM operations](tools.md#iam-and-audit-evidence)

```sh
cloudinquire query --config config.yaml 'iam | scope profile in ("aws-prod") | include posture | where kind == "role" | fields id, attributes.trust_statements, attributes.evidence'
```

## Audit posture

`audit_posture` queries audit configuration through product APIs on all seven clouds. Use `cloudinquire schema --source audit_posture` to find required scope, permissions, and profile readiness. Scope by explicit profiles and region where applicable. Replace the example profile names.

```sh
cloudinquire query --config config.yaml 'audit_posture | scope profile in ("aws-prod", "gcp-prod", "azure-prod") | fields provider, profile, scope, region, id, attributes.posture, attributes.evidence'
```

GCP returns the audit policy directly configured at each selected project, folder, or organization. Use `gcp.audit.get_effective_project_config` for one project's inherited policy. AWS, Alibaba Cloud and Volcengine also return available trail status. Azure returns subscription diagnostic settings, Huawei returns regional CTS trackers, and Tencent returns tracking configurations. Check `attributes.evidence.delivery_status` and `attributes.evidence.inherited_configuration` per row. Treat a failed status read or a truncated scan as incomplete coverage. [Provider scopes and native audit operations](tools.md#iam-and-audit-evidence)

AWS includes organization trails visible from member accounts as `posture.configuration_visibility == "organization_shadow"`. The row's account and region identify where the configuration was observed. `posture.home_region` identifies the trail's home. A trail can appear in multiple observation regions. Delivery status for a member account's organization trail remains `not_collected`. [AWS DescribeTrails](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DescribeTrails.html)

The archive operations shown by `cloudinquire schema --source audit_posture` observe the configured Azure Blob, Huawei OBS, or Tencent COS destination for one UTC date. `posture.archive_objects_observed` and `posture.latest_archive_object_modified_at` summarize object metadata. Check `evidence.delivery_status` before interpreting a count. [Archive operations](tools.md#iam-and-audit-evidence)

For a streaming destination, use the Event Hub, LTS, CLS or CKafka operation listed by `cloudinquire schema --source audit_posture`. Event Hub and CKafka return the message total for reported hourly samples and the number of observed hours. CLS counts indexed records in the exact topic named by the track. Huawei CTS reports its `lts_enabled` flag when present. Its native LTS operation counts matches for a supplied keyword and UTC day in the configured group and stream. Shared destinations can contain other producers' records, so `attributes.evidence.delivery_status` stays `not_collected`. [Parameters and evidence fields](tools.md#iam-and-audit-evidence)


## Managed database posture

For Azure PostgreSQL, `azure.dbforpostgresql.get_client_session_evidence` takes `subscription_id`, `resource_group`, `name`, `database` and a numeric PostgreSQL `role_oid` supplied as a string. It reads client backend samples for the selected server over 24 hours. Repeated samples can describe the same connection. A telemetry failure retains the server row and reports a resource-level error. `role_privileges` and `negotiated_tls` require database-side evidence. [Azure session table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/pgsqlpgstatactivitysessions)

`database_posture` reads configuration from managed database product APIs. Discover fields, required permissions, scope, and single-resource native operations with `cloudinquire schema --source database_posture`. Profiles must allow `database` or the named service. Replace the profile names below with your own.

Pass `client_public_ipv4` to `gcp.sql.instances.get` for one Cloud SQL instance. `posture.direct_public_network_decision` considers public IPv4, current authorized networks and Cloud SQL connector enforcement. `posture.direct_public_plaintext_allowed_by_configuration` also considers the TLS setting. Missing evidence can leave the boolean absent. Database authentication and network delivery remain uncollected. [Cloud SQL instance settings](https://cloud.google.com/sql/docs/postgres/admin-api/rest/v1beta4/instances) · [Authorized networks](https://cloud.google.com/sql/docs/postgres/authorize-networks)

`azure.dbforpostgresql.flexible_servers.get` also accepts `client_public_ipv4`. The same output fields combine the public endpoint, applicable firewall ranges and applied TLS setting. A pending restart leaves the TLS decision unknown. The Azure-services-only firewall rule does not match an external client's address. Azure detail and batch reads also report `password_authentication_enabled` and `entra_authentication_enabled` when explicitly returned. Login and role membership are separate evidence. [Azure PostgreSQL firewall rules](https://learn.microsoft.com/en-us/azure/postgresql/network/concepts-firewall-rules) · [Azure server authentication configuration](https://learn.microsoft.com/en-us/rest/api/postgresql/servers/get?view=rest-postgresql-2025-08-01)

```sh
cloudinquire native-read --config config.yaml --profile REPLACE_PROFILE --operation gcp.sql.instances.get --params '{"project_id":"REPLACE_PROJECT","instance":"REPLACE_INSTANCE","client_public_ipv4":"192.0.2.10"}'
```

`alibaba.rds.evaluate_postgresql_hba` evaluates the first supported running HBA rule by priority for an exact `client_ip`, `database` and `database_user`, for TLS and plaintext separately. The result reports an HBA authentication requirement or rejection. For selectors requiring membership or other unavailable context, the result is unknown. Huawei `huawei.rds.get_tls_parameter_evidence` reads the instance configuration for PostgreSQL `ssl` or MySQL and MariaDB `require_secure_transport`. `tls_parameter_change_requires_restart` describes the setting's restart semantics. For PostgreSQL and MySQL, the CLI also reads the named parameter's change history for the preceding seven days. `posture.tls_parameter_apply_status` reports `applied`, `pending` or `failed` when the latest change matches the configured value. An applied value includes `posture.tls_parameter_applied_at`. Missing history leaves the application state unknown. MariaDB returns the configured value only. [Huawei parameter history](https://support.huaweicloud.com/api-rds/rds_09_0311.html) [Alibaba DescribePGHbaConfig](https://www.alibabacloud.com/help/id/rds/developer-reference/api-rds-2014-08-15-describepghbaconfig)

```sh
cloudinquire query --config config.yaml 'database_posture | scope profile in ("aws-prod", "gcp-prod", "azure-prod", "huawei-prod") | where attributes.posture.publicly_accessible == true | fields provider, profile, scope, region, id, attributes.posture, attributes.evidence'
cloudinquire query --config config.yaml 'database_posture | scope profile in ("gcp-prod") | where attributes.posture.transport_encryption_required == false | fields id, attributes.posture.allowed_source_cidrs, attributes.evidence'
```

| Provider and service | Scope | Evidence collected |
| --- | --- | --- |
| AWS RDS (`rds`) | One account and exact regions | Public endpoint configuration, storage encryption and instance backup retention in days. Aurora and Multi-AZ cluster backup settings need a separate cluster read. [AWS DB instance fields](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBInstance.html) |
| GCP Cloud SQL (`sqladmin`) | Explicit projects | Public IPv4 setting, unexpired authorized network CIDRs when returned, TLS requirement, at-rest encryption and key type, backup tier, standard automated backups and retention count, PITR and PITR log retention days. The enhanced backup plan requires Backup and DR evidence. [Cloud SQL instance fields](https://docs.cloud.google.com/sql/docs/mysql/admin-api/rest/v1beta4/instances) |
| Azure PostgreSQL Flexible Server (`dbforpostgresql`) | Explicit subscriptions | Public network setting, encryption key type, backup retention in days and geo-redundant backup configuration. [Azure subscription list API](https://learn.microsoft.com/en-us/rest/api/postgresql/servers/list?view=rest-postgresql-2024-08-01) |
| Huawei Cloud RDS (`rds`) | Explicit regional projects | Public IP or DNS configuration, storage encryption, SSL enabled and automatic backup retention in days. [Huawei instance list API](https://support.huaweicloud.com/api-rds/rds_01_0004.html) |

Every row includes `attributes.posture` values and matching `attributes.evidence` statuses. `collected` covers explicit `false`, zero and empty lists. `unavailable` means the API response omitted the field or returned an unsupported value. `not_collected` marks settings requiring a separate source. `publicly_accessible` describes configured public access. Determining actual reachability requires firewall, routing and authentication evidence. Huawei `transport_encryption_enabled` describes the SSL switch. TLS enforcement uses `transport_encryption_required` where the API establishes it. GCP and Azure enumerate each configured project or subscription once and apply the region scope to the rows. Check `coverage`, `errors`, and `stats.truncated` before treating a query as complete.

Cloud SQL native details use `pitr_log_retention_days` and `backup_retention_count`. Huawei native details use `transport_encryption_enabled` for the SSL switch. Scripts using earlier development builds should migrate their field references.

For service-specific verification, use `schema --provider PROVIDER` to discover the parameters for these native operations.

| Operation | Evidence |
| --- | --- |
| `aws.rds.get_instance_tls_evidence` | For supported standalone engines, reads the bound parameter group and reports configured TLS separately from the value confirmed applied by an `in-sync` binding. Also reports associated security-group IDs. Available through resource posture. |
| `aws.rds.describe_db_cluster` | For Aurora and Multi-AZ PostgreSQL or MySQL, reads the named TLS parameter from the bound cluster parameter group. An applied value requires every reported cluster member to be `in-sync`. Also reports backup retention, member status and associated security-group IDs. Available through resource posture. |
| `aws.rds.list_tls_parameters` | TLS configured on a DB parameter group. Use `attributes.db_parameter_groups` on an RDS DB instance for its parameter group binding and apply status. |
| `azure.dbforpostgresql.get_tls_configuration` | Configured TLS requirement and pending restart. The effective requirement is reported only for an explicit no-restart-pending response. |
| `azure.dbforpostgresql.list_firewall_rules` | One server's IPv4 ranges and the Azure-services exception. |
| `huawei.rds.evaluate_postgresql_hba` | Evaluates the configured HBA rules for an exact `project_id`, `instance_id`, `client_ip`, `database`, and `database_user`. TLS and plaintext get separate decisions. Missing or ambiguous priority yields unknown. The CLI compares the current rule set, including priorities, to the latest change returned since midnight UTC. `posture.hba_configuration_apply_status` is `applied`, `pending` or `failed` for a matching change. A missing or ambiguous match leaves it unknown. [Huawei HBA change history](https://support.huaweicloud.com/api-rds/rds_11_0024.html) · [Huawei ListPostgresqlHbaInfo](https://support.huaweicloud.com/intl/zh-cn/api-rds/rds_11_0020.html) |
| `alibaba.rds.get_security_configuration` | IP allowlist groups, SSL switch for supported engines, SQL Server ForceEncryption where returned, TDE switch, and backup retention. PostgreSQL reports counts of running `host`, `hostssl`, `hostnossl`, and other HBA rules. TLS enforcement remains uncollected because rule type counts alone cannot establish whether any particular connection is permitted. |
| `tencent.cdb.get_security_configuration` | MySQL security groups and inbound rules, SSL switch, and backup retention. |
| `volcengine.rdsmysql.get_security_configuration` | MySQL TDE switch and data backup retention. |

The three regional bundled reads return per-field evidence and preserve successful sections if another section fails. The TLS-enabled and TLS-required fields have distinct meanings.

### Completed database backups

Add `include backups` to collect the latest successful backup retained by the provider for each selected instance. The stage is available on `database_posture`. Scope by profile and region before scanning. Inventory filters can exclude instances before backup history is read. Predicates on backup attributes run after the per-instance read, which shares the query’s request and scanned-item limits. Use `schema --source database_posture` to discover `backup_query_operation` and `backup_query_permissions`.

```sh
cloudinquire query --config config.yaml 'database_posture | scope profile in ("aws-prod", "gcp-prod", "azure-prod", "huawei-prod") | include backups | fields provider, profile, scope, region, id, attributes.posture.last_successful_backup_at, attributes.evidence.last_successful_backup_at'
```

- AWS RDS enumerates vaults owned by the configured account in the database region and reads the `CompletionDate` of completed recovery points matching the DB instance ARN. This evidence covers the scanned vaults and the specified DB instance. The field `attributes.evidence.backup_history_scope` is `aws_backup_recovery_points`. [AWS Backup recovery points](https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_ListRecoveryPointsByBackupVault.html)
- Cloud SQL Standard uses `backupRuns.list` and the latest `endTime` with status `SUCCESSFUL`. Backup and DR manages enhanced backup history separately. [Cloud SQL backup runs](https://docs.cloud.google.com/sql/docs/mysql/admin-api/rest/v1beta4/backupRuns)
- Azure PostgreSQL uses `completedTime` from the automatic and on-demand backups list. [Azure backups API](https://learn.microsoft.com/en-us/rest/api/postgresql/backups-automatic-and-on-demand/list-by-server?view=rest-postgresql-2025-08-01)
- Huawei Cloud RDS uses `end_time` from `COMPLETED` instance backups. Incremental logs and partial SQL Server database backups are outside this evidence. [Huawei RDS backups API](https://support.huaweicloud.com/api-rds/rds_09_0005.html)

`attributes.posture.last_successful_backup_at` is UTC RFC 3339. `attributes.evidence.last_successful_backup_at` reports `collected`, `no_successful_backup` when a full list has no qualifying backup, `permission_denied`, `unavailable`, or `not_collected`. Cloud SQL Enhanced completion history reports `not_collected`. The stage also reads enhanced backup plan associations and reports the latest `attributes.posture.last_successful_backup_consistency_at` with its own evidence status. `no_successful_backup_in_plan` applies to the requested instance's fully enumerated plan associations. Queries retain instance rows and report `partial` for failed, unsupported or budget-limited history reads. Only a fully enumerated history establishes the latest time. PITR restore-window timestamps describe a different setting.

Additional backup evidence is available through `aws.rds.list_database_backup_completion_events` for the RDS event API's 14-day window and `gcp.backupdr.list_cloud_sql_backup_plan_associations` for Backup and DR plans and consistency times. A consistency time identifies the point captured from the source. The plan association scan covers the requested Cloud SQL instance and region. Use the returned plan and data source IDs with `gcp.backupdr.get_backup_plan` and `gcp.backupdr.list_cloud_sql_vault_backups` to verify retention rules and vault backup records. If the vault lives in a separate project, select a profile explicitly scoped to that project. Vault records expose creation time, consistency time, state, expiration and enforced retention. The Vault API does not expose a completion timestamp. [RDS DescribeEvents](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeEvents.html) · [Backup and DR plan associations](https://docs.cloud.google.com/backup-disaster-recovery/docs/reference/rest/v1/projects.locations.backupPlanAssociations) · [Vault backup fields](https://docs.cloud.google.com/backup-disaster-recovery/docs/reference/rest/v1/projects.locations.backupVaults.dataSources.backups)

## Explain before execute

`cloud_explain` validates the same DSL as `cloud_query` without making cloud calls. Its response identifies the source, target profiles, normalized fields, target-planning/provider pushdown metadata, local residual stages, and capability notes or configuration requirements. `pushdown` is source/provider-specific: an Azure metrics `scope.region` is a required provider query parameter, while GCP IAM/metrics and all costs use a single global/account/project-level target and report the region constraint as local/residual filtering. Filter expressions remain residual/local in the current engine. A `not_configured` or provider capability error is actionable: supply the required profile option or exact region/project scope, narrow the scope, or record the unavailable target explicitly.

## Result contract

`cloud_query` returns a structured result with a status of `ok`, `partial`, or `failed`; columns; rows; optional `next_cursor`; target/coverage information; per-target errors; and request, scan, and truncation statistics. Filter evaluation errors are capped at 100 individual entries per query; additional failures are counted in one `filter_errors_truncated` summary entry.

Concurrent targets contribute results in query-plan order. Rows with equal sort keys retain that order and each provider's page order. Numeric values and numeric strings sort numerically, followed in ascending order by other values sorted as text. Equal scalar numeric group keys such as `1` and `1.0` form one group. The string `"1"` forms its own group. Groups retain first-seen order until an explicit sort. Each existing group has a zero `count(field)` when all its values for that field are missing or null. If every target fails before returning a page, the query reports `failed` with no aggregate rows. A successful empty scan returns zero for an ungrouped count.

Normalized resource rows use these stable fields when available:

`provider`, `profile`, `domain`, `service`, `kind`, `id`, `name`, `scope`, `region`, `zone`, `state`, `tags`, `created_at`, `updated_at`, `observed_at`, `attributes`.

`native` appears only when `include native` is present and contains only keys listed in `schema.native_fields` for the row’s provider. A missing field is not permission to inspect the raw SDK response. Partial results preserve successful rows and identify failed targets with a safe error code and retryability flag.

## Bounds and pagination

Parallel reads reserve scan capacity before sending page requests and release unused capacity afterwards. Some cloud APIs enforce a minimum page size. If a response exceeds the remaining budget, the query cannot use the excess items. Inspect the truncation flags and coverage before interpreting an aggregate.

The service enforces server-side bounds on execution targets, provider requests, scanned items, execution time, page size, and cursor lifetime. A DSL query cannot raise those limits. A `next_cursor` is an opaque, short-lived server token; send it alone for the next page as specified by the tool schema. Cursors are in-memory and become invalid after process restart or expiry.

Each inventory row inspected consumes scan budget, including rows excluded by scope or by `where`. For an unsorted, unaggregated query, each target can stop paging and fetching details once it has found the requested number of matching rows. Sorting and aggregation scan all available pages within the execution budget. Reaching the exact scan or request cap on a complete final page leaves `stats.truncated` false.

`stats.truncated` is true whenever either `stats.input_truncated` or `stats.limit_truncated` is true. Both detail flags may be present and are omitted when false.

- **Incomplete input (`stats.input_truncated: true`)**: scanning stopped before reading all required input—because request or scan budgets were exhausted before a full scan (`summarize` or `sort`) or before meeting `limit`, because a provider reported incomplete coverage (`upstream_result_limit` or partial posture evidence), or because a planned target failed. The query keeps any rows/subtotals already read, marks affected targets in `coverage.incomplete` (or `coverage.failed`) with scoped entries in `errors` (such as `query_budget_exceeded`), and reports `status: "partial"` if at least one page was read. When all targets fail before returning a page, the status is `"failed"`.
- **Output limit applied (`stats.limit_truncated: true`)**: the returned rows were bounded by `limit`. An unsorted, unaggregated query can stop once it finds enough matching rows. When no target failed or was incomplete, `status` remains `"ok"` with `coverage.incomplete == 0` and exact aggregate values for the returned groups.

The MCP `cloud_query` cursor store holds up to 128 continuations, 50,000 remaining rows and an estimated 32 MiB of row data in total. A continuation that cannot fit by itself triggers a cursor storage budget error before the first page is returned. Existing cursors survive this rejection. Project fewer fields or reduce the DSL `limit`. The standalone CLI reads the bounded result without creating an MCP cursor.

If the cloud API repeats a pagination cursor within the same request sequence, the query stops reading that target and reports `invalid_provider_response`. Earlier pages remain available and the target counts as failed. The standalone CLI writes this query result and exits 1.

Azure Resource Graph reports `upstream_result_limit` for a truncated response without a usable continuation, including a first page whose total exceeds its row count and has no skip token. The returned rows remain available. Narrow the location or subscription scope to reconcile totals.

AWS Resource Explorer reports `upstream_result_limit` if the upstream search hits its 1,000-result limit. The query retains the returned rows and sets `stats.truncated=true`, `coverage.incomplete`, and scoped entries in `errors`. A target with incomplete results and no fatal error contributes to `coverage.incomplete` even if local filtering matches zero rows. Native Resource Explorer reads retain both rows and any `next_cursor` alongside `incomplete`. Partition by account or region, use `aws.resourceexplorer.search` with a `resource_type` filter, or use direct product inventory.

Alibaba costs use `QueryInstanceBill` with `Granularity=DAILY`, not settlement-order usage-start timestamps. Use date-only ranges such as `range "2026-09-03" to "2026-09-10"` for the seven billing dates September 3–9. Dates are provider billing-day labels represented at UTC midnight; a sub-day start excludes that date, with no proration. Daily bills can lag by one day. Amounts are `PretaxAmount`, grouped by provider currency. Known localized regions are normalized; unknown regions remain unchanged and are subject to the profile allowlist. Empty-region charges remain unallocated and are included in unscoped totals, never assigned to a named region. Explicit regional queries exclude them. The legacy API has a 50,000-row daily ceiling: larger totals fail explicitly rather than silently truncate. A 120000 ms query timeout is recommended for multi-day scans; request/item budgets still apply.

Alibaba daily costs and Tencent default billing costs keep a fixed upstream page size and an offset within that page. Changes to the current bill total no longer invalidate continuation; a page that shrinks past the consumed offset is exhausted. This is not a snapshot: insertion, deletion or reordering of upstream rows can still affect a live bill across requests. Re-run after billing data settles when reconciling totals.

GCP BigQuery cost continuations bind the profile, project scope, billing table, query-job project/location, and requested time range. A mismatched or legacy unbound provider cursor returns `invalid_cursor` before contacting BigQuery. Restart the query in that case. The result page size may change. The connector checks the job identity and reconciles the number of rows read against the reported total when present.

Tencent international partner customer costs are opt-in: set `options.billing_source: intl_partner_customer` and explicitly set `options.billing_currency: USD`. The default `billing` source retains its existing behavior. This source calls the international `DescribeCustomerOwnCostExplorerSummary` API with Business dimension, totalCost, billing statement (BillType 1), and daily periods. It requires exactly one configured account and midnight-aligned date ranges within two calendar months. Service identifiers are provider product codes. Each provider page is one request; errors and changing totals fail explicitly.

The summary does not return currency. USD is a configuration assertion, identified by `native.currency_source`, and must be checked against the customer's settlement records. The connector parses the upstream decimal into a JSON number for `amount`. Use a decimal-aware JSON decoder or inspect `native.amount_decimal` with `include native` for reconciliation. Provider pagination does not provide a transactional snapshot.
