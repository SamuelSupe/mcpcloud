# AWS direct regional inventory

Use `cloud_native_read` with profile, exact region, operation, empty params, and page_size. These operations call product APIs directly; existing `aws.compute.list_instances` and other product search operations continue to use Resource Explorer indexes.

| Operations | Native page size |
| --- | --- |
| `aws.ec2.describe_instances`, `describe_volumes`, `describe_vpcs`, `describe_subnets`, `describe_security_groups`, `describe_nat_gateways` (all with `aws.ec2.` prefix) | 5–1000 |
| `aws.ec2.describe_security_group_rules` | 5–1000 · one normalized rule per row |
| `aws.ec2.describe_route_tables`, `aws.ec2.describe_network_interfaces` with exact `params.vpc_id` | 5–1000 |
| `aws.ec2.describe_addresses` | Unpaginated; returns all addresses; cursor rejected |
| `aws.rds.describe_db_instances` | 20–100 |
| `aws.eks.list_clusters` | 1–100 |
| `aws.elasticache.describe_cache_clusters`, `aws.elasticache.describe_replication_groups` | 1–100 |
| `aws.ecs.list_clusters`, `aws.ecs.list_services`, `aws.ecs.list_tasks` | 1–100 |
| `aws.elb.describe_load_balancers`, `aws.elbv2.describe_load_balancers` | 1–400 |
| `aws.s3.list_buckets` | 1–10000 |

The server's configured maximum page size also applies. Default page size is 100. Pass `next_cursor` back as `cursor`, keeping the profile, operation, region, and page size unchanged. Continue until the token is empty, even if a page has no rows. EC2 instance page sizes apply to the AWS response and are not a local slicing guarantee.

Exactly one account scope is required, as for existing AWS detail operations. Credentials must belong to that account (or assume its configured role). Every direct regional inventory and detail operation verifies the caller account via STS `GetCallerIdentity` (cached per profile/region/credential for 30 seconds) before labeling normalized metadata. EC2 list operations that carry an `owner-id` attribute (`describe_instances`, `describe_vpcs`, `describe_subnets`, `describe_security_groups`, `describe_route_tables`, `describe_network_interfaces`) filter to the configured account (`owner-id`) and reject any returned resource whose owner does not match (shared cross-account RAM resources owned by another account are excluded). Operations whose inputs or responses carry ARNs (`rds`, `eks`, `elbv2`, `ecs`, `elasticache`) also verify that the ARN account and region match the configured scope. `describe_security_group_rules` additionally binds continuation to profile, account and region. Region allowlists and service filters apply. Unknown params are rejected before contacting AWS.

`aws.ec2.describe_route_tables` and `aws.ec2.describe_network_interfaces` verify the caller and bind each continuation to its VPC. They return configured routes and subnet associations, or network interfaces and their security group, instance and IP associations. EC2 reports the main table flag and does not enumerate implicit main-table subnet associations. [EC2 route tables](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeRouteTables.html) · [EC2 network interfaces](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeNetworkInterfaces.html)

S3 lists general-purpose buckets only, using the requested regional endpoint and AWS BucketRegion filter. It does not read object bodies, keys, or directory buckets. EKS returns cluster names; use the existing describe_cluster operation for details. ELB list operations return load balancer metadata; separate listener and target-health operations provide those details.

Use `storage_access` to collect S3 public access evidence across a region. Use `aws.s3.get_bucket_access` or `aws.s3control.get_access_point_access` to verify one resource with STS caller-account validation. [Parameters and evidence fields](dsl.md#storage-access)

Example:

```json
{"profile":"aws-cn-readonly","operation":"aws.ec2.describe_instances","region":"cn-northwest-1","params":{},"page_size":5}
```

Rows contain explicitly selected metadata. Product IDs replace indexed ARNs where appropriate (EC2 IDs, RDS identifiers, EKS names, S3 names); ELBv2 retains its ARN. Do not compare product IDs directly with Resource Explorer ARNs without converting identifiers.
