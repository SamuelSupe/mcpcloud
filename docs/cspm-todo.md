# CloudInquire CSPM 查询能力 TODO

让 Agent 通过 `cloudinquire query` 批量取得七云可比较的安全配置证据，并用 `native-read` 复核单个资源。范围包括 AWS、GCP、Azure、阿里云、华为云、腾讯云和火山引擎。

顶层复选框用于统计待办。达到该项的全部验收条件后勾选。部分交付记录在对应待办下，保留实现与验证证据。

2026-12-04 按原验收条件复核，42 个顶层项中 31 项已关闭。以下 7 项均已更新原条目，本轮新增勾选 0 项。另外 4 项真实云验收按约定暂缓。7 项中，火山 EBS 已通过产品返回模型和受控响应的功能验证，尚缺邀测地域的产品响应证据。其余 6 项仍分别缺少原条目列出的接口、请求上下文或运行观测。

本轮在 OrbStack Linux arm64 运行全量 Go 测试、`go vet`、4 个核心包的竞态检查及 25 项 CLI/MCP smoke。独立二进制在仅有回环网络的环境中复核了 EBS 云盘与快照的两类密钥归属，以及 KMS 拒绝时保留加密状态并退出 1。还验证了 GCS 组合标签拒绝、Azure 跨进程续读上级拒绝分配、管理组与订阅的关联、已知工作区事件和数据库会话，以及 AWS 历史分析成功但当前回程路由为 `blackhole` 的情况。独立 CLI 的 `resources | include posture` 也从火山引擎受控资源目录联查云盘、快照和 VKE 集群，验证白名单显式为空时的公网来源，同时保留未知的 Secrets 密钥归属。[独立二进制 smoke](../scripts/smoke/cspm.go) · [存储策略回归](../internal/providers/regional_bucket_access_test.go) · [块存储回归](../internal/providers/contract_test.go) · [VKE 端点回归](../internal/providers/volcengine/providers_test.go)

七云网络规则已在 OrbStack Linux arm64 通过全量 Go 测试、`go vet` 和独立二进制 smoke。AWS 使用本地 Resource Explorer、STS、EC2 响应验证 CLI。其他六云使用受控 API 响应验证适配器和 DSL 引擎。真实云验证与七云验收仍独立跟踪。

数据库 DSL 已在 OrbStack Linux arm64 使用独立 CLI 联查四云受控 API。每云两页，共返回八条实例记录。Azure 第二页拒绝访问时保留七条记录并返回 `partial` 和订阅级错误。明文连接筛选只命中明确允许明文的 Cloud SQL 实例。

数据库备份取证已在 OrbStack Linux arm64 使用独立 CLI 联查 Cloud SQL 标准、Azure PostgreSQL 和华为云 RDS。每个实例走完两页备份历史后得出最新 UTC 时间。模拟 Azure 第二页无权限及华为云在读请求超时时，均保留实例行和资源级错误。受控测试另覆盖空历史、失败的备份、增量日志和请求预算截断。

以串行构建重跑竞态测试后，`internal/provider`、`internal/engine`、`internal/providers` 和 `cmd/cloudinquire` 均通过。

本轮新增受控证据包括 AWS EKS、EBS、AWS Backup、RDS 原生事件、IAM 凭证报告和 CloudTrail 的独立 CLI 路径。测试验证 KMS 权限拒绝时保留磁盘加密字段与资源级错误。GCP 区域防火墙、Backup and DR 计划游标、GKE 端点和磁盘加密，以及 Azure 快照及 TLS 待重启状态通过固定 API 响应验证。阿里云、腾讯云和火山引擎数据库专项通过签名 SDK 请求的受控响应验证。

本轮在 OrbStack Linux arm64 补验四云块存储签名请求、GCP 父层审计和对象 ACL，以及 AWS CloudTrail、IAM、RDS TLS、对象 ACL 和网卡到主路由表的独立 CLI 路径。真实云账号及最小权限验收仍单列。

2026-12-03 在 OrbStack Linux arm64 通过全量 Go 测试、`go vet`、核心包竞态测试，以及独立 CLI 和 MCP smoke。用真实二进制验证 AWS 集群 TLS 参数应用状态、子网 ACL 排序和越界拒绝。受控 API 回归覆盖 OSS、COS、TOS 对象 ACL、GCP 多层审计继承和自定义角色、EVS 标准快照、CCE 密钥模式、TKE 访问配置和 PostgreSQL HBA。未调用真实云账号。

本轮在 OrbStack Linux arm64 通过全量 Go 测试、`go vet`、核心包竞态测试和独立二进制 smoke。独立 CLI 验证审计投递权限拒绝时保留配置行，以及 IAM 条件缺失和历史路径分析的输出。受控 API 覆盖 GCP 三类审计作用域和项目权限复核、腾讯云两页和分页总数变化、TOS 显式 Deny、COS 父层分页、三云块存储 KMS、华为 RDS TLS、AKS 审计和 VKE 端点。真实云验收按本轮范围暂缓。

2026-12-03 追加回归在 OrbStack Linux arm64 通过全量 Go 测试、`go vet`、核心包竞态测试及独立 CLI／MCP smoke。受控 API 覆盖 Azure Blob 来源匹配与边界未知、Cloud SQL 到期来源和连接器强制、RAM 越权账号拒绝，以及 AWS 成员账号可见的组织轨迹。

2026-12-03 按原验收条件复核剩余七项。OrbStack Linux arm64 的全量 Go 测试、`go vet`、核心包竞态测试及独立 CLI／MCP smoke 均通过。运行验证覆盖 S3 条件 Deny 和 ACL 阻断、Azure PostgreSQL 分页和 TLS 待重启、EKS 默认封套加密、GKE 两层密钥归属、Azure 权限续页和审计到达、CloudControl 加密属性缺失时的回退，以及 AWS 历史回程资源的作用域过滤。七项仍有各自的验收缺口，清单在原顶层条目保留对应条件。

2026-12-03 在 OrbStack Linux arm64 验证 Azure Blob、华为 OBS 和腾讯 COS 归档元数据读取。受控 API 覆盖分页后权限不足、预算截断、空归档、越界目标拒绝及对象名脱敏。数据库回归覆盖华为 HBA 优先级缺失和 Azure 登录开关，集群回归覆盖 ACK 开关和异区域拒绝，CloudControl 回归覆盖未声明和只写属性。全量 Go 测试、`go vet`、核心包竞态测试及 CLI／MCP smoke 通过。顶层仍为 31 项关闭、7 项功能开放、4 项真实云验收暂缓。

2026-12-03 在 OrbStack Linux arm64 验证四云的新增 IAM 取证。受控 API 覆盖腾讯分页和总数变化、华为策略版本权限拒绝时保留元数据、火山引擎项目绑定、GCP 指定资源和上级策略汇总，以及账号、资源或地域越界和条件值脱敏。独立 CLI 的 `schema --source iam` 可发现七条新操作。全量 Go 测试、`go vet`、核心包竞态测试及 CLI／MCP smoke 均通过。

## P0 · 扫描结果可信度

- [x] **报告 AWS Resource Explorer 上游截断。** `Count.Complete=false` 时保留行，返回 `upstream_result_limit` 及受影响作用域，末页没有 `NextToken` 时同样有效。DSL 设置 `coverage.incomplete` 与 `stats.truncated`，原生输出保留 `incomplete` 和仍可使用的游标。文档列出按账号、区域和原生资源类型缩小范围或使用产品直读的方法。 [适配器](../internal/providers/aws/aws.go) · [AWS ResourceCount](https://docs.aws.amazon.com/resource-explorer/latest/apireference/API_ResourceCount.html)
- [x] **修正 GCP Cloud SQL TLS 判定。** 按 `sslMode` 枚举判断，验证 `ALLOW_UNENCRYPTED_AND_ENCRYPTED` 允许明文，`ENCRYPTED_ONLY` 和 `TRUSTED_CLIENT_CERTIFICATE_REQUIRED` 要求加密，并覆盖缺失值及旧 `requireSsl` 字段。 [当前映射](../internal/providers/gcp/gcp_deep_details.go) · [Cloud SQL API](https://docs.cloud.google.com/sql/docs/mysql/admin-api/rest/v1beta4/instances#SslMode)
- [x] **修正 Azure AKS 公网端点判定。** 分别输出公共 FQDN 和 API Server 公网网络端点状态。验收用例覆盖「私有集群开启公共 FQDN」。 [当前映射](../internal/providers/azure/azure_deep_details.go) · [AKS 私有集群](https://learn.microsoft.com/en-us/azure/aks/private-clusters)
- [x] **公开已接入的字段与原生复核。** `schema.resource_posture` 按云、来源和资源类型列出 DSL 字段、权限以及原生操作。已注册 IAM、审计和对象 ACL 的专项操作提供 `result_fields`，公开已确认的权限。网络、存储及数据库保留组件级 `query_fields` 和 `permissions`。 [Schema 输出](../internal/cloudops/operations.go)
- [x] **公开专项证据状态。** `schema.evidence_states` 定义取证状态。存储、数据库、IAM 和资源专项在可确认的场景区分显式关闭、未配置、不适用、缺失和权限不足。继承或跨组件的有效性仍按下方各项独立验收。 [证据字段](dsl.md#resource-posture)

## P0 · 七云网络规则

- [x] **统一七云 DSL 规则行。** `network_rules` 保留逻辑 `rule_id`、所属安全组或策略、作用域、方向、动作、优先级（如适用）、协议、端口范围、CIDR 和引用。规则包含多组协议或端口范围时以同一 `rule_id` 分行，保证每行的来源和端口属于同一条规则。 [DSL 字段约定](dsl.md#network-rules)
- [x] **AWS｜接入安全组规则。** `network_rules` 与 `aws.ec2.describe_security_group_rules` 共用 EC2 `DescribeSecurityGroupRules`，每条规则返回独立 ID、CIDR、端口、安全组引用和前缀列表。调用 STS 校验账号范围。CLI smoke 覆盖跨页、规则独立匹配、权限不足和账号不匹配。 [实现](../internal/providers/aws/aws_network_rules.go) · [EC2 规则 API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeSecurityGroupRules.html)
- [x] **GCP｜接入 VPC 防火墙及生效策略证据。** DSL 通过 `firewalls.list` 保留允许与拒绝规则、地址范围、目标标签和服务账号、优先级及启停状态。可通过 `gcp.compute.networks.get_effective_firewalls` 原生复核指定 VPC 的生效策略证据。 [DSL 实现](../internal/providers/gcp/gcp_network_rules.go) · [防火墙 API](https://docs.cloud.google.com/compute/docs/reference/rest/v1/firewalls/list) · [有效策略 API](https://docs.cloud.google.com/compute/docs/reference/rest/v1/networks/getEffectiveFirewalls)
- [x] **Azure｜接入默认和自定义 NSG 规则。** DSL 按订阅从 ARM `List All` 读取 `securityRules` 和 `defaultSecurityRules`，保留方向、优先级、动作、地址、端口和应用安全组引用。可用原生 `azure.network.security_groups.get` 复核单个 NSG。测试覆盖续页与缺少默认规则时的 `partial` 状态。 [实现](../internal/providers/azure/azure_network_rules.go) · [NSG API](https://learn.microsoft.com/en-us/rest/api/virtualnetwork/network-security-groups/list-all)
- [x] **阿里云｜接入 `DescribeSecurityGroupAttribute`。** 区分入站来源与出站目标，保留 IPv4/IPv6 CIDR、端口、协议、动作、方向、优先级及端口列表引用。覆盖组列表与组内规则续页，原生游标绑定账号、地域和组。 [实现](../internal/providers/alibaba/alibaba_network_rules.go) · [ECS API](https://www.alibabacloud.com/help/en/ecs/developer-reference/api-ecs-2014-05-26-describesecuritygroupattribute)
- [x] **华为云｜接入 `ListSecurityGroupRules`。** DSL 和 `huawei.vpc.list_security_group_rules` 读取 VPC V3 规则，保留方向、动作、优先级、协议、端口、远端 CIDR 和安全组及地址组引用。分页测试覆盖显式停用、缺失启停状态和 IPv6 通配。 [实现](../internal/providers/huawei/huawei_network_rules.go) · [VPC API](https://support.huaweicloud.com/api-vpc/vpc_apiv3_0017.html)
- [x] **腾讯云｜接入 `DescribeSecurityGroupPolicies`。** 保留入出方向、策略索引与版本、动作、IPv4/IPv6 CIDR、协议、离散或连续端口及模板引用。服务端分页使用组列表偏移，单个组规则由原生操作一次复核。 [实现](../internal/providers/tencent/tencent_network_rules.go) · [VPC API](https://cloud.tencent.com/document/api/215/15804)
- [x] **火山引擎｜接入 `DescribeSecurityGroupAttributes`。** 保留服务返回的规则 ID、方向、动作、协议、端口上下界、远端 CIDR 和前缀列表引用，以及可用的本端 CIDR、源端口。支持区域组列表续页和原生组内复核。 [实现](../internal/providers/volcengine/volcengine_network_rules.go) · [VPC API](https://docs.volcengine.com/docs/virtual-private-cloud/describe-security-group-attributes-queryingthedetailsofsecuritygroup?lang=zh)

## P0 · 七云对象存储公开访问

- [x] **复核 AWS S3 和 GCP 单对象 ACL。** 原生读取显式指定的对象，区分匿名与面向全部已认证主体的读取授权。AWS 核对桶所有者和地域并读取 Object Ownership，GCP 统一桶级访问模式跳过对象 ACL。已通过受控验证。 [对象 ACL](dsl.md#storage-access)
- [ ] **补全有效存储访问判定。** S3、OSS、TOS 已能按对象和已知请求条件复核匿名读取。OBS 和 COS 现在联合求值桶策略、对象或继承 ACL、来源 IP 和传输协议。OBS 还支持按发起请求的 VPC、VPC 端点 UUID 求值等值与不等值条件。GCS 可按需复核获准的上级文件夹、组织角色与桶的有效标签，项目级公开绑定按 API 约束标为不适用。标签条件支持通过名称或 ID 判断键和值，也支持括号及 `!`、`&&`、`||`。OSS 未签名匿名请求不具备资源目录控制策略约束的 RAM 主体。**尚缺** TOS 对桶级、账号级公开访问阻断分别给出当前值的只读 API。目前已查到的公开文档说明了控制台配置。GCS 遇到标签布尔表达式以外的条件或未决的主体例外会保留未知。遇到缺失的请求属性或未支持的条件运算符，OBS、COS 同样保留未知。[存储字段与范围](dsl.md#storage-access) · [GCS 条件](https://docs.cloud.google.com/iam/docs/conditions-attribute-reference) · [RAM 策略适用主体](https://www.alibabacloud.com/help/en/ram/policy-evaluation-process) · [TOS 阻断设置](https://docs.volcengine.com/docs/torch-object-storage/prevent-public-access?lang=zh) · [TOS API 目录](https://docs.volcengine.com/docs/torch-object-storage/api-overview?lang=zh)
  - 已交付 **按公网 IPv4 复核 Azure Blob 匿名读取。** 结合账号公网防火墙、IP 规则和容器授权，报告指定外部来源的普通 Blob 公网端点配置。Network Security Perimeter 和缺失规则保留未知。 [存储取证](dsl.md#storage-access)
  - 已交付 **补采 Azure、OBS 与 COS 的访问层级。** Azure 读取 Data Lake 路径及默认 ACL，另将 Blob 匿名授权和公网防火墙默认规则合并为独立字段。OBS 读取当前对象及桶中标记为 `Delivered` 的授权。COS 带作用域游标逐层读取父文件夹 ACL。 [存储取证](dsl.md#storage-access)
  - 已交付 **按请求求值 TOS 桶策略。** 对指定对象的匿名读取使用请求 IP、传输协议和可选公网 `NetPlane` 计算 Allow 与 Deny，无法判断的条件保留未知。 [TOS 桶策略条件](https://docs.volcengine.com/docs/torch-object-storage/bucket-policy-templates-and-parameters?lang=zh)
  - 已交付 **复核阿里云 OSS 单对象 ACL。** 校验所属桶、账号和地域。对象 ACL 为 `default` 时追到桶 ACL，输出继承来源和匿名授权标志。受控响应验证继承、跨账号拒绝和来源受限的授权在阻断设置下保留未知。 [OSS GetObjectACL](https://www.alibabacloud.com/help/en/oss/developer-reference/getobjectacl)
  - 已交付 **复核腾讯云 COS 和火山引擎 TOS 单对象 ACL。** COS 核对账号、地域和对象所有者，区分内容读取与 ACL 读取权限。TOS 对 `IsDefault` 解析实际继承的桶 ACL。ACL 取证模式保留授权证据，附请求条件时 TOS 还可以报告明确拒绝。 [COS GET Object acl](https://cloud.tencent.com/document/product/436/7744) · [TOS GetObjectACL](https://docs.volcengine.com/docs/torch-object-storage/get-object-acl?lang=en)
- [x] **AWS S3。** DSL 读取通用桶 ACL、`GetBucketPolicyStatus.IsPublic`、桶级与有效账户级公开阻断，以及标准区域访问点的策略状态、网络来源、阻断和关联桶账号。提供两种原生复核。独立 CLI smoke 覆盖分页、独立筛选阻断字段、策略权限不足、请求预算、账号和区域不匹配。 [实现](../internal/providers/aws/aws_storage_access.go) · [策略状态](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketPolicyStatus.html) · [公开阻断](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [x] **GCP Cloud Storage。** DSL 按项目读取桶访问模式、桶级和继承的公开访问阻断、直接 IAM 授权及适用的桶 ACL。分开报告 `allUsers` 和 `allAuthenticatedUsers`。`gcp.storage.buckets.get_access` 校验项目归属后复核直接授权，继承阻断用 DSL 查询。受控响应测试覆盖分页、阻断生效、权限不足、预算限制及拒绝跨项目读取。 [实现](../internal/providers/gcp/gcp_storage_access.go) · [桶字段](https://docs.cloud.google.com/storage/docs/json_api/v1/buckets) · [继承规则](https://docs.cloud.google.com/storage/docs/using-public-access-prevention)
- [x] **Azure Blob Storage。** DSL 和 `azure.storage.blob_containers.get` 输出容器 `publicAccess` 和账户 `allowBlobPublicAccess`、`publicNetworkAccess`、`networkAcls`、`minimumTlsVersion`。受控响应测试覆盖匿名读取、私有容器、账户阻断、缺失账户设置、分页及权限不足。 [实现](../internal/providers/azure/azure_storage_access.go) · [Storage Account API](https://learn.microsoft.com/en-us/rest/api/storagerp/storage-accounts/get-properties?view=rest-storagerp-2025-08-01)
- [x] **阿里云 OSS。** DSL 通过 V4 签名读取桶 ACL、`GetBucketPolicyStatus.IsPublic`、账户级与桶级阻断。原生 `alibaba.oss.get_bucket_access` 校验桶归属和地域后复核。受控响应覆盖跨地域分页、账户阻断、策略权限不足和账号不匹配。独立二进制通过本地 HTTPS 的查询与原生复核。 [实现](../internal/providers/alibaba/alibaba_storage_access.go) · [策略状态](https://www.alibabacloud.com/help/en/oss/developer-reference/getbucketpolicystatus) · [公开阻断](https://www.alibabacloud.com/help/en/oss/user-guide/block-public-access)
- [x] **华为云 OBS。** 枚举标准桶并校验所有者 Domain ID，输出桶 ACL 和已知的对象继承标记、四项桶级阻断设置、`GetBucketPolicyPublicStatus`。DSL 和原生复核通过受控响应验证，覆盖公开策略被阻断、权限不足、账号边界。带点的桶名在区域 HTTPS 路径下报告不完整。 [实现](../internal/providers/huawei/huawei_storage_access.go) · [策略公开状态 API](https://support.huaweicloud.com/intl/en-us/api-obs/obs_04_0178.html)
- [x] **腾讯云 COS。** 区域枚举支持 marker，DSL 输出桶 ACL 公开组和 `GET Bucket policy` 的主体、动作与条件证据。桶扫描将对象和文件夹 ACL 标为未采集。原生复核校验桶 ACL 所有者和地域。 [实现](../internal/providers/tencent/tencent_storage_access.go) · [桶策略 API](https://cloud.tencent.com/document/api/436/8276) · [匿名访问规则](https://cloud.tencent.com/document/product/436/68285)
- [x] **火山引擎 TOS。** DSL 和原生复核输出公开 ACL、默认加密算法和 `GetBucketPolicy` 分语句证据，区分 `READ` 与 `READ_NON_LIST`。策略输出保留主体分类及显式账号、动作、条件键和经过校验的源地址或 CIDR。 [实现](../internal/providers/volcengine/volcengine_storage_access.go) · [桶 ACL API](https://docs.volcengine.com/docs/torch-object-storage/get-bucket-acl?lang=en) · [桶策略条件](https://docs.volcengine.com/docs/torch-object-storage/bucket-policy-templates-and-parameters?lang=en)

## P1 · 数据保护、IAM、审计和公网可达性

- [x] **将已有托管数据库配置接入 DSL。** `database_posture` 通过产品列表 API 读取 AWS RDS、GCP Cloud SQL、Azure PostgreSQL Flexible Server 和华为云 RDS。复用资源详情映射，按云输出公网端点、静态加密、备份与 TLS 配置。Cloud SQL 已补 `authorizedNetworks`。保留份数、备份保留天数、PITR 日志天数分别输出，华为云 SSL 启用单独建字段。四云受控分页和证据状态已通过独立 CLI 验证。 [字段及示例](dsl.md#managed-database-posture) · [API 与权限](permissions.md)
- [x] **补采三云数据库成功备份。** `database_posture | include backups` 从 Cloud SQL 标准备份的 `backupRuns.list`、Azure PostgreSQL 按服务器列举备份、华为云 RDS `ListBackups` 取得完成时间。完整分页后才输出 `last_successful_backup_at`。空或无成功记录、权限拒绝和分页中断各有证据状态，额外读权限可用 `schema` 查看。已在独立 CLI 验证联查、分页、权限失败和取消。 [字段和命令示例](dsl.md#completed-database-backups) · [权限](permissions.md)
- [x] **接入 AWS RDS 备份证据。** DSL 查询完整 AWS Backup 恢复点分页后输出最新 `CompletionDate` 并标明来源。RDS 原生 `DescribeEvents` 单独返回 14 天内可识别的备份完成事件。Aurora 和 Multi-AZ DB 集群可通过资源详情查询备份保留策略。独立 CLI 受控验证已通过。 [备份字段和查询](dsl.md#completed-database-backups) · [AWS RDS 事件](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeEvents.html)
- [x] **接入 Cloud SQL 增强备份和保留策略证据。** DSL 汇总计划规则最近一致性时间。原生读取提供计划关联、备份保留规则和指定 Vault 数据源的备份记录，按项目和地域校验。Vault API 提供创建、一致性和到期时间，完成时间字段保持 `not_collected`。 [Backup and DR 计划关联](https://docs.cloud.google.com/backup-disaster-recovery/docs/reference/rest/v1/projects.locations.backupPlanAssociations) · [Vault 备份字段](https://docs.cloud.google.com/backup-disaster-recovery/docs/reference/rest/v1/projects.locations.backupVaults.dataSources.backups)
- [x] **关联 AWS RDS 实例 TLS 参数和安全组。** 在 AWS 报告参数组 `in-sync` 时输出应用值。待重启仅报告配置值，绑定和安全组 ID 可通过 `resources | include posture` 查询。独立 CLI 已验证两类应用状态。 [RDS 参数 API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBParameters.html)
- [ ] **补全剩余数据库专项。** Azure PostgreSQL 已读取登录开关、防火墙和已应用的 TLS 参数，还可从指定服务器的 `PGSQLPgStatActivitySessions` 按数据库和角色 OID 统计最近 24 小时的客户端会话样本。华为 PostgreSQL HBA、MySQL 和 PostgreSQL 参数应用状态可按变更历史复核。**尚缺** Azure 数据库内的角色继承和 `CONNECT` 权限、同一连接的完整源地址与 `pg_stat_ssl` 握手记录。监控表掩码处理客户端地址。华为 MariaDB 控制台有变更历史，公开的 RDS 参数历史接口支持 MySQL、PostgreSQL，仍需 MariaDB 对该实例返回 `require_secure_transport`、值、修改时间和应用状态的接口或脱敏记录。[数据库取证](dsl.md#managed-database-posture) · [Azure 会话表](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/pgsqlpgstatactivitysessions) · [Azure 查询连接 TLS 的证据](https://learn.microsoft.com/en-us/azure/postgresql/security/security-tls-troubleshoot) · [华为参数历史 API](https://support.huaweicloud.com/api-rds/rds_09_0311.html) · [MariaDB 控制台历史](https://support.huaweicloud.com/intl/zh-cn/usermanual-rds-mariadb/maria_03_0056.html)
  - 已交付 **按公网 IPv4 复核 Cloud SQL 直连。** 排除已到期授权网段，合并有效来源、连接器强制和 TLS 配置。认证与实际连通状态保留未采集。 [数据库取证](dsl.md#managed-database-posture)
  - 已交付 **按来源复核 TLS 配置和 HBA。** 阿里云 PostgreSQL 按运行规则优先级分别求值 TLS 和明文，支持显式 IP、数据库和用户。复杂成员关系保持未知。华为云从实例配置区分 MySQL／MariaDB `require_secure_transport` 与 PostgreSQL `ssl`，保留可用的变更重启要求。 [数据库取证](dsl.md#managed-database-posture)
  - 已交付 **接入 AWS RDS 集群 TLS 与阿里云 PostgreSQL HBA 证据。** AWS 使用绑定的集群参数组并核对全部成员的应用状态，保留 VPC 安全组关联。阿里云从 `DescribePGHbaConfig` 读取运行规则类型计数，避开可能返回私钥的 SSL 接口。受控验证覆盖读取范围与成员待重启。 [AWS 集群参数](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBClusterParameters.html) · [RDS DescribePGHbaConfig](https://www.alibabacloud.com/help/id/rds/developer-reference/api-rds-2014-08-15-describepghbaconfig)
- [ ] **补齐 Kubernetes 控制面证据。** ACK、CCE、TKE 已可沿集群引用复核端点规则和 Secrets 密钥，AKS、GKE 支持审计配置。VKE 已区分公网端点关闭、IPv4 白名单缺失、显式空列表和具体 CIDR。仅当公网端点已启用且列表显式为空时返回 `0.0.0.0/0`。**尚缺** VKE 用集群 ID 查询托管 API Server 对 `secrets` 生效的加密配置及 KMS 密钥引用。公开的 `ListClusters` 未提供该绑定，节点数据盘的 `KmsKeyId` 属于块存储。补入对应只读接口或脱敏的控制面配置后，才能沿引用复核密钥归属。[集群字段](dsl.md#resource-posture) · [VKE 集群响应](https://docs.volcengine.com/docs/vke/listclusters?lang=zh) · [VKE 节点池字段](https://docs.volcengine.com/docs/vke/listnodepools?lang=zh)
  - 已交付 **补采 AKS 审计与密钥。** 读取 Key Vault KMS 配置和客户管理密钥标志，以单集群诊断设置检查 `kube-audit`、`kube-audit-admin` 和 `allLogs`，分类缺失时保留证据状态。 [AKS 日志类别](https://learn.microsoft.com/en-us/azure/aks/monitor-aks)
  - 已交付 **补采 VKE 公网来源与审计目的地。** 读取允许的 IPv4 来源范围、配置中的 Audit 状态和日志项目及主题引用，保留 API 缺失字段的未知状态。 [VKE ListClusters](https://docs.volcengine.com/docs/vke/listclusters?lang=zh)
  - 已交付 **接入 CCE 和 TKE 控制面取证。** CCE 区分默认托管密钥和 KMS 模式，保留密钥引用存在性。TKE 记录外部访问 ACL、安全组与子网引用，独立读取审计开关和 KMS 状态。受控 DSL 验证端点 ACL 权限失败时，筛选仍能命中已取得审计证据的集群，并保留资源级错误。 [CCE 集群详情](https://support.huaweicloud.com/api-cce/cce_02_0238.html) · [TKE 端点 API](https://cloud.tencent.com/document/product/457/78051) · [TKE 审计日志开关](https://cloud.tencent.com/document/api/457/102050)
- [x] **接入 IAM 批量专项读取。** `iam | include posture` 支持 AWS 角色信任、Azure 角色定义和角色分配。AWS IAM 角色路径和账号绑定已走独立 CLI 验证。 [IAM 姿态](dsl.md#iam-posture)
- [ ] **补齐剩余 IAM 目录与有效权限。** Azure 已可读取资源提供程序的管理和数据操作目录，并在获准资源上通过 `atScope()` 分页读取本级和上级角色、拒绝分配，区分继承、条件和仅本级生效的拒绝。AWS 主体权限模拟支持指定来源 IP、传输协议与时间，缺失条件会随结果返回。华为服务授权目录、GCP 指定资源可测试权限、腾讯及火山角色绑定均可复核。**尚缺** Azure 主体的传递组成员、角色条件及拒绝例外对具体动作的联合求值，AWS 跨账号请求的资源策略、角色信任、会话策略和适用 SCP，以及阿里云、腾讯云和火山引擎覆盖服务动作的完整目录。角色策略中出现的动作只能证明策略引用过它们。[IAM 专项接口](tools.md#iam-and-audit-evidence) · [Azure 服务操作目录](https://learn.microsoft.com/en-us/rest/api/authorization/provider-operations-metadata/get?view=rest-authorization-2022-04-01) · [AWS 模拟范围](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html)
  - 已交付 **阿里云 RAM 角色和策略版本。** 校验 STS 账号后读取角色绑定与策略默认版本，可复核指定策略版本的 Allow、Deny、动作、资源及条件键。 [IAM 取证](tools.md#iam-and-audit-evidence)
  - 已交付 **AWS 策略模拟与 GCP 角色和项目权限复核。** AWS 接受同账号主体、动作和资源，缺少条件上下文时返回 `unknown`。GCP 读取托管角色权限列表，并按指定项目、主体和权限调用 Policy Troubleshooter，区分无法读取策略与上下文不足。 [IAM 取证](tools.md#iam-and-audit-evidence)
  - 已交付 **复核 GCP 自定义角色定义。** 通过 `native-read` 读取明确允许的项目或组织角色，输出包含的权限、返回的发布阶段和删除状态。 [GCP IAM 角色](https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.roles)
- [x] **接入 CloudTrail 批量和 GCP 父层审计取证。** AWS 支持对已索引 trail 批量补充状态、区域、目的地和投递错误。GCP 可复核配置范围内项目、文件夹、组织直接设置的审计策略。已验证 GCP 拒绝未配置组织。 [七云审计接口](tools.md#iam-and-audit-evidence)
- [ ] **补齐剩余云审计范围和交付健康。** Azure 已匹配同一订阅诊断设置中启用的日志类别、命名空间和具名或默认的 `insights-operational-logs` Event Hub，并读取该实体的入站小时样本。Azure 可从指定订阅的 Resource Graph 祖先链复核获准管理组的诊断设置。只有携带层级信息的订阅事件能向上汇集。Azure Log Analytics 可用订阅和来源事件的 `EventDataId` 核对指定工作区是否收到该事件，并在可用时返回近似入库时间。Azure Blob、华为 OBS 和 LTS、腾讯 COS、CLS 和 CKafka 也支持相应目的地取证。**尚缺** 逐事件的层级传播信息，以及共享流式目标中带来源账号、订阅或跟踪器及事件标识的到达记录。持续交付还需在同一时间窗核对源端应投递事件与目的端到达事件。单纯目标消息计数不能计算某个来源的漏投。[审计接口](tools.md#iam-and-audit-evidence) · [Azure 默认 Event Hub](https://learn.microsoft.com/en-us/azure/data-explorer/ingest-data-no-code) · [管理组日志的传播范围](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log)
  - 已交付 **AWS 成员账号可见的组织 CloudTrail 配置。** 用 `audit_posture` 返回所属成员的观察范围和轨迹主区域，交付状态按各自账号作用域采集。 [审计取证](dsl.md#audit-posture)
  - 已交付 **七云批量审计。** `audit_posture` 直读产品 API，按 profile 展示配置。AWS、阿里云和火山引擎返回产品可用的日志或投递状态。其他产品按记录标出未采集的状态。 [DSL](dsl.md#audit-posture)
  - 已交付 **解析 GCP 项目审计继承。** 项目和已配置的上级可读时，按服务合并多层文件夹、项目和组织的日志类型及去重后的豁免计数。`options.audit_folder_ids` 指定允许读取的文件夹。任一上级越界或读取失败时返回已观测证据，省略有效结果。 [Cloud Audit Logs 继承](https://docs.cloud.google.com/logging/docs/audit/configure-data-access)
- [x] **接入七云虚机、磁盘和快照详情。** 新增阿里云 ECS、华为云 EVS 存量快照及磁盘、腾讯云 CBS、火山引擎 EBS 读取。覆盖已索引的对应资源类型。受控响应验证显式关闭、字段缺失、加密来源、异资源拒绝和密钥材料过滤。 [资源取证](dsl.md#resource-posture)
- [ ] **补齐加密密钥类型与未暴露字段。** 火山引擎官方 CSI 驱动在 `DescribeVolumes` 和 `DescribeSnapshots` 的返回模型均定义了 `Encrypted` 和 `KMSKeyId`。CLI 直接读取这两个产品响应并按同地域、同账号复核 `DescribeKey` 和 `QueryKeyring`，字段缺失时再读取 CloudControl 资源与类型定义。**尚缺** 原验收要求的已开通区域产品响应证据。目前能查到官方返回模型及密钥环管理说明。尚缺上海邀测范围内云盘、快照返回的脱敏样例及对应密钥环，或同等厂商发布的响应记录。已有受控响应用于验证解码、归属和失败处理。[云盘返回模型](https://github.com/volcengine/volcengine-csi-driver/blob/3773498d7923/pkg/ebs/types/volume.go#L223) · [快照返回模型](https://github.com/volcengine/volcengine-csi-driver/blob/3773498d7923/pkg/ebs/types/snapshot.go#L135) · [密钥管理范围](https://docs.volcengine.com/docs/key-management-system/key-management-billing-description?lang=zh) · [云盘加密适用地域](https://docs.volcengine.com/docs/ecs/cloud-drive-encryption?lang=zh)
  - 已交付 **核实阿里云、华为云和腾讯云块存储密钥归属。** 通过同作用域 KMS 的系统别名、默认密钥标志或密钥 `Owner` 确认平台或客户管理。权限不足或请求预算用完时，保留原资源和已采集的加密证据。 [字段及状态](dsl.md#resource-posture)
  - 已交付 **接入华为云 EVS 标准快照。** 存量快照读取返回 404 后，改查同项目的 V5 接口，采集加密状态、算法、密钥引用存在性、快照分类和源盘关联。 [EVS ShowSnapshotV5](https://support.huaweicloud.com/intl/zh-cn/api-evs/ShowSnapshotV5.html)
- [x] **关联 AWS 网卡与有效子网路由表。** 输出公网 IPv4 关联、安全组 ID、显式或主路由表，以及活跃默认路由的网关引用。独立 CLI 验证无显式关联时回退到同 VPC 主表。 [AWS 路由表 API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeRouteTables.html)
- [ ] **补齐端到端公网可达判定。** AWS 可按历史分析关联负载均衡和监听器，再用 `return_route_table_id` 核对回程中引用的表与目的前缀，读取当前路由、目标和 `active` 或 `blackhole` 状态。**尚缺** 给定源、目的、协议和端口的有效上级防火墙策略、路径中间设备与双向规则，以及同一时段的主机监听、主机防火墙和连接观测。历史分析与当前某一条路由均不能证明端到端连接已经建立。CLI 分别报告配置与观测状态。[网络取证](dsl.md#interface-routing-evidence) · [AWS 回程分析](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeNetworkInsightsAnalyses.html) · [AWS 路由表](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeRouteTables.html)
  - 已交付 **读取现存 AWS 和 GCP 可达性分析。** AWS 提供带时间的分析结果及前向、回程组件计数。GCP 区分配置路径和带时间的历史探测。当前实际连通性仍为 `not_collected`。 [网络取证](dsl.md#interface-routing-evidence)
  - 已交付 **读取 AWS 子网网络 ACL。** DSL 与原生读取校验 ACL 所有者和子网关联，输出按方向与优先级排列的规则。独立 CLI 用例包含 IPv4、IPv6、入出方向和跨账号结果拒绝。 [EC2 ACL API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeNetworkAcls.html)

## 验收

- [ ] **网络。** 用 `query` 查询任意公网来源放行管理端口的配置，覆盖 IPv4、IPv6、限定来源、禁用规则、不同规则条件不可混配和采集权限不足。已验证七云受控响应，涵盖跳过无权限或已删除安全组、保留其余规则、预算截断及空清单。真实云验收待做。
- [ ] **存储。** 用 `query` 查询允许匿名读取的资源，覆盖公开授权、私有配置、公开授权被阻断和策略读取无权限。七云已在 OrbStack Linux arm64 使用受控 API 检查独立 CLI 查询与原生复核。OBS、COS 和 TOS 的联合查询保留六条桶记录并报告三个桶级权限错误。真实云账号验收待做。
- [ ] **数据库。** 独立 CLI 已验证四云联查、明确允许明文的筛选、分页、部分权限失败、超时和 AWS Backup 完成时间。受控 API 验证 Azure 参数待重启时只报告配置值。补齐产品路径和真实账号验收待做。
- [x] **输出与取证。** 网络、存储和数据库扫描可定位 provider、profile、作用域、资源 ID 和证据字段。OrbStack 独立 CLI smoke 与受控 API 测试覆盖字段复核、部分失败、截断及零命中。
- [ ] **运行证据。** OrbStack 已验证受控的独立 CLI 和 MCP 调用。获得明确授权的测试账号及作用域后，再逐云窄范围验证真实 API 和最小权限。
