# CloudInquire 正确性与稳定性审查

2026-12-12 · 基线 `ed6eb2be58d7`（v0.6.1）· v0.6.2 发布前本地复验

本轮最重要的问题是查询结果看似完整，实际漏了资源、指标或账单。另有配置写回覆盖继承项、并发读取重复使用扫描额度、单个探测异常终止进程等问题。下列问题均已修复并通过对应的离线回归。文件行号指向修复后的工作区。

## 范围和方法

- 第一轮从 CLI、MCP 的 stdio 和 HTTP 入口跟到查询解析、字段校验、目标展开、扫描、富化、聚合、排序、游标、审计和响应。核对配置读写、探测、适配器注册、SDK 调用和七个云的资源、指标、费用路径。
- 第二轮模拟跨目标并发、取消、重试、异常、空页、缺字段、错误响应、分页边界、数值精度、作用域不匹配和 YAML 合并。对共用的分页和请求处理继续检查备份、原生清单、资源状态和审计调用方。
- 先在未改动的基线上跑现有测试，再用针对性的回归用例复现问题。修复后用实际 CLI 和 MCP 进程连接本地模拟服务，交叉核对上游请求、返回行、状态、请求计数及退出码。没有连接真实云账号。

## 高影响

### 1. 写回配置可能让原有 profile 消失

当顶层 `profiles` 来自 YAML 的 `<<` 合并时，新增同名顶层映射会遮掉继承的整个列表。现在按 YAML 优先级查找映射，显式键优先。写回前重新解析编码结果并核对 profile 数量，通过后才原子替换。见 [files.go:68](../../internal/setup/files.go#L68) 和 [files.go:102](../../internal/setup/files.go#L102)。`TestSaveProfilePreservesProfilesInheritedByYAMLMerge` 验证保存后旧配置和新增项均可读取。

### 2. 探测异常会终止进程，取消后仍可能发出请求

一个适配器在就绪检查中发生 panic 会影响所有 profile。现在限制并发工作数，按 profile 捕获异常并返回 `internal_error`，其余 profile 继续执行。就绪检查和后续读取前都检查取消状态。华为云 SDK 的公共传输层也绑定调用方上下文，避免在已取消后继续等待响应。见 [probe.go:129](../../internal/probe/probe.go#L129)、[probe.go:161](../../internal/probe/probe.go#L161) 和 [huawei_sources.go:354](../../internal/providers/huawei/huawei_sources.go#L354)。回归覆盖独立探测异常、已取消的请求和阻塞中的 SDK 读取。

### 3. 清单漏读、误分类或忽略地域

- 华为云 RMS 在账号模式下把账号 ID 与资源的项目 ID 比较，模拟返回两项时查询成功却得到零行。修复后用凭证域匹配账号，用资源项目匹配项目。通配地域不再被 SDK 的接入地域限制为 `cn-north-4`。见 [huawei.go:223](../../internal/providers/huawei/huawei.go#L223)、[huawei.go:244](../../internal/providers/huawei/huawei.go#L244) 和 [华为云 RMS 接口](https://support.huaweicloud.com/api-rms/rms_04_0104.html)。
- 阿里云、华为云、腾讯云和 Azure 的部分原生清单只处理旧参数，忽略顶层 `region`。现在把明确地域传给清单请求，旧参数冲突会报错。Azure IAM 仍为全局查询。见 [native_products.go:112](../../internal/providers/shared/native_products.go#L112)、[azure.go:218](../../internal/providers/azure/azure.go#L218)。测试检查模拟服务收到的实际查询条件。
- AWS 用宽泛的字符串匹配分类，部分 EC2 网络资源被计为实例，IAM 组被计为用户，部分真实资源类型在产品清单丢失。现在统一匹配 [Resource Explorer 资源标识](https://docs.aws.amazon.com/resource-explorer/latest/userguide/supported-resource-types.html) 和 CloudFormation 类型。AWS 组使用 `group`，AWS 和腾讯云 NAT 网关使用 `nat_gateway`。明确列出 AWS 网络接口、Azure 容器等可用类型。未识别的 AWS 类型归入 `other/resource`，仍受已有服务过滤器约束。见 [aws_classification.go:8](../../internal/providers/shared/aws_classification.go#L8)、[aws.go:396](../../internal/providers/aws/aws.go#L396)、[common.go:304](../../internal/providers/shared/common.go#L304) 和 [provider.go:388](../../internal/provider/provider.go#L388)。
- Azure Resource Graph 无续页令牌但声明结果截断时，原先可能给出成功结果。现在识别布尔和字符串形式的截断标志，并且仅在首页用总数判断是否缺页，正常尾页不误报。依赖清单的管理组查询同步传播不完整状态。见 [azure.go:339](../../internal/providers/azure/azure.go#L339)、[azure_management_audit.go:57](../../internal/providers/azure/azure_management_audit.go#L57) 和 [Resource Graph 分页说明](https://learn.microsoft.com/en-us/azure/governance/resource-graph/concepts/work-with-data)。

回归包括 `TestHuaweiInventorySeparatesAccountsAndProjects`、`TestNativeInventoryPassesRegionToGlobalSearch`、`TestAWSResourceExplorerProductClassification`、`TestTencentIndexedNetworkKindsMatchDirectInventory` 和 `TestInventoryKindsIncludeProviderSpecificResources`。

### 4. 指标缺失可能被当成零值或完整结果

- 有些 API 在 HTTP 成功响应中返回单项错误。现在识别 [CloudWatch 的分项状态](https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_MetricDataResult.html)、[Azure Monitor 的错误码](https://learn.microsoft.com/en-us/rest/api/monitor/metrics/list?view=rest-monitor-2023-10-01) 和 [GCP 的执行错误](https://docs.cloud.google.com/monitoring/api/ref_v3/rest/v3/ListTimeSeriesResponse)。CloudWatch 有续页的 `PartialData` 可继续读取，无法补齐时明确报告不完整。错误页既没有有效数据也没有续页时，返回失败。见 [aws_sources.go:94](../../internal/providers/aws/aws_sources.go#L94)、[azure_sources.go:146](../../internal/providers/azure/azure_sources.go#L146)、[gcp_sources.go:104](../../internal/providers/gcp/gcp_sources.go#L104) 和 [common.go:128](../../internal/providers/shared/common.go#L128)。
- GCP 与阿里云在解码过程中可能把 `9007199254740993` 舍入为 `9007199254740992`。现在保留整数精度，拒绝无效时间和无效数值。腾讯云不再把空采样当成零，也会报告时间戳与数值数量不一致。[aws_sources.go:135](../../internal/providers/aws/aws_sources.go#L135) 也将 `DiskQueueDepth` 的单位修正为 `Count`。见 [gcp_sources.go:174](../../internal/providers/gcp/gcp_sources.go#L174)、[alibaba_sources.go:198](../../internal/providers/alibaba/alibaba_sources.go#L198)、[tencent_sources.go:115](../../internal/providers/tencent/tencent_sources.go#L115) 和 [RDS 指标定义](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-metrics.html)。
- 华为云、腾讯云和火山引擎的分窗读取可能因秒级游标或上游时间对齐而重复或遗漏采样。现在保留分数秒，以精确的左闭右开区间过滤每页，华为云默认步长修正为五分钟。见 [common.go:112](../../internal/providers/shared/common.go#L112)、[huawei_sources.go:75](../../internal/providers/huawei/huawei_sources.go#L75)、[tencent_sources.go:52](../../internal/providers/tencent/tencent_sources.go#L52) 和 [volcengine_sources.go:55](../../internal/providers/volcengine/volcengine_sources.go#L55)。

回归覆盖 HTTP 200 内嵌错误、真实零值和空采样、跨窗口时间点、大整数及非法值。代表用例为 `TestCloudWatchPagingAndPerMetricFailures`、`TestMonitoringPreservesLargeIntegersAndSurfacesIncompleteResults` 和 `TestTencentMetricPagesPreserveSubsecondBoundsAndMissingValues`。

### 5. 账单漏页或无效字段会改变汇总

- 阿里云总数 302、尾页应有两条却只有一条时，旧逻辑接受了残缺响应。腾讯云也有同类问题。现在按当前响应总数校验页内数量，允许账单总数随时间变化。华为云和火山引擎按实际返回的分组数推进偏移，未到末尾却收到空页会报错。见 [alibaba_daily_costs.go:108](../../internal/providers/alibaba/alibaba_daily_costs.go#L108)、[tencent_sources.go:281](../../internal/providers/tencent/tencent_sources.go#L281)、[common.go:167](../../internal/providers/shared/common.go#L167) 和 [volcengine_sources.go:153](../../internal/providers/volcengine/volcengine_sources.go#L153)。
- GCP 的 BigQuery 续页校验作业标识、重复令牌、累计已读行数和上游报告的总数，保留合法的页大小调整。见 [gcp_sources.go:332](../../internal/providers/gcp/gcp_sources.go#L332) 和 [BigQuery 查询结果契约](https://docs.cloud.google.com/bigquery/docs/reference/rest/v2/jobs/getQueryResults)。
- AWS 缺少金额、Azure 缺少币种、无效日历日期等都可能静默跳过或产生错误分组。七个云的账单行统一校验日期、有效数值及非空币种。Azure 的 HTTP 204 仍按正常空结果处理。见 [common.go:139](../../internal/providers/shared/common.go#L139)、[aws_sources.go:200](../../internal/providers/aws/aws_sources.go#L200)、[azure_sources.go:220](../../internal/providers/azure/azure_sources.go#L220) 和 [Azure 成本查询契约](https://learn.microsoft.com/en-us/rest/api/cost-management/query/usage?view=rest-cost-management-2025-03-01)。

回归包括 `TestAlibabaDailyCostsBoundaries`、`TestTencentCostsAllowChangingTotals`、`TestGCPCostCursorBindsQueryAndAllowsPageSizeChanges`、`TestHuaweiDailyCostDates` 和 `TestAWSCostGroupsRequireBillingDateAndAmount`。

### 6. 并发读取重复使用预算，续页异常丢掉已完成的结果

- 两个目标并行时，旧实现对上限 5 实际请求了 6 条。备份历史读取设置上限 4 也读了 6 条。现在发请求前预留扫描额度，返回后结算并释放余量，备份批次也按可用额度收缩。Azure 按资源查询指标会先查清单，只有一次请求额度时不再执行需要两次调用的路径。见 [target_read.go:149](../../internal/engine/target_read.go#L149)、[database_backups.go:52](../../internal/engine/database_backups.go#L52)、[budget.go:120](../../internal/engine/budget.go#L120) 和 [azure_sources.go:44](../../internal/providers/azure/azure_sources.go#L44)。
- 上游若强制最小页长，实际响应仍可能超过所请求的行数。此时引擎先尝试补扣剩余额度，额度不足的部分不计入完整汇总，并报告截断。不能把本地额度解释为对云端实际返回条数或费用的硬保证。
- 第二页发生 panic 时旧实现丢失首页小计。现在按单次读取隔离异常，保留完成页、失败尝试的计数和审计信息。在请求取消后将 SDK 包装的错误还原为上下文错误。目标页、备份、原生读取及状态补充都经此处理。见 [engine.go:541](../../internal/engine/engine.go#L541)、[engine.go:574](../../internal/engine/engine.go#L574) 和 [resource_posture.go:111](../../internal/engine/resource_posture.go#L111)。

`TestConcurrentTargetsDoNotSpendTheSameScanRemainder` 和 `TestConcurrentBackupReadsReserveScanBudgetBeforeCallingProvider` 检查模拟提供方实际收到的额度。`TestProviderPanicOnContinuationKeepsCompletedPages` 和 `TestCancellationDuringSDKCallPreservesRequestCountAndCause` 检查部分结果与失败原因。

## 中等影响

### 7. 超大结果会挤掉可用游标并产生不可用续页

原有容量估算漏算嵌套的映射切片。单次续页超过缓存容量时可能先驱逐其他查询，再给客户端一个不能使用的游标。现在先判断该结果能否独立存入缓存，超额返回 `query_budget_exceeded`，不返回假成功首屏。分页切片与被舍弃的行分离，空白游标的输入判断也保持一致。见 [cursor.go:57](../../internal/engine/cursor.go#L57)、[cursor.go:159](../../internal/engine/cursor.go#L159)、[engine.go:158](../../internal/engine/engine.go#L158) 和 [operations.go:92](../../internal/cloudops/operations.go#L92)。

`TestOversizedContinuationDoesNotEvictUsableCursor` 保护已有游标。`TestCloudQueryCursorReturnsRemainingRowsOnce` 检查 MCP 续页只消费一次。字节预算仍是近似估算，不代表进程实际内存上限。

### 8. DSL 拆错字段、接受无效列，数值分组不稳定

- 标签键带空格、逗号、括号、右方括号或转义引号时，分组、排序和实际取值可能解释不同。现在按引号和嵌套层级拆分，取值时统一解码键名。见 [parser.go:116](../../internal/dsl/parser.go#L116)、[parser.go:261](../../internal/dsl/parser.go#L261)、[parser.go:328](../../internal/dsl/parser.go#L328) 和 [eval.go:86](../../internal/dsl/eval.go#L86)。
- 先聚合再取未生成的列、将聚合结果作为原始输入、访问标量子字段，以及同时选择 `*` 和具体地域，过去可能导致空列、无效排序或重叠目标。现在在执行前返回 `invalid_query`。例如 `resources | summarize count() by region | fields id` 应改为选择 `region` 和 `count`。见 [validate.go:39](../../internal/dsl/validate.go#L39)、[validate.go:111](../../internal/dsl/validate.go#L111) 和 [validate.go:162](../../internal/dsl/validate.go#L162)。
- 数值相同但使用不同整型宽度的分组键会被拆成多个组。单精度的 0.1 与 0.2 相加曾返回 0.30000000149011612。修复后统一数值分组，按原始数值精度转换十进制，字符串标识仍保留前导零。见 [rows.go:41](../../internal/engine/rows.go#L41) 和 [rows.go:83](../../internal/engine/rows.go#L83)。

代表用例为 `TestQuotedTagKeysInSortAndSummarize`、`TestPropertyEscapedStringPipelineRoundTrip`、`TestSummarizeRequiresAvailableInputAndResultFields`、`TestNumericGroupKeysAcrossProviderRepresentations` 和 `TestQueryDecimalAggregates`。

## 验证结果

所有 Go 构建、测试和程序运行均在本地 OrbStack Ubuntu ARM64 中完成，使用 Go 1.26.0。核对了构建快照与工作区的 448 个 Go 源文件及 `go.mod`、`go.sum` 的 SHA-256，内容一致。

| 检查 | 实际结果 |
| --- | --- |
| 修复前基线 | 原有常规测试和竞态检测均通过。上面的针对性用例在修复前捕获了旧测试漏掉的问题 |
| `go test -count=1 -p=2 ./...` | 20 个包通过，472 个顶层测试、650 个子测试通过 |
| `go test -count=1 -p=2 -race -shuffle=on ./...` | 通过，测试清单与普通运行一致，未报告数据竞争 |
| 重复并发检查 | 引擎和探测模块随机顺序竞态测试 10 轮通过。引擎、探测、providerkit、MCP、setup 在 `-race -cpu=1,4 -shuffle=on -count=3` 下通过 |
| 构建选项 | 只启用 AWS、禁用 AWS、禁用全部云三种组合的适配器注册测试、CLI 构建和空配置校验均通过 |
| 静态检查 | `go vet -p=2 ./...`、本次 Go 文件的 `gofmt -l` 和 `git diff --check` 通过 |
| Windows AMD64、ARM64 | 交叉编译并核对二进制目标平台，未在 Windows 运行 |
| Linux ARM64、AMD64 | 两个二进制分别通过 25 项离线冒烟，覆盖 CLI、stdio MCP、HTTP、配置写回和模拟云请求。ARM64 原生运行，AMD64 通过 OrbStack 兼容层运行 |
| 文档 | 用实际 `explain` 检查 README、安装指南和 DSL 等文档中的 26 条查询。默认示例配置全部解析成功，4 条审计或数据库查询提示配置范围不足。临时启用对应服务后 26 条均无能力错误。保留示例配置原有的服务范围 |

两个 Linux 二进制还分别通过独立的回环验证。模拟服务提供两页数据，确认 AWS 资源分类和 `schema` 一致。第二页改为 HTTP 400 时，CLI 保留首页两行的小计，`status=partial`、`stats.input_truncated=true`、`stats.requests=2`，退出码为 1。MCP 的文本与结构化结果一致，修改续页大小会被拒绝，原游标仍可消费一次，之后重复使用会被拒绝，续页不会重新读取上游。

首轮验证时，`internal/buildinfo`、`internal/cloudops`、`scripts/release`、`scripts/smoke` 没有独立测试文件，未计入 20 个通过的包。CLI 和 MCP 回环验证覆盖了部分跨包行为。

### ARM64 启动超时与后续复验

首轮 ARM64 二进制第一次执行离线冒烟时，使用 `client-config` 生成的命令启动 MCP 触发了当时的 20 秒单次响应超时。该检查由 [setup.go:63](../../scripts/smoke/setup.go#L63) 发起。首轮记录没有标明超时的具体请求。

同一二进制保持原超时设置，再完整执行三轮，每轮 25 项均通过。在临时目录用离线 `init` 和 `configure` 写入两个 GCP profile，通过生成的配置独立启动 50 个新进程。每次依次校验初始化、工具列表、帮助、Schema 和 profile，250 次响应全部通过。初始化耗时中位数 53.7 毫秒，最大 257.4 毫秒，其余各项最大 58.2 毫秒。另在临时副本中调用仓库原有的 `setupSmoke`，连续执行 20 轮完整的初始化、写回、客户端启动与 Codex 配置合并流程，均通过。

后续在受限的 ARM64 容器中复现了等待 `initialize` 超时，捕获到进程仍在初始化。已减少启动分配并分开处理冷启动和后续请求的时限。首次故障没有堆栈，无法逐次确认与复现样本完全同因。详见 [ARM64 MCP 冷启动复验](arm64-mcp-startup-20261212.md)。

## 使用与验证边界

- 现有查询如果同时选择通配和具体地域，或在聚合后引用原始明细列，需要按 [DSL 规则](../dsl.md) 调整。按资源类型做报表时，请核对 [资源映射](../providers.md) 中修正的分类。
- 本轮沿主要执行路径和共用模块检查，未逐一穷举所有云产品、SDK 版本、可选字段与查询组合。测试使用本地数据和模拟服务。真实云端的索引完整性、权限配置、限流、账单更新及持续高负载下的表现仍需实测。
- 验证用二进制只在 OrbStack 临时目录生成，未发布、部署或修改用户的实际云配置。
