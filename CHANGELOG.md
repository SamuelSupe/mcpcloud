# CloudInquire Changelog

## [v0.6.2](docs/releases/v0.6.2.md) — 2026-12-12

- 降低 MCP 冷启动时的内存分配，避免重复解析工具输出 Schema。发布冒烟为进程启动和后续请求分别计时，记录各启动方式的耗时，并在超时时标出具体请求。详见 [ARM64 启动复验](docs/validation/arm64-mcp-startup-20261212.md)。
- 修复并发查询和备份历史争用扫描额度、提供方异常丢失已读页、超大续页挤掉已有游标的问题。取消请求时保留已用请求数和取消原因。
- 修复多云指标分页丢点、缺值误算为零和大整数舍入。识别账单漏页、无效日期、缺少币种和 Azure Resource Graph 截断，避免把不完整的汇总报告为成功。
- 修复 AWS 和腾讯云的资源分类、华为云 RMS 的账号与项目匹配，以及多云原生清单忽略顶层地域的问题。同步更正资源类型目录。
- 修复 DSL 引号键解析和数值分组。聚合查询会拒绝引用未生成的列，地域通配符不能与具体地域混用。
- 保留 YAML 合并继承的已有 profile。隔离单个 profile 的探测异常，停止已取消的探测，统一华为云 SDK 请求的取消处理。

## [v0.6.1](docs/releases/v0.6.1.md) — 2026-12-10

- 修复查询预算耗尽时仍可能把部分费用或指标汇总报告为成功的问题。新增 `stats.input_truncated` 和 `stats.limit_truncated`，分别标记输入缺失和输出限行。
- AWS 区域直读核验凭证所属账号，并在适用的 EC2、RDS、EKS 等接口校验资源所有者或 ARN 的账号与区域。
- 四个平台发行包加入 CloudInquire 标志与品牌素材说明，更新安装、权限和查询文档。

## [v0.6.0](docs/releases/v0.6.0.md) — 2026-12-10

- MCPCloud 更名为 CloudInquire。更新 CLI、MCP 服务标识、默认配置目录、Go 模块路径、GitHub 仓库和发行包。
- 现有 YAML、DSL、MCP 工具和机器可读响应可继续使用。程序路径、默认配置和 HTTP 令牌变量的迁移步骤见[安装指南](docs/install.zh-CN.md#upgrade-from-mcpcloud)。

## [v0.5.0](docs/releases/v0.5.0.md) — 2026-12-09

- **模块化与按云裁剪构建**：将 `internal/providers` 拆分为七云独立子包、`internal/providers/shared` 与 `internal/providerkit`，新增 `no_aws`、`no_gcp`、`no_azure`、`no_alibaba`、`no_huawei`、`no_tencent`、`no_volcengine` 可选 build tags（默认全开）。
- **核心性能与并发稳定性**：预编译 DSL 字段路径并改为线性 `strings.Builder` 格式化，限制表达式总节点数（防扁平 `or` 树 O(N²) 内存放大）；新增 O(1) 原生路由、有界单飞/CLOCK 缓存 `KeyedCache.GetOrLoadContext`（避免取消污染与并发槽位挂死）、流式堆排序 Top-K 与引擎熔断/panic 恢复边界；修复多指标选择器预算耗尽时静默丢数未标记 `truncated` 的问题。
- **传输与注入安全加固（P0/P1）**：阿里云 CMS/BSS/ECS/RDS/ACK/PolarDB/Redis 等 8 个操作强制 HTTPS，并为阿里云与腾讯云全部 SDK 客户端启用防 3xx 重定向 Transport 防止 STS Token 泄漏；修复华为云 CCE/ELB/ECS、阿里云 ACK ROA、Azure ARM 与 GCP 后端健康 URL 路径注入/穿越与跨项目越权；在 `config.Validate()` 中提前校验 GCP `billing_table`、`asset_scope` 等选项，拒绝 `.`/`..` 与 SQL 注入载荷；补齐七云多项原生取证操作的调用前 `profile.Services` 白名单拦截。
- **CSPM 正确性与 CLI 严格校验**：修复华为云 OBS `RestrictPublicBuckets` 掩盖公开/未知 ACL 漏报及 `publicAccessBlock` 404 默认桶处理；修复腾讯云安全组非空 `ServiceTemplate: {}` 跳过端口解析及 `ALL` 空端口丢规则问题；修复华为云未展开地址组误标 `any_source_address: false`、火山引擎前缀列表与 `all` 空端口/TOS 默认加密 404/桶所有者归属校验、共享 `StorageSourceIPs` 遗漏 `tos:SourceIp` 及大小写、AWS 回程路由 IPv6 CIDR 比对，以及 GCP 后端健康/Azure 节点池请求预算绕过与 GCP 目录遍历深度上限；`validate-config`/`serve`/`probe-profile` 拒绝多余位置参数与显式空 `--config ""`。

## [v0.4.1](docs/releases/v0.4.1.md) — 2026-12-04

- 修复阿里云使用 `default` 凭证来源时初始化 Resource Center 客户端触发的 panic。账号范围发现可使用 SDK 默认凭证链中的会话凭证。缺少凭证时返回错误并提示手动填写范围。

## [v0.4.0](docs/releases/v0.4.0.md) — 2026-12-04

- 修复 DSL 大整数筛选与排序、数值分组和费用聚合的精度问题。排序复用首个排序字段的值，CLI 与 MCP 保留相同的 JSON 数值。
- 修复 `explain` 展示多个 `where` 阶段时的布尔运算优先级。

- 修复 GCP 同号项目、文件夹和组织的作用域匹配，并按云限制 DSL 可见的原生字段。带过滤条件的查询达到行数上限后可提前结束翻页与详情读取，扫描统计包含被作用域过滤的库存行。
- 带 Provider 过滤的 `profiles` 仅检查所选云的配置就绪状态。

- 修正区域过滤与分页上限、并发目标的结果顺序、带点标签键和分组计数。全部目标读取失败时返回 `failed`，完整读取最后一页且恰好用尽预算时正确报告覆盖情况。
- 可由库存条件排除的资源会跳过姿态或备份详情请求。修正 MCP 的默认页大小、批量读取的重试退避，以及 CLI 遇到无法编码的云结果时的 JSON 错误输出。
- AWS、GCP、Azure 和华为云的虚机详情增加对返回身份或归属的校验。GCP 文件夹和组织作用域的详情读取会为层级验证预留请求预算。

- AWS 已有网络路径分析可按引用复核当前回程路由、ELBv2 状态和分页监听器。IAM 主体权限模拟支持来源 IP、传输协议和请求时间。
- GCS 对象读取支持复核公开访问阻断、对象 ACL、桶和托管文件夹 IAM，并可选读取项目及已授权上级的 IAM Deny，支持按桶的有效标签求值 Deny 条件，并可复核上级角色是否授予对象读取。OBS 和 COS 支持按对象、来源 IP 和协议复核桶策略与 ACL。
- GCP 可按指定资源分页列出可测试的权限。Azure 可检查上级管理组诊断设置、定位已知工作区事件，并观测订阅诊断设置指向的默认或具名 Event Hub 入站消息，华为 CTS 可复核 LTS 日志流的关键词命中，腾讯 CloudAudit 可按日观测 CLS 记录数和 CKafka 主题生产消息数。
- Azure 新增资源提供程序操作目录、指定资源继承的角色与拒绝分配，以及 PostgreSQL 按数据库和角色 OID 的客户端会话采样。
- 火山引擎 EBS 直接读取云盘和快照的加密字段，按账号、地域和密钥环核实密钥归属。VKE 区分缺失与显式为空的公网端点 IPv4 来源列表。
- 阿里云 Resource Center 库存请求显式使用 HTTPS。
- 华为 RDS 通过实例参数历史和 HBA 修改历史核对配置是否已应用，并保留历史缺失或权限不足时的配置证据。
- Kubernetes 控制面新增 ACK 端点监听器与来源规则、CCE 当前控制面安全组规则，以及 ACK、CCE、TKE 的 Secrets 密钥归属复核。AKS 集群 DSL 汇总审计诊断设置，GKE 提供 Admin Activity 开关和按项目复核 Kubernetes Data Access 配置的入口。

- 新增 GCP 指定资源的 IAM 权限复核、华为云 IAM V5 策略版本和服务权限目录，以及腾讯 CAM 和火山引擎 IAM 角色绑定与策略语句读取。
- 新增 Azure Blob、华为 OBS 和腾讯 COS 的审计归档元数据观测、华为 PostgreSQL HBA 配置求值、Azure PostgreSQL 登录方式开关、ACK API Server 审计配置及火山引擎 CloudControl 加密字段定义查询。
- 增补指定来源的 S3 桶策略和 Azure PostgreSQL 配置求值、Azure 访问权限分页和 Activity Log 观测、EKS／GKE 控制面加密归属、AWS 既有分析的正反向资源以及火山引擎 CloudControl 云盘和快照加密取证。

- 按指定公网 IPv4 复核 Azure Blob 匿名读取和 Cloud SQL 直连明文配置，缺少必要证据时保留未知。
- 新增阿里云 RAM 角色策略绑定与版本语句读取，以及 AWS 成员账号可见的组织 CloudTrail 配置。

- 新增七云 `audit_posture` 批量查询，分别报告审计配置、可用的投递状态及继承证据。
- 增补 Azure Blob 公网端点与 Data Lake 路径 ACL、华为云 OBS 对象及继承 ACL、腾讯云 COS 父目录 ACL，以及火山引擎 TOS 匿名读取策略求值。
- 增补三云块存储密钥归属、AKS 控制面审计和密钥配置，以及 VKE 公网来源范围和审计目的地。
- 新增阿里云 PostgreSQL 按来源求值的 HBA 规则、华为云 RDS TLS 参数、AWS IAM 策略模拟、GCP 预定义角色和项目权限复核，以及 AWS 和 GCP 既有可达性分析结果读取。
- 增补 CSPM 取证，覆盖 AWS RDS 集群 TLS 和子网 ACL、阿里云 PostgreSQL 运行中 HBA、OSS／COS／TOS 单对象 ACL、GCP 审计继承与自定义角色、华为云 EVS 标准快照与 CCE 加密模式、腾讯云 TKE 端点来源 ACL。
- 扩充资源和 IAM 批量取证，新增四云磁盘与快照详情、AWS 网卡与子网路由关联、AWS RDS TLS 参数组状态，以及 AWS 和 Azure IAM 详情。
- 新增 AWS S3 和 GCP 单对象 ACL 复核，以及 GCP 父层直接审计配置读取。Schema 增加原生字段、权限和证据状态说明。
- 阿里云 ACK 使用 `private_dns_zone_enabled` 报告 PrivateZone，并提供 Ingress 负载均衡关联。

- `query` 和 `native-read` 返回版本化 JSON。参数、配置和执行错误携带错误码、可重试标记、已知范围和请求 ID，查询部分结果保留已有行与目标级错误。
- 新增七云 `network_rules` DSL 和服务原生复核。阿里云、腾讯云和火山引擎逐组采集时会保留已取证的规则，并报告受影响的安全组 ID、部分状态与覆盖情况。
- 新增 Azure Blob Storage 和 GCP Cloud Storage 的 `storage_access` DSL 与原生复核，分别报告 ACL、IAM 公开授权和适用的上级阻断。
- `storage_access` 支持 AWS S3 通用桶和区域访问点，提供桶 ACL、策略公开状态、账户与资源级公开访问阻断和原生复核。
- `storage_access` 支持阿里云 OSS 桶 ACL、策略公开状态和账户级与桶级公开访问阻断，并提供单桶原生复核。
- 阿里云 OSS 单对象复核支持按来源 IP、传输协议及 VPC 合并桶策略、继承 ACL 和公开访问阻断，并区分明确拒绝、配置允许与证据不足。
- 火山引擎 TOS 单对象复核支持合并桶策略和对象 ACL。按请求提供公网条件可判定 `NetPlane` 策略，公开访问阻断状态保留为未采集。
- `storage_access` 与原生复核扩展到华为云 OBS、腾讯云 COS 和火山引擎 TOS。COS、TOS 输出分语句的策略证据，OBS 输出桶级公开访问阻断。
- `database_posture` 通过产品 API 读取 AWS RDS、GCP Cloud SQL、Azure PostgreSQL Flexible Server 和华为云 RDS。按云提供公网、TLS、静态加密和备份配置，并报告字段级采集状态。
- `database_posture | include backups` 可查询 AWS Backup 恢复点、Cloud SQL 标准备份、Azure PostgreSQL Flexible Server 和华为云 RDS 最近一次成功备份的完成时间。Cloud SQL 增强备份单独输出计划的一致性时间。分页中断时保留实例行并报告证据缺口。
- `resources | include posture` 扩展集群、虚机、AWS、Azure、GCP 磁盘与快照以及托管数据库配置。字段、权限和原生操作通过 `schema` 发现。
- 新增七云原生审计配置，以及 AWS IAM 凭证报告和信任关系、Azure 角色分配与权限定义、管控数据库安全配置和 GCP 区域防火墙策略读取。
- AWS Resource Explorer 达到上游 1,000 条上限时，保留已读取的行并标记受影响范围。修正 GCP Cloud SQL TLS 模式和 Azure AKS 私有集群公共 FQDN 的判定。

## [v0.3.0](docs/releases/v0.3.0.md)

- CLI 和 MCP 共用的 DSL 查询只解析一次目标。上游分页游标循环时报告 `invalid_provider_response`，保留先前读取的结果并将受影响目标标为失败。
- 独立 CLI 对显式指定的缺失配置返回错误。带 UTF-8 BOM 的 DSL 和 JSON 文件可直接读取，等待标准输入时可用 Ctrl+C 退出，原生读取会先校验必填参数和分页参数。
- 新增独立 CLI 查询与发现命令，复用七云只读接口、作用域和执行限额。DSL 查询一次输出完整的有界结果，原生列表按操作游标续页。
- 新增面向 Agent 的离线英文帮助，含命令用法、四类 DSL 示例、原生续页和脚本错误处理。

## [v0.2.0](docs/releases/v0.2.0.md) — 2026-10-29

- 新增 `init` 两步向导：复用已有凭证引用，发现范围候选，明确选择作用域、区域和功能，预览后新增 profile 并保留已有设置。
- 新增 `doctor` 文本/JSON 诊断：区分本地凭证条件、库存读取、作用域证据及尚未验证的可选权限；支持离线检查和明确的退出状态。
- 新增 Agent 非交互 `configure` JSON 接口：默认离线预览，可选只读发现；保存绑定请求、目标路径和旧配置内容，复用向导校验、原子保存及 doctor，拒绝过期计划与同名覆盖。
- 新增 `client-config`：生成绝对路径的通用 `mcpServers` JSON，或通过 `--client codex` 生成原生 TOML；`--install` 自动合并 Codex 配置，保留已有 MCP、注释、禁用状态和工具策略，同名匹配可重复执行，冲突不覆盖。
- 配置只保存身份引用；Codex 只转发环境变量名，不复制凭证值。配置保存、本地注册、云端诊断与运行中的 MCP 连接分别报告；新增配置仍需重连生效。
- 增加七云向导、发现、诊断、预览/保存、并发保护和 Codex 接入回归测试；四平台发布 smoke 验证真实程序的初始化、Agent 配置、原生 TOML 合并及 MCP 启动。程序包补充初始化、Agent、配置、工具及 provider 文档和 JSON 请求示例，发布包与独立安装说明的文档链接可直接使用。

## [v0.1.4](docs/releases/v0.1.4.md) — 2026-10-29

- 修复华为 CES 指标发现的末页判断：以 marker 决定续页，不再将全部结果的 Total 与本页 Count 比较。
- 修复 GCP folder/organization-only profile 的固定详情读取：先验证项目真实祖先，再读取详情并写入验证后的作用域字段；需要 `resourcemanager.projects.get`。
- AWS IAM 查询下推 `service:iam`，避免扫描无关资源耗尽预算。
- 阿里云每日账单及腾讯云默认费用分页允许 Total 增减，保留固定上游页大小；动态账单仍不保证快照一致性。
- GCP BigQuery 费用游标绑定查询上下文，拒绝跨查询或旧格式游标；同一查询仍允许调整结果页大小。
- `/readyz` 共享探测脱离首个请求的取消信号，保留独立超时，避免客户端断开污染一分钟缓存。

## [v0.1.3](docs/releases/v0.1.3.md) — 2026-10-29

- 修复 `/readyz` 探测函数报错后重复探测的问题：成功或失败均缓存一分钟，过期后首次请求再刷新。
- 增加失败缓存与过期恢复的回归测试，同步更新安装、配置及发布文档。

## [v0.1.2](docs/releases/v0.1.2.md) — 2026-10-29

- 修复跨云分页、AWS 区域端点、profile 作用域与全局资源处理、费用时间边界、华为 CES / DCS 分页及 OBS 临时凭证。
- 为 `/readyz` 增加认证和 Host / Origin 检查，并限制过滤错误的返回数量。

## [v0.1.1](docs/releases/v0.1.1.md) — 2026-10-20

- 新增 Windows ARM64 程序包及 Windows / Linux 四种平台的原生虚拟机验证。

## [v0.1.0](docs/releases/v0.1.0.md) — 2026-10-20

- 首次提供 Windows amd64、Linux amd64 / arm64 程序包、安装文档、版本信息与发布验证工具。
