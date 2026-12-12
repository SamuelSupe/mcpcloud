# CloudInquire 安装与使用说明

CloudInquire 是多云只读查询工具，可通过统一查询语言查看七家云平台的资源、配置、权限、指标和成本。可以直接在终端运行，也可以接入 MCP 客户端。云凭证在运行 CloudInquire 的主机上配置，不随程序包分发。

## 1. 选择程序包

| 系统 / 架构 | 程序包 | 适用设备 |
| --- | --- | --- |
| Windows amd64 | `cloudinquire_v0.6.2_windows_amd64.zip` | Intel / AMD 64 位 Windows |
| Windows arm64 | `cloudinquire_v0.6.2_windows_arm64.zip` | 高通 Snapdragon 等 ARM64 Windows 设备 |
| Linux amd64 | `cloudinquire_v0.6.2_linux_amd64.tar.gz` | x86_64 Linux 服务器 |
| Linux arm64 | `cloudinquire_v0.6.2_linux_arm64.tar.gz` | aarch64 Linux 服务器 |

Windows 的“设置 → 系统 → 系统信息 → 系统类型”可查看 x64 或 ARM64。amd64 同时适用于 Intel 和 AMD；ARM64 设备使用 arm64 包。下方 Windows 示例按 amd64 展示，ARM64 用户将文件名及解压目录中的 amd64 替换为 arm64。Linux 可用 `uname -m` 查看架构。程序包是可执行文件，无需安装 Go。Linux 程序以 `CGO_ENABLED=0` 构建，但访问云 API 仍需系统 CA 证书、正确时间和网络连接。Windows 请使用仍受支持的 64 位系统。

本次不提供 Docker 镜像、32 位或 macOS 包。架构依据及后续镜像计划见 [平台说明](https://github.com/SamuelSupe/cloudinquire/blob/v0.6.2/docs/release-platforms.md)。

## 2. 下载、校验、解压

从 [v0.6.2 GitHub Release](https://github.com/SamuelSupe/cloudinquire/releases/tag/v0.6.2) 下载对应架构的压缩包和 `SHA256SUMS`。同一发布页也提供独立的 `INSTALL.zh-CN.md`。

Windows PowerShell：

```powershell
Get-FileHash .\cloudinquire_v0.6.2_windows_amd64.zip -Algorithm SHA256
# 将 Hash 与 SHA256SUMS 中同名文件逐字比较，匹配后再解压。
Expand-Archive .\cloudinquire_v0.6.2_windows_amd64.zip -DestinationPath .
Set-Location .\cloudinquire_v0.6.2_windows_amd64
.\cloudinquire.exe version --json
```

Linux（将 amd64 替换为实际下载的架构）：

```sh
grep '  cloudinquire_v0.6.2_linux_amd64.tar.gz$' SHA256SUMS | sha256sum -c -
tar -xzf cloudinquire_v0.6.2_linux_amd64.tar.gz
cd cloudinquire_v0.6.2_linux_amd64
./cloudinquire version --json
```

校验不匹配时重新下载。可将 `version --json` 返回的 `commit` 与发布页 `release-manifest.json` 中的提交对照。升级前保留旧程序包与配置，回退时恢复原程序和配置。本程序没有需要迁移的业务数据库。

### 升级到 v0.6.2

1. 现有 CloudInquire 配置可继续使用。替换程序后重启 MCP 服务并让客户端重新连接。若解压到新目录，请同步更新客户端中的可执行文件路径。
2. 重新开始未完成的查询。旧游标不能跨进程复用，GCP 费用还会拒绝未绑定查询上下文的旧格式游标。
3. 检查已有查询。同一地域范围内不要混用 `*` 和具体地域。`summarize` 后的排序和投影只能引用分组键或聚合列。按资源类型统计的报表请核对[本版更新说明](https://github.com/SamuelSupe/cloudinquire/blob/v0.6.2/docs/releases/v0.6.2.md)。

<a id="upgrade-from-mcpcloud"></a>

### 从 MCPCloud 升级

1. 将脚本、服务和 MCP 客户端中的程序路径改为 `cloudinquire`（Windows 为 `cloudinquire.exe`）。
2. 用 `--config` 继续指定原 YAML，或将原默认路径 `~/.config/mcpcloud/config.yaml` 下的配置复制到 `~/.config/cloudinquire/config.yaml`。配置字段、云凭证引用、查询语法与响应格式沿用原有契约。
3. 为 MCP 客户端重新生成启动配置，或在已有条目中更新程序路径与 `--config` 参数。新建条目的默认名称为 `cloudinquire`。如果要保留客户端已有的条目名，可以手动更新该条目，或者生成带 `--name mcpcloud` 的配置作为参考。确认新条目可用后，可在客户端移除重复的旧条目。
4. 如果通过 HTTP 使用旧版隐式令牌变量 `MCPCLOUD_AUTH_TOKEN`，将服务和客户端都切换到 `CLOUDINQUIRE_AUTH_TOKEN`，或在 YAML 中显式设置 `server.auth_token_env: MCPCLOUD_AUTH_TOKEN` 继续沿用旧变量。已有显式设置可直接保留。

## 3. 先验证程序可启动

程序包中 `examples/config.empty.yaml` 没有云账号，仅用于验证程序和客户端连接：

```powershell
# Windows
.\cloudinquire.exe validate-config --config .\examples\config.empty.yaml
```

```sh
# Linux
./cloudinquire validate-config --config ./examples/config.empty.yaml
```

成功后会显示 `configuration valid: 0 enabled profile(s)`。空配置没有可查询的云资源；启动成功不代表云身份和权限有效。

## 4. 配置云账号和只读权限

发布包提供 `init` 两步向导与 `doctor` 诊断，详见 [初始化指南](https://github.com/SamuelSupe/cloudinquire/blob/v0.6.2/docs/setup.zh-CN.md)。解压后可直接运行：

```sh
./cloudinquire init --config ./config.yaml
./cloudinquire doctor --config ./config.yaml --json
```


如果选择手工配置，可将 `examples/config.example.yaml` 复制为 `config.yaml`。仅保留需要使用的 profile，填写自己的账号 / 项目 / 订阅以及地域、服务范围；示例中的标识均为占位符。云身份使用独立的只读身份，不使用管理员账号运行日常查询。

| 云 | 凭证接入 | 基础查询条件 |
| --- | --- | --- |
| AWS | SDK 共享 profile、环境变量或工作负载身份 | Resource Explorer 视图读取，或单独启用产品直查；详情、CloudWatch 与费用另需对应读取权限。中国区使用匹配的中国区账号、地域。 |
| Azure | 工作负载身份，或 SDK 环境变量 `AZURE_TENANT_ID`、`AZURE_CLIENT_ID`、`AZURE_CLIENT_SECRET` | 订阅 / 资源组的必要读取权限；监控、对象元数据、AKS Node/Pod 查询按需增加对应最小权限。 |
| GCP | ADC / 工作负载身份，或 `GOOGLE_APPLICATION_CREDENTIALS` 指向外部凭证文件 | Cloud Asset 和目标服务读取；folder / organization-only profile 的详情读取另需 `resourcemanager.projects.get` 校验项目归属；费用需项目级 scope、已有 BigQuery 账单表、表读取及执行 SELECT 查询作业的权限。 |
| 阿里云 | `ALIBABA_CLOUD_ACCESS_KEY_ID`、`ALIBABA_CLOUD_ACCESS_KEY_SECRET`，临时身份另用安全令牌 | Resource Center 及已选产品的必要读取权限；OSS 深度操作需桶配置、统计读取权限。 |
| 腾讯云 | `TENCENTCLOUD_SECRET_ID`、`TENCENTCLOUD_SECRET_KEY`，临时身份另用 Token | 产品直查无需 Resource Center；费用必须选择与账号匹配的账单源和币种。 |
| 华为云 | `HUAWEICLOUD_SDK_AK`、`HUAWEICLOUD_SDK_SK`；临时 OBS 身份设置 `HUAWEICLOUD_SDK_SECURITY_TOKEN` | 明确 Project ID / Region；RMS、CES、产品详情和 BSS 费用按需授予读取权限，并配置账单站点。 |
| 火山引擎 | `VOLCENGINE_ACCESS_KEY_ID`、`VOLCENGINE_SECRET_ACCESS_KEY`，临时身份另用会话令牌 | 配置账号和地域范围，授予资源中心、监控、费用及所选固定详情的读取权限。 |

权限接口参考：[权限清单](https://github.com/SamuelSupe/cloudinquire/blob/v0.6.2/docs/permissions.md)。该清单包含基础接口说明；准确操作目录以运行版本的 `cloud_schema` 为准。云凭证保存在外部环境、凭证文件或云原生身份系统中，不放入程序包、客户端对话或 Git。

腾讯云使用已验证的八类资源直查时，在 profile 的 `options` 中设置：

```yaml
options:
  resource_mode: direct
  billing_source: intl_partner_customer  # 仅适用于国际渠道子客账单
  billing_currency: USD
```

普通账单使用默认 `billing_source: billing`，币种按账号配置；普通账单空返回不能解释为零费用。渠道汇总的币种为配置声明，付款归属需与结算记录核实。GCP 的 `billing_table` 必须替换为实际 `project.dataset.table`；本服务不创建账单导出。

配置完成后，先校验，再用原运行身份做有界探测（会调用云读取接口）：

```sh
./cloudinquire validate-config --config ./config.yaml
./cloudinquire probe-profile --config ./config.yaml --profile YOUR_PROFILE --timeout 30s
```

Windows 将 `./cloudinquire` 换为 `.\cloudinquire.exe`。`validate-config` 通过只表示配置可加载；`probe-profile` 验证有限的库存读取，不代表所有详情、监控和费用接口都已授权。

可执行本机命令的 Agent 可以用 `configure` 非交互配置账号。先预览、按具体授权保存，再诊断和重连；见 [Agent 操作说明](https://github.com/SamuelSupe/cloudinquire/blob/v0.6.2/docs/agent-setup.md)。这不会新增 MCP 配置工具；取得客户端接入授权后，可再执行 `client-config --client codex --install`。

## 5. 在终端直接查询

`help` 是随程序提供的英文帮助，离线也可查看。将示例中的 profile、地域和原生操作参数替换为实际值。Windows PowerShell 将 `./cloudinquire` 换成 `.\cloudinquire.exe`，也可以用 `--file PATH` 传入 DSL 以简化引号处理。

显式指定 `--config` 时，路径不能为空且文件必须存在；`validate-config`、`serve`、`probe-profile`、`doctor` 等命令会拒绝多余的位置参数，避免静默回退默认配置。DSL 和原生参数文件可使用带或不带 BOM 的 UTF-8，标准输入也支持这一格式。等待输入时可用 Ctrl+C 退出。

```sh
./cloudinquire help
./cloudinquire help dsl
./cloudinquire profiles --config ./config.yaml
./cloudinquire schema --config ./config.yaml --provider aws
./cloudinquire explain --config ./config.yaml 'resources | scope profile in ("aws-prod", "gcp-prod") | limit 20'
./cloudinquire query --config ./config.yaml --timeout 60s 'resources | scope profile in ("aws-prod", "gcp-prod") | fields provider, profile, id | limit 20'
./cloudinquire query --config ./config.yaml --file ./inventory.dsl
./cloudinquire query --config ./config.yaml --file - < ./inventory.dsl
```

### CLI 机器接口

v0.6.2 的 `query` 和 `native-read` 在 stdout 输出一个 JSON 对象，审计和诊断写入 stderr。响应包括 `schema_version: 1`、`command`、`request_id`、`status` 和 `scope`。帮助命令输出英文文本。

- `scope` 记录已知的 profile、provider、账号选择器、地域及原生操作。解析失败或尚未确定范围时，它可以是空对象。
- `status: "ok"` 退出 `0`，`partial` 和 `failed` 退出 `1`。非成功响应带 `error.code`、`error.message`、`error.retryable`。配置、参数和原生读取错误也遵循此约定。
- 执行过的 DSL 查询保留 `query_id`、`rows`、`coverage`、`stats` 及已有的目标级 `errors`。`request_id` 与 `query_id` 一致。查询摘要的 `error.retryable` 在至少一个目标可重试时为 `true`，可按目标级 `errors[].retryable` 决定复扫范围。
- 原生读取沿用其审计请求 ID。成功时保留 `rows`、`scanned`、`requests` 和已有的 `next_cursor`。在发起云调用前失败时，响应也会分配请求 ID。
- DSL 的 `stats.input_truncated=true` 表示所需输入未读全，已返回的汇总只能作为小计。`stats.limit_truncated=true` 表示 DSL 的 `limit` 限制了输出。两者可同时出现，取值为假时省略。`stats.truncated` 保留，表示任一原因成立。
- AWS Resource Explorer 达到上游查询上限时返回 `upstream_result_limit`。DSL 在 `coverage.incomplete` 与 `stats.truncated` 标记不完整，原生读取在 `incomplete` 标记并保留可用行和续页游标。

CloudInquire 提供七云 `network_rules`。用 `cloudinquire schema --source network_rules --kind network_rule` 查询字段和权限，使用 `cloudinquire help dsl` 查看英文示例。安全组读取失败时，可从 `errors[].resource_id` 定位受影响的组并按需复核。

七云均支持 `storage_access`。用 `cloudinquire schema --source storage_access` 查看各云的字段、权限和原生复核操作。脚本应结合 `attributes.evidence` 判断证据是否齐备，并检查 `coverage` 和 `errors`。缺失字段表示未知或不适用。 [存储权限查询示例](https://github.com/SamuelSupe/cloudinquire/blob/v0.6.2/docs/dsl.md#storage-access)

`database_posture` 支持 AWS RDS、GCP Cloud SQL、Azure PostgreSQL Flexible Server 和华为云 RDS。用 `cloudinquire schema --source database_posture` 查看字段和权限。筛选公开端点或允许明文连接的实例时，先检查 `attributes.evidence`，确认对应设置已采集。 [数据库查询示例](https://github.com/SamuelSupe/cloudinquire/blob/v0.6.2/docs/dsl.md#managed-database-posture)

在 `database_posture` 中加入 `include backups` 可读取 AWS Backup 恢复点、Cloud SQL 标准备份、Azure PostgreSQL Flexible Server 和华为云 RDS 最近一次成功备份的完成时间。Cloud SQL 增强备份另行输出计划报告的最近一致性时间。新增权限见 `backup_query_permissions`。 [备份取证示例](https://github.com/SamuelSupe/cloudinquire/blob/v0.6.2/docs/dsl.md#completed-database-backups)

用 `cloudinquire schema --source audit_posture` 查看七云审计读取的作用域、权限与取证字段。`cloudinquire help dsl` 提供可直接改用自身 profile 的英文查询示例。需要判断日志投递或上级继承时，检查每条记录的 `attributes.evidence`。 [审计查询示例](https://github.com/SamuelSupe/cloudinquire/blob/v0.6.2/docs/dsl.md#audit-posture)

在 `resources` 中加入 `include posture` 可读取已支持的集群控制面配置、虚机网络关联、七云支持的磁盘和快照配置与关联。使用 `cloudinquire schema --source resources --kind cluster` 查看端点来源规则、Secrets 密钥归属及其所需权限。 [资源取证示例](https://github.com/SamuelSupe/cloudinquire/blob/v0.6.2/docs/dsl.md#resource-posture)

例如，指定了不存在的配置文件时：

```json
{
  "schema_version": 1,
  "command": "native-read",
  "scope": {"profiles": ["aws-prod"], "operation": "aws.ec2.describe_instances"},
  "error": {"code": "config_not_found", "message": "configuration file does not exist", "retryable": false},
  "request_id": "61876e647640d0eda60b6cc4",
  "status": "failed"
}
```

优先读取状态和覆盖范围，再处理数据。下面的脚本保存结果，并在查询失败或仅部分成功时保留退出码与诊断。

上游分页游标循环时，查询返回 `invalid_provider_response` 并退出 `1`。触发循环的目标计入 `coverage.failed`，之前成功读取的行仍保留在结果中。

```sh
if ./cloudinquire query --config ./config.yaml --file ./inventory.dsl > result.json; then
  jq -e '.stats.truncated == false' result.json >/dev/null || exit 1
  jq -r '.rows[]? | [.provider, .id] | @tsv' result.json
else
  status=$?
  if [ -s result.json ]; then jq '{request_id, status, scope, error, coverage, errors, stats}' result.json >&2; fi
  exit "$status"
fi
```

原生操作以 `schema` 的 `operations` 为准，参数使用 JSON 对象。下面用腾讯云 CVM 的分页列表演示续页。只有上页返回 `next_cursor` 时才执行下一次，续页保持相同的 profile、操作、区域、参数和页大小。

```sh
./cloudinquire native-read --config ./config.yaml --profile tencent-prod --operation tencent.cvm.list_instances --region ap-singapore --page-size 50 > page.json
cursor=$(jq -r '.next_cursor // empty' page.json)
if [ -n "$cursor" ]; then
  ./cloudinquire native-read --config ./config.yaml --profile tencent-prod --operation tencent.cvm.list_instances --region ap-singapore --page-size 50 --cursor "$cursor"
fi
```

运行 `cloudinquire help native-read` 查看参数文件和详情操作示例，运行 `cloudinquire help errors` 查看部分失败和截断的处理方式。

<a id="connect-an-mcp-client"></a>

## 6. 接入 MCP 客户端

### 本机使用：stdio

可用 `./cloudinquire client-config --config ./config.yaml --output ./cloudinquire-client.json` 生成下述格式。它会填写当前可执行文件和配置文件的绝对路径，不写入凭证值，也不覆盖已有客户端文件。


客户端启动 CloudInquire，并通过标准输入输出连接。先用空配置确认连接，再切换为自己的 `config.yaml`。通用客户端配置示例：

```json
{
  "mcpServers": {
    "cloudinquire": {
      "command": "/absolute/path/cloudinquire",
      "args": ["serve", "--transport", "stdio", "--config", "/absolute/path/config.yaml"]
    }
  }
}
```

Windows 的 `command` 使用完整 exe 路径，JSON 中的反斜杠要写成 `\\`。不同客户端的配置文件入口不同，但程序、参数及凭证环境必须指向同一运行主机。

可直接生成 Codex 原生配置并自动合并已有设置：

```sh
./cloudinquire client-config --client codex --config ./config.yaml
./cloudinquire client-config --client codex --config ./config.yaml --install
```

安装目标默认是 `$CODEX_HOME/config.toml` 或 `~/.codex/config.toml`，可用 `--codex-config PATH` 指定其他文件。同名冲突会报错，已有设置、注释和其他 MCP 服务器保留。安装不依赖 Codex CLI，也不会自动重启当前会话；需在 Codex 中重新连接后验证。凭证只通过 `env_vars` 引用，补充变量使用 `--env-var NAME`。完整状态、冲突处理和项目配置限制见 [初始化说明](https://github.com/SamuelSupe/cloudinquire/blob/v0.6.2/docs/setup.zh-CN.md#codex-原生配置与自动接入)。

手工接入也可使用 Codex CLI（已有同名项时先核对；环境变量转发另按 Codex 设置配置）：

```sh
codex mcp add cloudinquire -- /absolute/path/cloudinquire serve --transport stdio --config /absolute/path/config.yaml
```

Windows PowerShell：

```powershell
codex mcp add cloudinquire -- 'C:\Tools\cloudinquire\cloudinquire.exe' serve --transport stdio --config 'C:\Tools\cloudinquire\config.yaml'
```

配置云凭证环境后重新启动客户端，使其继承环境。stdio 启动后等待输入是正常行为，不是卡死；程序日志输出到 stderr，不向 stdout 打印额外启动文本。

### 共享服务：HTTP

生成独立访问 Token，不要复用云密钥。以下示例将 Token 只保存在当前进程环境中，不打印值。

```powershell
# Windows PowerShell
$bytes = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()
$env:CLOUDINQUIRE_AUTH_TOKEN = [Convert]::ToBase64String($bytes)
.\cloudinquire.exe serve --transport http --config .\config.yaml
```

```sh
# Linux；需要 openssl 命令，或由现有密钥管理系统注入。
export CLOUDINQUIRE_AUTH_TOKEN="$(openssl rand -hex 32)"
./cloudinquire serve --transport http --config ./config.yaml
```

默认地址为 `http://127.0.0.1:8080/mcp`。客户端发送 `Authorization: Bearer <访问Token>`。云凭证与这个访问 Token 是两类不同的凭证。Token 应通过受控渠道分发；持有同一 Token 的人访问同一个实例配置范围，当前没有内置的每人账号和用户级云权限隔离。

| 路径 | 用途 |
| --- | --- |
| `/mcp` | Streamable HTTP MCP，要求 Bearer Token 和正确 Host / Origin |
| `/healthz` | 进程健康，不证明云权限可用 |
| `/readyz` | 与 `/mcp` 一样要求 Bearer Token 和正确 Host / Origin；有界云库存探测的结果和错误均缓存一分钟，并发请求共用一次探测，客户端断开不取消共享探测，探测仍受独立超时限制，过期后收到请求才重试；可能调用云 API，不代表全部业务接口通过 |

集中部署时，服务仍监听回环地址；前置 HTTPS 反向代理，限制内部访问，并在 `server.allowed_hosts` / `server.allowed_origins` 中填写所用的精确主机和来源。代理需保留请求与认证头并支持长请求。配置校验会拒绝直接监听 `0.0.0.0`。不要直接把当前进程暴露到公网。

远程 Codex CLI 接入可使用：

```sh
codex mcp add cloudinquire --url https://YOUR_INTERNAL_HOST/mcp --bearer-token-env-var CLOUDINQUIRE_AUTH_TOKEN
```

本次发布不自动安装共享服务、不切换现有服务，也不提供 Docker 镜像。

## 7. 通过 MCP 客户端查询

连接成功后先调用 `cloud_help`、`cloud_profiles` 和 `cloud_schema`，了解当前配置与操作目录；新查询可先用 `cloud_explain` 检查计划。

| MCP 工具 | 用途 |
| --- | --- |
| `cloud_help` | 使用指引与查询示例 |
| `cloud_profiles` | 已配置账号及配置就绪情况 |
| `cloud_schema` | 字段、能力和固定只读操作目录 |
| `cloud_explain` | 解释查询，不调用云 API |
| `cloud_query` | 统一资源、权限元数据、监控和费用查询 |
| `cloud_native_read` | 调用已注册的固定详情读取 |

可让客户端执行的查询示例（profile、地域和指标要替换为自己的配置）：

```text
# 按云和服务统计资源
resources | summarize count(*) by provider, service

# 查看一个已配置账号的资源
resources | scope profile in ("YOUR_PROFILE") | fields id, name, service, region, state | limit 20

# 按币种和服务汇总费用，不将不同币种直接相加
costs | scope profile in ("YOUR_PROFILE") | range last 7d | summarize sum(amount) by currency, service

# 腾讯云已验证的 10 秒 CPU 形式；并非所有指标都支持秒级
metrics | scope provider in ("tencent"), profile in ("YOUR_PROFILE"), region in ("YOUR_REGION") | where metric == "QCE/CVM::CpuUsage?InstanceId=YOUR_INSTANCE_ID" | range last 10m | step 10s | fields timestamp, value, unit | limit 100
```

脚本处理账单或大整数时，使用能保留十进制小数和整数精度的 JSON 解码器。Python 可使用 `json.loads(output, parse_float=decimal.Decimal)`。

分页要继续使用返回的游标，直到没有继续页；`status=partial/failed` 或截断结果不能当作完整结果。更完整语法见 [DSL 说明](https://github.com/SamuelSupe/cloudinquire/blob/v0.6.2/docs/dsl.md)。

## 8. 常见问题与已知限制

| 现象 | 处理 |
| --- | --- |
| `Exec format error` | 检查操作系统与 amd64 / arm64 是否匹配。 |
| 配置有效但没有 profile | 正在用空配置，或没有加载预期的配置文件。 |
| `not_configured` / 凭证错误 | 检查运行进程继承的环境、外部凭证文件和账号范围。 |
| 403 / permission denied | 按报错操作核对最小权限，不直接扩大为 Owner / Administrator。 |
| HTTP 401 | 客户端访问 Token 缺失、未继承或与服务端不一致。 |
| HTTP 403 | 检查 Host / Origin 与代理配置。 |
| 库存、监控或账单为空 | 核对账号、地域、时间、数据采集及账单可见范围；空不等于零。 |

Azure 当前经典 Sponsorship 验证订阅不支持所用费用接口，真实费用未计为通过。腾讯合作伙伴费用已验证，普通账单和付款归属仍需账号侧核实。AWS 集群内部 Node/Pod/可调度容量未纳入本次已通过范围。OSS 已启用版本控制及生命周期的正向真实样本仍待补验。完整跨服务云端只读审计证据尚未补齐。

2026-10-20 已回收 Azure/GCP 专用测试资源；此前真实验收记录保留，本次发行包验证不重建这些资源，也不表示它们仍在线。历史快照与测试点数不代表当前账号资源量。
