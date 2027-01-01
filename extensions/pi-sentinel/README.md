# Pi Sentinel

Pi Sentinel 是面向 [Pi 编码代理](https://github.com/earendil-works/pi)（`@earendil-works/pi-coding-agent`）的工作区权限与防护扩展，在宿主机真实文件系统之上提供可审计、可撤销的读写、Shell 与网络边界：

- **Windows**：默认采用**零宿主机 / 零 NTFS ACL 污染的审批式 Shell 防护**（`approval-only`，见 [ADR-0006](docs/adr/0006-windows-zero-host-pollution-approval-shell.md)）——无需管理员初始化，不创建本地沙箱账号/组，不修改磁盘 ACL，不写入 WFP 规则；内置文件与搜索工具、`UnmanagedTool` 与配置 Fail-Closed 保持 100% 强策略保护。
- **Linux / macOS**：默认采用基于 [`@anthropic-ai/sandbox-runtime`](https://github.com/anthropics/sandbox-runtime) 的**每命令独立 OS 沙箱**（`os-sandbox`，Linux `bubblewrap` / macOS Seatbelt，见 [ADR-0002](docs/adr/0002-per-command-srt-worker-and-no-custom-acl.md)），同时约束文件系统与代理级网络出站。

## 核心能力

- **默认 `workspace-write` 三档 `PermissionMode`**：
  - `workspace-write`（默认）：当前 `Workspace` 内普通文件可直接修改且 IDE 立即可见；工作区外写入须经交互审批；Shell 在 Windows 下走 `approval-only` 审批模式，在 Linux / macOS 下运行于独立 SRT 沙箱内（仅可写当前 `Workspace` 与当次 `SandboxExecution` 隔离临时目录）。
  - `read-only`：所有文件写入（含工作区内）均须审批；`os-sandbox` 模式下 Shell 默认无任何 `Workspace` 写权限；切入 `read-only` 会自动隔离高权限会话授权。
  - `full-access`：仅允许用户从交互界面经二次确认进入，且仅对当前 `Pi Session` 生效；重启、切换 Pi Session 或重载后自动恢复 `workspace-write`。受限模式下的任何故障永远不会自动降级到 `full-access`。
- **路径安全与搜索隔离**：规范化分段前缀归属、拒绝危险设备路径与多硬链接（`nlink > 1`）写入、`..` / 符号链接 / Windows 目录联接（junction）按真实目标判定、审批前后 `(dev, ino)` 与 `PolicyVersion` TOCTOU 复核；受限模式下 `ls` / `find` / `grep` 使用 Node.js 安全目录遍历，不跟随链接进入被拒目录。
- **分平台 Shell 防护**：
  - **Windows（`approval-only`）**：模型调用 `bash` / `powershell` 时，保守的纯只读单条命令（如 `pwd`、`ls`、`git status`、`git diff`、`git log`、`node --version` 等，且未触及 `HardProtectedPath` / `denyRead`）默认自动放行；其他所有命令经 `ApprovalQueue` 串行审批（显式标明无 OS 沙箱，默认“拒绝”，仅支持“仅允许本次执行”或“当前 Pi Session 允许执行此精确命令”，禁止永久放行）。用户手动输入的 `!` / `!!` 本地直接执行（`config.json` 损坏时仍 Fail-Closed 拦截）。
  - **Linux / macOS（`os-sandbox`）**：每条受限 Shell 串行拉起独立包内 Node worker 子进程，自动分配并清理隔离临时目录（`RuntimeException`），覆写子进程 `TEMP`/`TMP`/`TMPDIR`；默认关闭本地端口监听（`allowLocalBinding: false`），所有外部主机与回环（`localhost` / `127.0.0.1` / `::1`）出站均经 `SandboxAskCallback` 走精确 `host:port` 审批（60 秒超时自动拒绝）。
- **未接管工具（`UnmanagedTool`）默认拦截**：通过 Pi `tool_call` 拦截所有第三方扩展与 MCP 工具，展示工具名、净化后的参数摘要及显著“不受沙箱保护”警示，仅允许单次或当前 Pi Session 放行（禁止永久授权）。
- **用户级配置与 Fail-Closed**：所有持久化策略与授权仅保存在 Pi 的 agent 目录下（默认 `~/.pi/agent/pi-sentinel/`，跟随 `--agent-dir` / `PI_CODING_AGENT_DIR`，并可通过 `PI_SENTINEL_HOME` 覆写），绝不读取仓库内配置文件（ADR-0003）；`config.json` 损坏时进入严格 Fail-Closed 锁定态并保留坏文件不覆盖（ADR-0005）。

## 环境要求与安装

### 环境要求

- **Node.js**：`>= 22.19.0`（ESM）
- **Pi 编码代理**：`@earendil-works/pi-coding-agent` `^1.12.0`
- **包管理器**：`pnpm`（开发与测试）
- **平台依赖**：
  - **Windows**：**零管理员安装**、零系统账号/ACL 修改；如需使用 `bash` / `!` / `!!` 需安装 Git for Windows（Git Bash），`powershell` 直接使用系统 PowerShell。
  - **Linux**：需系统提供 `bubblewrap`（`bwrap`）、`socat` 与 `ripgrep`（`rg`）（由 `@anthropic-ai/sandbox-runtime` 调用）。
  - **macOS**：使用系统内置 `sandbox-exec`（Seatbelt）。

### 安装与加载为 Pi 扩展

通过 Pi CLI 直接从本仓库安装：

```bash
pi install git:github.com/katrien-tom/pi-plugins
```

如只需加载本仓库中的 `pi-sentinel`，可运行 `pi config` 切换，或在 `~/.pi/agent/settings.json` 中配置：

```json
{
  "packages": [
    {
      "source": "git:github.com/katrien-tom/pi-plugins",
      "extensions": ["extensions/pi-sentinel/**"]
    }
  ]
}
```

本地开发与验证（在仓库根目录执行，依赖声明见根 [`package.json`](../../package.json)，扩展入口位于 [`index.ts`](index.ts)）：

```bash
pnpm install
pnpm run typecheck
pnpm test
```

也可直接以本地路径加载当前目录（如 `pi -e ./extensions/pi-sentinel` 或在 `~/.pi/agent/settings.json` 的 `packages` 中指向仓库根目录）。

## Windows 零宿主机/ACL 污染审批模式（`approval-only`）

在 Windows 上安装并加载 Pi Sentinel 后即可直接使用，无需任何管理员命令：

1. 启动 Pi，观察底部状态栏显示 `sentinel:workspace-write · shell:approval`。
2. 所有内置文件工具（`read`/`write`/`edit`）与搜索工具（`ls`/`find`/`grep`）及第三方扩展/MCP 工具（`UnmanagedTool`）均强制受控。
3. 模型调用 `bash` / `powershell` 时：
   - 保守的纯只读单条命令（不含管道 `|`、命令串联 `&&`/`;`、重定向 `>`/`<`、命令替换/变量插值或危险标志，且未指向 `HardProtectedPath` / `denyRead`）默认自动放行；可在 `config.json` 中通过 `autoAllowSafeReadOnlyShellCommands: false` 关闭自动放行，或通过 `extraSafeReadOnlyShellCommands` 添加自定义精确只读命令。
   - 其他所有命令（如安装依赖、运行脚本、联网 `curl`、写文件等）都会弹出审批，默认选中“拒绝”，可选择“仅允许本次执行”或“当前 Pi Session 允许执行此精确命令”。
4. 若您此前在旧版本中运行过 `npx @anthropic-ai/sandbox-runtime windows-install`，可执行一次以下命令彻底卸载宿主机上的 `srt-sandbox` 账号、组与 WFP 规则：

```powershell
npx @anthropic-ai/sandbox-runtime windows-uninstall
```

## 斜杠命令与状态栏

### 状态栏说明

- `sentinel:workspace-write · shell:approval`：Windows 零宿主机/ACL 污染审批模式正常运行。
- `sentinel:workspace-write · sandbox:ready`：Linux / macOS OS 沙箱模式正常运行。
- `sentinel:<模式> · ws:<数量> · <shell/sandbox状态>`：仅当通过 `/workspace add` 添加了额外工作区目录（根目录数 `> 1`）时显示 `ws:<数量>`。
- `WARN [未受保护:...] · ...`：存在未能接管的内置 Shell 入口，未处于完全就绪态。
- `WARN [approvals.json corrupted] · ...`：`approvals.json` 损坏，已忽略永久授权并保留原文件。
- `LOCKED [config.json corrupted] · ...`（红色错误态，受限模式；若两文件同时损坏显示 `config.json + approvals.json corrupted`；进入 `full-access` 时前缀为 `WARN`）：`config.json` 损坏，受限模式已进入 Fail-Closed 锁定，拦截一切写入、Shell 与 `UnmanagedTool`。
- `sentinel:... · sandbox:cleanup-dirty`（仅 `os-sandbox` 模式红色错误态）：上一次受限命令的 `reset()`、强杀或临时目录清理异常，受限 Shell 已锁定。

### 斜杠命令

| 命令 | 说明 |
|---|---|
| `/permissions` | 展示当前模式、Shell 防护/沙箱状态、`config.json` 与 `audit.jsonl` 路径及可写目录（仅在存在异常或第三方/MCP 工具时展开排查区块）；交互模式下可直接选择带说明的模式切换或触发恢复 |
| `/permissions read-only \| workspace-write \| full-access` | 直接切换 `PermissionMode`（进入 `full-access` 强制交互二次确认；切向更严格模式自动丢弃冲突的当前会话授权） |
| `/permissions recover` | 统一恢复与配置重载入口：重新加载 `config.json` / `approvals.json`（不丢失当前 `Pi Session` 状态）；在 Linux/macOS `os-sandbox` 模式下同步执行沙箱自检与残留清理；若 `config.json` 仍损坏，则在交互模式下引导二次确认后备份为 `.bak` 并重置为默认配置 |
| `/workspace` | 列出当前工作区的启动目录与手动添加目录；若存在手动添加目录，交互模式下可直接点选移除 |
| `/workspace add <目录>` | 将已有目录加入当前 `Pi Session` 的 `Workspace`（若为符号链接/junction 指向不同真实路径会二次确认；覆盖 `HardProtectedPath` 或不存在时拒绝） |
| `/workspace remove <目录>` | 移除手动添加的 `WorkspaceRoot`（禁止移除启动根目录；提示仍可能生效的独立 `ApprovalGrant`；不回滚已发生的文件改动） |
| `/approvals` | 按当前 `ProjectKey` 列出全部会话与永久授权（文件写入、Shell 精确命令、Shell 目录、网络 `host:port`、第三方/MCP 工具），交互模式下支持单条撤销及一键清除会话/永久授权 |
| `/approvals revoke <id>` | 按 ID 单条撤销指定授权（不回滚已发生的文件改动） |
| `/approvals clear [session \| permanent]` | 分别清除当前 `Pi Session` 授权，或经交互二次确认后清除当前项目的永久授权（不影响其他项目） |

> 注：在 `os-sandbox` 模式下，当有受限 Shell 正在执行时调用上述策略变更命令，插件会自动暂停接收新的受限 Shell 命令，并提示选择“等待当前命令结束并清理完成后应用”或“立即取消当前命令并待清理完成后应用”。

## 用户级配置文件（`~/.pi/agent/pi-sentinel/`）

所有持久化文件均位于 Pi 的 agent 目录下（默认 `~/.pi/agent/pi-sentinel/`，跟随 `--agent-dir` / `PI_CODING_AGENT_DIR`，并可通过环境变量 `PI_SENTINEL_HOME` 单独覆写），均采用临时文件原子替换写入，**首版绝不读取仓库内任何规则文件**。

### `config.json`（Schema v1）

```json
{
  "schemaVersion": 1,
  "denyRead": [
    "~/.npmrc",
    { "path": "/etc/shadow", "match": "exact" }
  ],
  "denyWrite": [
    "~/.gitconfig"
  ],
  "denyDomains": [
    "metadata.google.internal",
    "*.internal.corp",
    "::1"
  ],
  "disabledDefaultCredentialDirs": [],
  "allowLocalBinding": false,
  "autoAllowSafeReadOnlyShellCommands": true,
  "extraSafeReadOnlyShellCommands": [],
  "auditLogEnabled": true
}
```

字段约束（严格键白名单校验，任何未知键或类型错误均触发 Fail-Closed）：

- `schemaVersion`（必填）：固定为 `1`。
- `denyRead` / `denyWrite`（可选）：绝对路径或 `~/` 开头路径数组，支持字符串（默认 `subtree`）或 `{ "path": "...", "match": "exact" | "subtree" }`；**不支持 glob/正则**。
- `denyDomains`（可选，用于 `os-sandbox` 模式）：精确主机名、IPv4/IPv6 字面量或 `*.domain` 子域通配（不含裸域本身）；优先级永远高于放行授权。
- `disabledDefaultCredentialDirs`（可选）：可按需关闭默认凭据目录（`.ssh`、`.gnupg`、`.aws`、`.kube`）的内置拒绝规则；**无法关闭 `HardProtectedPath`**（插件自身目录与 `~/.pi/agent/pi-sentinel/`）。
- `allowLocalBinding`（可选，默认 `false`，用于 `os-sandbox` 模式）：显式设为 `true` 时允许沙箱内进程在支持的平台上开放本地端口监听与回环直连（macOS Seatbelt 支持；Linux 运行在独立 network namespace 中由上游 SRT 忽略该项），开启后将在 `/permissions` 中公开列出。
- `autoAllowSafeReadOnlyShellCommands`（可选，默认 `true`，用于 `approval-only` 模式）：是否在无 OS 沙箱审批模式下自动放行保守的纯只读单条命令；设为 `false` 后所有模型 Shell 命令（不含 `extraSafeReadOnlyShellCommands` 精确命中项）均须交互审批。
- `extraSafeReadOnlyShellCommands`（可选，默认 `[]`，用于 `approval-only` 模式）：用户自定义允许自动放行的精确单行 Shell 命令字符串数组（严格按整条命令 `trim()` 精确匹配，不含换行符或控制字符）。
- `auditLogEnabled`（可选，默认 `true`）：是否将审批、拦截与策略变更记录写入 `~/.pi/agent/pi-sentinel/audit.jsonl`；当 `config.json` 损坏进入 Fail-Closed 锁定态时，审计日志仍强制保持开启以记录拦截事件。

### `audit.jsonl`（JSONL 审计日志）

默认保存在 `~/.pi/agent/pi-sentinel/audit.jsonl`（受 `HardProtectedPath` 保护，受限模式下模型无法读取或篡改），每行一条 JSON 记录，包含时间戳 `ts`、`pid`、`sessionId`、`projectKey`、`mode`、`policyVersion`、`event`、`outcome`、`tool`、`target`、`command`、`decisionSource`、`scope`、`grantId`、`reason` 等字段：

- **记录范围**：会话启动/重载（`session.start`）、被拦截的读取与搜索（`file.read`）、所有文件写入/编辑决策（`file.write`，不记录文件内容）、所有 Shell 命令执行与审批（`shell.command`、`shell.write_roots`）、联网审批与拒绝（`network.access`）、未接管工具调用（`unmanaged_tool`），以及模式切换、工作区增删、授权撤销/清除、配置重载/重置与沙箱恢复等管理操作。
- **体积控制与容错**：单条命令超过 `4096` 字符时截断并标注 `commandTruncated: true` 与 `commandLength`；单文件超过 `5 MiB` 时自动按大小轮转为 `audit.1.jsonl` ~ `audit.3.jsonl`；日志写盘异常不会中断工具或权限判定流程。可在 `/permissions` 摘要中查看当前日志路径与开关状态。

### `approvals.json`（Schema v1）

仅保存经用户二次确认的项目级永久授权，按规范化启动根目录真实路径（`ProjectKey`）隔离，仅允许 `kind: "file-write"` 与 `kind: "network"`（严禁永久保存 `shell-command`、`shell-write-root`、`unmanaged-tool` 或 `full-access`）。

### 配置或授权文件损坏后的 Fail-Closed 恢复步骤

1. **`config.json` 损坏（状态栏显示红色 `LOCKED [config.json corrupted]`）**：
   - 插件**不会覆盖**损坏的原文件，受限模式下会拦截一切写入、Shell 与 `UnmanagedTool`（仅保留受硬保护和默认凭据规则约束的基础只读）。
   - 运行 `/permissions` 查看损坏文件路径与具体校验错误。
   - **修复后原地重载**：手动修复 `config.json` 后，运行 `/permissions recover`（或在 `/permissions` 交互菜单选择「执行自检与恢复」）即可原地重载并解除锁定，保留当前 `Pi Session` 状态；也可执行 `/reload` 或重启 Pi。
   - **仍损坏时交互重置**：如果尚未修复或希望重新开始，直接运行 `/permissions recover`（交互模式），检测到文件仍损坏时会引导二次确认，将损坏文件备份为同目录下的 `.bak` 文件并写入默认空配置 `{ "schemaVersion": 1 }` 以解除锁定。
2. **`approvals.json` 损坏（状态栏显示 `WARN [approvals.json corrupted]`）**：
   - 插件**不会覆盖**损坏的原文件，退回无永久授权态（所有需授权操作照常弹出交互审批，但暂不允许写入新的永久授权）。
   - 修复或备份移走损坏的 `approvals.json` 后执行 `/permissions recover` 或 `/reload` 即可恢复永久授权能力。

## 常见故障排查

| 现象 / 状态 | 可能原因 | 处理方式 |
|---|---|---|
| Windows 下状态栏显示 `shell:approval` | Windows 默认启用零宿主机/ACL 污染审批模式（ADR-0006） | 正常预期行为；如需让更多自定义只读命令免弹窗，可在 `config.json` 配置 `extraSafeReadOnlyShellCommands` |
| Windows 下 `bash` 报找不到 Git Bash | 未安装 Git for Windows 或 `bash.exe` 不在默认安装目录及 `git` PATH 中 | 安装 Git for Windows（确保 `<GitRoot>\bin\bash.exe` 存在） |
| Linux / macOS `SandboxHealth: unavailable` | 缺少平台沙箱依赖（如 Linux 缺少 `bwrap` / `socat` / `rg`）或 SRT 启动/封装失败 | 运行 `/permissions` 查看具体错误，补齐依赖后执行 `/permissions recover`；期间内置文件工具仍可按策略正常工作 |
| Linux / macOS `SandboxHealth: cleanup-dirty` | 上一次受限命令发生 `reset()` 失败、残留隔离临时目录清理失败、worker 异常退出或强杀超时 | 确认无残留锁文件进程后，执行 `/permissions recover`（或在 `/permissions` 菜单选择自检清理）或重启 Pi；状态恢复 `ready` 前受限 Shell 保持锁定 |
| Linux / macOS 沙箱内联网始终报 `403` 或超时 | 目标 `host:port` 未放行、命中 `config.json` 的 `denyDomains`、处于无交互模式（`!ctx.hasUI`）或交互审批超过 60 秒未响应 | 检查 `config.json` 中的 `denyDomains` 与 `/approvals`；在交互模式下于 60 秒内确认精确 `host:port`；注意重定向或换端口需单独审批 |

## 相关文档

- 领域术语表：[GLOSSARY.md](GLOSSARY.md)
- 跨平台实机验收报告与能力矩阵：[docs/validation/platform-acceptance-matrix.md](docs/validation/platform-acceptance-matrix.md)
- 架构决策记录（ADR）：
  - [ADR-0001：三层单向解耦架构](docs/adr/0001-three-layer-decoupled-architecture.md)
  - [ADR-0002：单命令独立 Node Worker 隔离 SRT 与不自研 NTFS ACL 清理](docs/adr/0002-per-command-srt-worker-and-no-custom-acl.md)
  - [ADR-0003：用户级版本化 JSON 存储且禁止读取仓库内配置](docs/adr/0003-user-level-json-storage-no-repo-config.md)
  - [ADR-0004：受限搜索工具使用 Node 侧安全遍历](docs/adr/0004-node-side-safe-traversal-for-search-tools.md)
  - [ADR-0005：配置文件损坏坚持 Fail-Closed](docs/adr/0005-fail-closed-on-config-corruption.md)
  - [ADR-0006：Windows 采用零宿主机/ACL 污染审批式 Shell 防护，退役 `srt-win`](docs/adr/0006-windows-zero-host-pollution-approval-shell.md)
