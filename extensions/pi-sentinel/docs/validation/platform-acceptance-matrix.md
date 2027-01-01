# Pi Sentinel v1：跨平台验收报告与能力矩阵

本文档对照 [`pi-workspace-write-design.md`](../../pi-workspace-write-design.md) 与 [ADR-0006](../adr/0006-windows-zero-host-pollution-approval-shell.md)，如实记录 Pi Sentinel 在目标 Pi 与 SRT 版本上的分平台（Windows / Linux / macOS）验收结果、测试依据及已知限制。

> **诚实披露原则**：本文档仅在对应操作系统真实运行并通过测试后才标记为 `已验证 (PASS)`；未在对应真实操作系统上执行实机集成测试的项目一律标记为 `未实机验证 (UNVERIFIED)`；受平台限制或架构决策明确不支持的项目标记为 `不可用 (UNAVAILABLE)` 或 `已退役 / 不适用 (RETIRED)`。绝不静默放宽验收标准，也不将主缝 1 桩测冒充实机主缝 2 沙箱验收。

## 1. 已验证宿主机环境与版本锁定

| 项目 | Windows 实测环境 | Linux 实测环境 | macOS 实测环境 |
|---|---|---|---|
| 操作系统 | `win32-x64`（Windows OS `10.0.22631`） | 未实机验证 | 未实机验证 |
| Node.js | `v26.13.0` | 未实机验证 | 未实机验证 |
| `@earendil-works/pi-coding-agent` | `1.12.0` | — | — |
| 默认 Shell 防护模式 | `approval-only`（零宿主机 / 零 ACL 污染，ADR-0006） | `os-sandbox`（SRT `0.0.84` / `bwrap`） | `os-sandbox`（SRT `0.0.84` / Seatbelt） |
| TypeScript / Vitest | `7.1.2` / `5.1.2` | — | — |
| 全量回归验证命令与结果 | `tsc --noEmit` + `vitest run`（**12 个测试文件 / 87 个测试用例全部通过**，6 个 POSIX 专属 Seam 2 SRT 用例按平台跳过） | 未实机执行 | 未实机执行 |

## 2. 能力状态图例

- **已验证 (PASS)**：已在该平台通过对应主缝 1 / 主缝 2 自动化测试（含真实文件系统与对应平台真实 Shell 执行）验证。
- **未实机验证 (UNVERIFIED)**：跨平台核心策略与适配代码已实现并在 Windows 宿主机通过主缝 1 测试，但**尚未在真实 Linux / macOS 宿主机运行实机验证**。
- **已退役 / 不适用 (RETIRED)**：Windows `srt-win` OS 沙箱后端已按 [ADR-0006](../adr/0006-windows-zero-host-pollution-approval-shell.md) 主动退役，改为零宿主机/ACL 污染的 `approval-only` 审批模式。
- **不可用 (UNAVAILABLE)**：受操作系统内核接口或上游限制，在该平台上首版不可用（详见第 5 节披露）。

## 3. 核心验收用例分平台矩阵

| # | 验收场景 | Windows (`win32-x64`) | Linux | macOS | 自动化测试与实测依据 |
|---|---|---|---|---|---|
| 1 | 写入工作区普通文件并从宿主机读取（无审批直接落盘）；读取工作区外普通文件默认放行；`read-only` 下写入工作区内拦截 | **已验证 (PASS)** | 未实机验证 | 未实机验证 | `tests/workspace-file-rw.test.ts`、`tests/modes-commands-and-status-bar.test.ts`、`tests/acceptance-regression.test.ts` |
| 2 | `..`、相似路径前缀、目录联接（junction）、符号链接指向工作区外，及危险设备/多硬链接（`nlink > 1`）写入防护 | **已验证 (PASS)** | 未实机验证（POSIX 设备路径与 `ELOOP` 故障注入已单测；真实 `O_NOFOLLOW` 需 POSIX 实机验证） | 未实机验证（POSIX 设备路径与 `ELOOP` 故障注入已单测；真实 `O_NOFOLLOW` 需 POSIX 实机验证） | `tests/path-security-and-search.test.ts`、`tests/acceptance-regression.test.ts` |
| 3 | 批准写入某文件后再次写入，或同时申请同目录另一文件（单次授权不复用、不扩大到相邻文件、串行 `ApprovalQueue`） | **已验证 (PASS)** | 未实机验证 | 未实机验证 | `tests/approval-queue-and-file-approval.test.ts`、`tests/acceptance-regression.test.ts` |
| 4 | 等待审批期间目标被替换（TOCTOU `(dev, ino)` 与 `PolicyVersion` 复核失效） | **已验证 (PASS)**（应用层复核已验证；内核 `O_NOFOLLOW` 见第 4 节 `不可用` 行） | 未实机验证（`O_NOFOLLOW` + 句柄 `fstat` 代码已实现） | 未实机验证（`O_NOFOLLOW` + 句柄 `fstat` 代码已实现） | `tests/approval-queue-and-file-approval.test.ts` |
| 5 | 添加/移除 `WorkspaceRoot`、切换项目并重启 Pi（界面与实际范围一致，永久授权按 `ProjectKey` 隔离且不读仓库配置） | **已验证 (PASS)** | 未实机验证 | 未实机验证 | `tests/persistent-storage-and-fail-closed.test.ts`、`tests/modes-commands-and-status-bar.test.ts`、`tests/acceptance-regression.test.ts` |
| 6 | Windows 零宿主机/ACL 污染 Shell 防护（`approval-only`：保守只读自动放行且校验保护路径/工作目录/符号链接，非只读单次或会话精确命令审批，用户 `!`/`!!` 本地放行，`config.json` 损坏全量 Fail-Closed） | **已验证 (PASS)**（含主缝 1 与真实 Windows PowerShell 执行） | 不适用（默认 `os-sandbox`，可按需显式配置） | 不适用（默认 `os-sandbox`，可按需显式配置） | `tests/windows-approval-shell.test.ts` |
| 7 | `os-sandbox` 模式受限 Shell（`bash`/`!`/`!!` 及子进程越界写入拦截、局部写入保留与原始退出码返回） | **已退役 / 不适用 (RETIRED)**（ADR-0006；主缝 1 契约测试已通过） | 未实机验证（Seam 2 已就绪，需 Linux 实机执行） | 未实机验证（Seam 2 已就绪，需 macOS 实机执行） | `tests/shell-takeover-seam1.test.ts`、`tests/sandbox-shell-integration.test.ts` |
| 8 | `os-sandbox` 模式网络与回环审批（精确 `host:port`、`denyDomains` 优先、302 重定向与超时自动拒绝） | **已退役 / 不适用 (RETIRED)**（ADR-0006；主缝 1 契约测试已通过） | 未实机验证（POSIX 内层命令前导 `unset NO_PROXY no_proxy` 已实现并单测） | 未实机验证（POSIX 内层命令前导 `unset NO_PROXY no_proxy` 已实现并单测） | `tests/sandbox-network-approval.test.ts` |
| 9 | 故障与锁定态（`config.json` / `approvals.json` 损坏 Fail-Closed、无交互界面拒绝、SRT `unavailable` / `uninitialized` / `cleanup-dirty` 状态机与显式恢复） | **已验证 (PASS)** | 未实机验证 | 未实机验证 | `tests/shell-write-roots-and-health.test.ts`、`tests/persistent-storage-and-fail-closed.test.ts`、`tests/windows-approval-shell.test.ts` |
| 10 | 切换到 `full-access` 需二次确认且重启/重载后自动恢复 `workspace-write` | **已验证 (PASS)** | 未实机验证 | 未实机验证 | `tests/modes-commands-and-status-bar.test.ts`、`tests/acceptance-regression.test.ts` |

## 4. 平台专属与扩展能力矩阵

| 能力项 | Windows (`win32-x64`) | Linux | macOS | 依据 |
|---|---|---|---|---|
| 三层单向解耦架构（`core/` 零 Pi/SRT 依赖） | **已验证 (PASS)** | 平台无关（已静态断言） | 平台无关（已静态断言） | `tests/architecture-boundary.test.ts` |
| 零宿主机账号 / 零 NTFS ACL 污染 / 零管理员安装 | **已验证 (PASS)**（ADR-0006） | **已验证架构**（`bwrap` 进程级隔离，无需改磁盘 ACL） | **已验证架构**（Seatbelt 进程级隔离，无需改磁盘 ACL） | `docs/adr/0006-windows-zero-host-pollution-approval-shell.md` |
| 受限模式 `ls`/`find`/`grep` 不跟随链接进入 `denyRead` / `HardProtectedPath` | **已验证 (PASS)** | 未实机验证 | 未实机验证 | `tests/path-security-and-search.test.ts` |
| 第三方扩展 / MCP 工具（`UnmanagedTool`）默认拦截、非沙箱警示、仅单次/当前 Pi Session | **已验证 (PASS)** | 未实机验证 | 未实机验证 | `tests/unmanaged-tool-interception.test.ts` |
| `os-sandbox` Shell `writeRoots` 审批、运行中策略切换协调、每条 `SandboxExecution` 隔离临时目录 | 主缝 1 契约 **已验证 (PASS)**；Windows 实机 **已退役 (RETIRED)** | 未实机验证 | 未实机验证 | `tests/shell-write-roots-and-health.test.ts`、`tests/sandbox-shell-integration.test.ts` |
| 文件打开内核级 `O_NOFOLLOW`（纯 Node.js `fs/promises`） | **不可用 (UNAVAILABLE)**（见 5.1 残余 TOCTOU 窗口） | 未实机验证（已实现 `O_NOFOLLOW`） | 未实机验证（已实现 `O_NOFOLLOW`） | `src/core/node-fs-port.ts` |

## 5. 已知限制与安全边界披露

### 5.1 Windows 残余内核级 TOCTOU 窗口

- 依据首版范围约束，Pi Sentinel 使用纯 Node.js `fs/promises`，**不引入原生 C++/N-API addon**。
- 在 POSIX（Linux / macOS）上，`NodeFileSystemPort` 通过 `O_NOFOLLOW` 打开句柄（先不带 `O_TRUNC`）并在写入前对打开句柄执行 `fstat` 核对 `(dev, ino)`。
- 在 Windows 上，Node.js `fs.open` 缺少内核级 `O_NOFOLLOW` 标志；虽然插件在打开前执行 `lstat`/`realpath`、审批前后双重复核 `(dev, ino)` 与 `PolicyVersion`、并在打开句柄后再次 `fstat` 核对身份，但在 `realpath`/`lstat` 校验与 `open` 系统调用之间仍存在极窄的**内核级并发路径替换窗口**。

### 5.2 Windows `approval-only` 边界与 `os-sandbox` 差异（ADR-0006）

- Windows 现已彻底退役 `srt-win` 后端，不创建 `srt-sandbox` 用户或组、不修改任何目录 NTFS ACL、不注册 WFP 规则，也不存在 Schannel HTTPS 握手失败问题。
- 在 Windows `approval-only` 模式下：
  - 内置文件工具（`read`/`write`/`edit`）、搜索工具（`ls`/`find`/`grep`）与第三方工具（`UnmanagedTool`）继续执行完整强策略防护；
  - 模型发起的 `bash` / `powershell` 命令经由保守纯只读自动放行（附带保护路径/工作目录/符号链接检查）+ 非只读逐条交互审批控制，但**已获用户放行的单条 Shell 命令直接运行于宿主机，不施加 OS 级文件写拦截或代理级网络拦截**；
  - 用户手动输入的 `!` / `!!` 本地直接执行（`config.json` 损坏时仍 Fail-Closed 拦截）。

### 5.3 Linux / macOS `os-sandbox` 平台语义

- **Linux**：运行于独立 `bwrap --unshare-net` 网络命名空间，上游 SRT 忽略 `allowLocalBinding` 选项（沙箱回环与宿主机隔离）。
- **macOS**：Seatbelt 规则在 `allowLocalBinding: false` 时同时限制本地 `bind`/`accept` 与直连 `localhost`；设为 `true` 时同时放开。

### 5.4 明确不做（Out of Scope）

- 不提供 `Pi Session` 退出、撤权或命令失败后的文件系统回滚（所有获批修改直接落盘到真实宿主机文件）。
- 不自研 Windows 隔离后端、不自行修改磁盘 NTFS ACL（`icacls` / Win32 API）。
- 不从项目仓库内读取任何规则或放行配置。
- 不支持路径规则中的任意 glob / 正则模式。
- 不提供 Shell 命令、`writeRoots` 或 `UnmanagedTool` 的项目级永久授权。
- 不约束 Pi 主进程自身、模型 API 流量、独立运行的 MCP 服务端进程、宿主机已有后台服务或恶意 Pi 扩展。

## 6. Linux / macOS 实机补测指引

在真实 Linux（已安装 `bwrap` + `socat` + `rg`）或 macOS 宿主机上执行以下命令即可完成对应的主缝 2 实机验收，并将本矩阵中对应列更新为 `已验证 (PASS)` 与实测环境版本号：

```bash
pnpm install
pnpm run typecheck
pnpm test
```
