# Windows 采用零宿主机/ACL 污染的审批式 Shell 防护，退役 `srt-win` 后端

**Status:** Accepted（在 Windows 平台取代 [ADR-0002](0002-per-command-srt-worker-and-no-custom-acl.md) 中的 Windows `srt-win` 方案；Linux 与 macOS 维持 ADR-0002 的每命令独立 SRT Worker 沙箱）

## Context

在早期设计中，Pi Sentinel 试图在 Windows 上集成 `@anthropic-ai/sandbox-runtime` 的 Windows Alpha 后端（`srt-win`）以实现 OS 级 Shell 沙箱。但在真实 Windows 宿主机连续实测与日常使用中，上游 `srt-win` 的底层机制暴露出一系列无法仅靠扩展层规避的宿主机侵入与稳定性缺陷：

1. **宿主机账号与用户目录污染**：`srt-win` 需提权创建本地用户 `srt-sandbox`、`sandbox-runtime-users` 组、WFP 过滤规则与 `C:\Users\srt-sandbox`；当 `ProfileList` 状态异常时甚至会衍生大量 `C:\Users\TEMP.*` 临时用户目录。
2. **NTFS ACL 改写与性能退化**：`srt-win` 会向工作区目录及父目录写入额外的 capability-SID / `srt-sandbox` NTFS ACE（包括父目录 `(OI)(CI)(DENY)(DC)` 与状态库 `persistent_grants`），导致：
   - 修改用户磁盘目录 ACL，与 Claude Code / DeepSeek 等纯审批模式工具的“零宿主机污染”体验背道而驰；
   - 大目录或跨盘符执行时出现 38 秒至近 2 分钟的同步卡顿，超时强杀后触发 `cleanup-dirty`；
   - 每条命令随机生成的隔离临时目录在 `srt-win` 状态库中持续累积失效的 `kept_root` 记录。
3. **Windows 网络栈兼容性缺陷**：Windows 拒绝向写受限令牌颁发 Schannel TLS 凭据，导致 `System32\curl.exe`、Git for Windows `/mingw64/bin/curl`、`Invoke-WebRequest`、.NET 客户端均无法完成 HTTPS 握手（`SEC_E_NO_CREDENTIALS`），且上游代理在关闭半开连接时会额外挂起约 19 秒。

相比之下，Linux（`bubblewrap` + `socat`）与 macOS（`sandbox-exec` / Seatbelt）均为进程级内核沙箱，不创建系统账号、不改写磁盘 NTFS ACL，也不需要管理员初始化。

## Decision

引入 `ShellProtectionMode`（`"os-sandbox" | "approval-only"`），按操作系统采取分平台默认策略：

1. **Windows 默认采用 `approval-only`（零宿主机 / 零 ACL 污染）**：
   - 完全移除仓库中的 Windows `srt-win` 适配、探测、WFP 验证与单次 ACL 裁剪逻辑；不再要求任何管理员初始化，不创建 Windows 用户/组，不修改任何目录 NTFS ACL，不写入 WFP 规则。
   - **内置文件与搜索工具保持 100% 完整防护**：`read` / `write` / `edit` / `ls` / `find` / `grep` 与 `UnmanagedTool` 拦截链路不变，继续执行三档 `PermissionMode`、`Workspace` 边界、`HardProtectedPath`、`denyRead` / `denyWrite`、TOCTOU 复核与 Fail-Closed 锁定。
   - **模型发起的 `bash` / `powershell`**：
     - 保守的纯只读单条命令（如 `pwd`、`ls`、`git status`、`git diff`、`git log`、`node --version` 等，严格拒绝管道/串联/重定向/命令替换/变量插值/危险标志及指向 `HardProtectedPath` 或 `denyRead` 的参数或工作目录）默认自动放行，可通过 `config.json` 的 `autoAllowSafeReadOnlyShellCommands`（默认 `true`）与 `extraSafeReadOnlyShellCommands`（默认 `[]`）按需关闭或扩展。
     - 其他所有命令统一经串行 `ApprovalQueue` 弹出交互审批（显式声明“无 OS 沙箱 / 零宿主机与 ACL 污染审批模式”，默认选中“拒绝”），支持“仅允许本次执行”或“当前 Pi Session 允许执行此精确命令”，**严禁永久放行**，且切向 `read-only` 或 `/approvals` 撤销时立即失效。
   - **用户手动输入的 `!` / `!!`**：默认直接本地放行（`config.json` 损坏时仍严格 Fail-Closed 拦截）。
   - **状态栏与 `/permissions` 透明展示**：状态栏显示 `sentinel:<mode> · ws:<n> · shell:approval`，`/permissions` 明确展示 `Shell 防护模式 : approval-only`，不伪装为 OS 沙箱。
2. **Linux / macOS 维持 `os-sandbox`**：继续沿用 [ADR-0002](0002-per-command-srt-worker-and-no-custom-acl.md) 的每命令独立 Node Worker + 上游 SRT（`bwrap` / Seatbelt），保留 `writeRoots`、隔离临时目录与代理级 `host:port` 网络审批。

## Considered Options

- **继续在 Windows 上修补 `srt-win`**：无法消除创建本地账号、写入 NTFS ACL、WFP 依赖与 Schannel `SEC_E_NO_CREDENTIALS` 等根因，属于对抗上游 Alpha 机制的持续补丁循环。
- **在 Windows 上要求 WSL2 才能使用 Shell**：显著提高纯 Windows 开发者的使用门槛，违背原生 Windows 开箱即用诉求。
- **全平台（含 Linux / macOS）放弃 OS 沙箱**：Linux `bwrap` 与 macOS Seatbelt 无账号/ACL 污染问题且隔离强度远高于纯审批，放弃会无故损失 POSIX 平台安全性。

## Consequences

- **正向结果**：Windows 实现真正的零宿主机污染、零 ACL 改写、零管理员安装门槛、毫秒级命令启动、原生网络与 Schannel/HTTPS 客户端完全兼容，且测试与维护复杂度大幅下降。
- **安全边界变化（须在 UI 与文档中诚实披露）**：Windows 的 `approval-only` 模式不对已放行的单条 Shell 命令施加 OS 级文件系统写拦截或进程级网络代理拦截；安全边界由“内置文件/搜索工具强策略 + 保守只读白名单 + 非只读命令逐条交互审批”共同承担。
- **向后兼容**：此前在 Windows 上安装过 `srt-win` 的宿主机可执行一次 `npx @anthropic-ai/sandbox-runtime windows-uninstall` 彻底卸载旧沙箱账号、组与 WFP 规则。
