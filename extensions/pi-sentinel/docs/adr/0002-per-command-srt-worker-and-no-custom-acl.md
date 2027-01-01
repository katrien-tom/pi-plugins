# 单命令独立 Node Worker 隔离 SRT 会话，且不自研 Windows NTFS ACL 清理

> **状态更新（2027-01-01）**：Windows 平台已由 [ADR-0006](0006-windows-zero-host-pollution-approval-shell.md) 取代——Windows 现已完全退役 `srt-win` 后端，默认采用零宿主机/ACL 污染的 `approval-only` Shell 审批模式；本决策中的每命令独立 Node Worker + 上游 SRT 方案继续适用于 Linux（`bwrap`）与 macOS（Seatbelt）的 `os-sandbox` 模式。

`@anthropic-ai/sandbox-runtime` 的 `SandboxManager` 为单进程单例，且在 Windows Alpha 后端（`srt-win`）下会在初始化阶段确定 `allowWrite` 并在 `reset()` 后出于性能设计保留根目录的 NTFS ACL。我们决定由 Sandbox Manager 为每条受限 Shell 命令拉起独立的包内 Node worker 子进程（通过 IPC 传递规则、流式输出、取消信号与网络审批回调），且只调用上游 SRT 公开接口，绝不自行通过 `icacls` 或 Windows API 修改磁盘 ACL。

若阶段 1 实测证实上游 `srt-win` 无法在命令结束后可靠撤销临时目录写权限，我们直接按设计方案在 Windows 平台关闭 Shell 单次目录扩权（`TemporaryWriteRoot`），保留文件级单次授权与明确的会话级目录授权。

## Considered Options

- **在 Pi 主进程复用同一个 `SandboxManager` 单例**：无法在单条命令间可靠隔离临时可写目录与规则快照，且容易受上游 per-exec 覆写限制影响。
- **插件在 `reset()` 后自行操作 Windows NTFS ACL 强制撤销**：风险过高，容易破坏用户原有目录权限继承，违背“不自研 Windows 隔离后端”的首版边界。
- **将独立执行器编译为 Go/Rust 二进制**：引入额外语言与跨平台分发构建链，收益不足以抵消维护成本。

## Consequences

- 每条受限 Shell 命令会承担额外的 Node worker 启动和 SRT 初始化开销（将在阶段 1 实测记录）。
- Windows 平台的 Shell 单次扩权能力取决于阶段 1 上游实测结果，不达标时须在平台能力矩阵与文档中明示降级行为。
