# 三层单向解耦架构（核心层零外部运行时依赖）

Pi Sentinel 需要同时对接 Pi 扩展 API、宿主机文件系统以及 Anthropic Sandbox Runtime（SRT）。我们决定采用 `core/` → `sandbox/` / `pi/` 的三层单向解耦结构，使 `core/`（Permission Manager、Workspace Manager、路径解析与安全校验、Approval 状态机）完全不依赖 `@earendil-works/pi-coding-agent` 和 `@anthropic-ai/sandbox-runtime`，所有外部交互通过接口注入。

这样做的代价是增加一层适配接口定义，但可以保证 Permission Manager 是唯一的策略决策入口，同时让路径判定、TOCTOU 复核、模式切换与授权状态机在无 Pi / 无 SRT 的环境下独立完成单元测试。

## Considered Options

- **四模块平铺并直接调用 Pi / SRT API**：初期代码更少，但决策逻辑会与 TUI 事件钩子和 SRT 生命周期紧耦合，核心权限用例难以脱离真实沙箱环境做快速回归测试。
