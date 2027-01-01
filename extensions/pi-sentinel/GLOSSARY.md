# Pi Sentinel

Pi Sentinel 是面向 Pi 编码代理的工作区权限与沙箱扩展，在宿主机真实文件系统之上提供可审计、可撤销的读写与命令执行边界。

## Language

### 模式与生命周期

**Permission Mode (`PermissionMode`)**:
控制当前 **Pi Session** 权限边界的会话级约束级别，取值为 `read-only`、`workspace-write` 或 `full-access`。
_Avoid_: 安全级别、运行模式、沙箱开关

**Restricted Mode**:
`read-only` 与 `workspace-write` 两种由插件强制执行策略判定和沙箱隔离的 **Permission Mode**。
_Avoid_: 安全模式、保护模式

**Pi Session (`PiSession`)**:
用户在 Pi 中进行的一次持续对话与工作上下文，承载当前 **Permission Mode**、**Workspace** 与会话级 **Approval Grant**。
_Avoid_: 对话、聊天会话、单称“会话”

**Shell Protection Mode (`ShellProtectionMode`)**:
Shell 入口的防护机制，按平台默认为 `approval-only`（Windows：零宿主机/ACL 污染，内置文件/搜索工具仍强制受控，模型非只读 Shell 走逐条交互审批）或 `os-sandbox`（Linux / macOS：每条受限 Shell 运行在独立 SRT 内核沙箱内）。
_Avoid_: 沙箱开关、平台模式

**Sandbox Execution (`SandboxExecution`)**:
在 `os-sandbox` 模式下为单条受限 Shell 命令创建的独立隔离执行生命周期，绑定命令启动时生效的规则快照并在命令结束时回收。
_Avoid_: SRT 会话、子进程会话、单称“会话”

### 路径与范围

**Workspace (`Workspace`)**:
当前 **Pi Session** 在 `workspace-write` 模式下默认可直接写入的 **Workspace Root** 集合，由启动根目录和会话内手动添加的额外目录组成。
_Avoid_: 项目目录、白名单目录

**Workspace Root (`WorkspaceRoot`)**:
**Workspace** 中的单个真实目录成员，分为不可移除的启动根目录与用户手动添加的额外根目录。
_Avoid_: 项目根、挂载目录

**Temporary Write Root (`TemporaryWriteRoot`)**:
在 `os-sandbox` 模式下单条受限 Shell 命令在 **Workspace** 之外额外申请并获批的已有目录，仅对本次 **Sandbox Execution** 生效，不加入 **Workspace**。
_Avoid_: 临时工作区、额外工作区

**Hard-Protected Path (`HardProtectedPath`)**:
在任何 **Restricted Mode** 下不可被用户配置或 **Approval Grant** 覆写的受保护位置（如插件自身目录与规则存储位置）。
_Avoid_: 系统目录、内部目录

### 策略与授权

**Policy Rule (`PolicyRule`)**:
由插件内置或用户级配置声明的持久化约束条目，包含拒绝规则与运行时例外，优先级高于 **Workspace** 与 **Approval Grant**。
_Avoid_: 授权规则、白名单规则

**Approval Grant (`ApprovalGrant`)**:
用户在交互审批中明确授予的放行决定，按有效期分为单次、会话和项目永久三种范围，绑定具体的操作类型与真实目标。
_Avoid_: 规则、白名单、放行策略

**Unmanaged Tool (`UnmanagedTool`)**:
会话中已加载但未由本插件接管的第三方扩展或 MCP 工具，在 **Restricted Mode** 下默认拦截，仅可在明确非沙箱风险提示后经用户审批放行。
_Avoid_: 外部工具、未知工具、不安全工具

**Policy Version (`PolicyVersion`)**:
单调递增的会话策略修订号，每当 **Permission Mode**、**Workspace**、**Policy Rule** 或 **Approval Grant** 变更时递增，用于校验待批或待执行决定是否仍然有效。
_Avoid_: 配置版本、状态版本号

**Project Key (`ProjectKey`)**:
规范化后的启动根目录真实路径，用于跨 **Pi Session** 隔离不同项目的永久 **Approval Grant**。
_Avoid_: 项目 ID、仓库标识

**Approval Queue (`ApprovalQueue`)**:
串行呈现交互审批请求的队列，确保并发工具调用逐个审批、不共用同一次决定。
_Avoid_: 弹窗队列、审批锁

**Runtime Exception (`RuntimeException`)**:
受限模式下为保障命令行工具正常运行而显式声明的受控可写例外（如单次 **Sandbox Execution** 的隔离临时目录），并在 `/permissions` 中公开列出。
_Avoid_: 临时白名单、系统例外

**Sandbox Health (`SandboxHealth`)**:
在 `os-sandbox` 模式下沙箱后端的当前可用状态，取值为 `ready`、`uninitialized`、`unavailable` 或 `cleanup-dirty`；非 `ready` 状态下受限 Shell 一律拦截。Windows 的 `approval-only` 模式不依赖 OS 沙箱后端。
_Avoid_: 沙箱开关、运行状态
