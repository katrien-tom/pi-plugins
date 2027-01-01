# pi-plugins

面向 [Pi 编码代理](https://github.com/earendil-works/pi)（`@earendil-works/pi-coding-agent`）的插件合集仓库，遵循 Pi 官方约定目录结构，支持一条命令安装全部插件，也可通过 `pi config` 或 `settings.json` 按需开关单个插件。

## 已包含插件

| 插件 | 类型 | 说明 | 文档 |
|---|---|---|---|
| `pi-sentinel` | Extension | 工作区权限边界与防护扩展（Windows 零宿主机/ACL 污染审批式 Shell、Linux/macOS 每命令独立 SRT OS 沙箱、未接管工具拦截、Fail-Closed 配置与 JSONL 审计日志） | [README](extensions/pi-sentinel/README.md) |

## 安装与更新

### 通过 Pi CLI 安装（推荐）

```bash
# HTTPS
pi install git:github.com/katrien-tom/pi-plugins

# 或 SSH
pi install git:git@github.com:katrien-tom/pi-plugins.git
```

更新到最新版本：

```bash
pi update --extensions
```

### 按需启用单个插件

安装后可运行 `pi config` 交互勾选要启用的插件，或在 `~/.pi/agent/settings.json` 中使用过滤器只加载指定插件，例如仅加载 `pi-sentinel`：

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

### 本地开发路径加载

克隆本仓库并安装依赖后，可直接以本地路径加载：

```bash
pnpm install
pi -e .
# 或仅试用单个扩展
pi -e ./extensions/pi-sentinel
```

## 目录结构与新增插件指南

本仓库使用 Pi 的约定目录自动发现机制，无需修改 `package.json` 的 `pi` 资源清单即可新增资源：

```text
pi-plugins/
├── package.json              # 汇总所有插件的运行时 dependencies 与开发/测试脚本
├── extensions/               # Pi 扩展（每个插件一个子目录 + index.ts，或单个 .ts 文件）
│   └── pi-sentinel/
│       ├── index.ts          # 扩展入口（自动被 Pi 发现）
│       ├── src/
│       ├── tests/
│       ├── docs/
│       └── README.md
├── skills/                   # （按需新增）Skill 目录：<name>/SKILL.md
├── prompts/                  # （按需新增）Prompt 模板：<name>.md
└── themes/                   # （按需新增）主题：<name>.json
```

新增一个扩展插件只需 3 步：

1. 在 `extensions/<plugin-name>/` 下创建插件目录并提供入口 `index.ts`（或直接放单文件 `extensions/<plugin-name>.ts`）。
2. 如插件有新的运行时第三方依赖，添加到仓库根目录的 [`package.json`](package.json) 的 `dependencies` 中（Pi 在 `pi install git:...` 时只安装仓库根目录的 `dependencies`；Pi 宿主包如 `@earendil-works/pi-coding-agent` 留在 `peerDependencies`，不要放入 `dependencies`）。
3. 在 `extensions/<plugin-name>/tests/` 中补充测试并更新本 README 的插件列表。

## 开发与验证

需要 Node.js `>= 22.19.0` 与 `pnpm`：

```bash
pnpm install
pnpm run typecheck
pnpm test
```

## License

[MIT](LICENSE)
