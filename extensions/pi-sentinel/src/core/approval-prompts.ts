import { isLoopbackHost } from "./network-utils.ts";
import { getPathLib, sameCanonicalPath } from "./path-utils.ts";
import type { PermissionMode, ShellWriteRootCandidate } from "./types.ts";

function isDirectSamePath(
  requestedPath: string,
  canonicalTarget: string,
  platform: NodeJS.Platform,
): boolean {
  const pathLib = getPathLib(platform);
  if (!pathLib.isAbsolute(requestedPath)) {
    return false;
  }
  if (/(?:^|[\\/])\.\.(?:$|[\\/])/.test(requestedPath)) {
    return false;
  }
  return sameCanonicalPath(requestedPath, canonicalTarget, platform);
}

const MAX_INPUT_SUMMARY_LENGTH = 240;
const MAX_SUMMARY_DEPTH = 4;

// Strip ANSI CSI/OSC escape sequences and C0/C1 control characters so untrusted tool arguments
// cannot corrupt or obscure security warning banners in TUI dialogs.
export function sanitizeForDialogText(raw: string): string {
  return raw
    .replace(/\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g, "")
    .replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, "")
    .replace(/\u001b[@-Z\\-_]/g, "")
    .replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function serializeValueSafely(
  value: unknown,
  ancestors: WeakSet<object>,
  depth: number,
): unknown {
  if (
    value === null ||
    typeof value === "boolean" ||
    typeof value === "number" ||
    typeof value === "string"
  ) {
    return value;
  }
  if (typeof value === "bigint") {
    return `${value.toString()}n`;
  }
  if (typeof value === "undefined") {
    return "[undefined]";
  }
  if (typeof value === "function") {
    return `[Function${value.name ? ` ${value.name}` : ""}]`;
  }
  if (typeof value === "symbol") {
    return value.toString();
  }
  if (typeof value !== "object") {
    return String(value);
  }
  if (ancestors.has(value)) {
    return "[Circular]";
  }
  if (depth >= MAX_SUMMARY_DEPTH) {
    return Array.isArray(value) ? `[Array(${value.length})]` : "[Object]";
  }

  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => serializeValueSafely(item, ancestors, depth + 1));
    }
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>)) {
      try {
        out[key] = serializeValueSafely(
          (value as Record<string, unknown>)[key],
          ancestors,
          depth + 1,
        );
      } catch {
        out[key] = "[Unreadable]";
      }
    }
    return out;
  } finally {
    // Remove on exit so DAGs (shared non-circular references) are preserved rather than mislabelled [Circular].
    ancestors.delete(value);
  }
}

export function summarizeToolInput(input: unknown): string {
  if (input === undefined || input === null) {
    return "(无参数)";
  }
  if (typeof input === "object" && !Array.isArray(input) && Object.keys(input).length === 0) {
    return "(无参数)";
  }

  let serialized: string;
  try {
    const safeSnapshot = serializeValueSafely(input, new WeakSet<object>(), 0);
    const json = JSON.stringify(safeSnapshot);
    serialized = typeof json === "string" ? json : String(safeSnapshot);
  } catch {
    serialized =
      typeof input === "object" && input !== null
        ? `{${Object.keys(input as Record<string, unknown>).join(", ")}}`
        : String(input);
  }

  const cleaned = sanitizeForDialogText(serialized);
  if (!cleaned) {
    return "(无参数)";
  }
  if (cleaned.length <= MAX_INPUT_SUMMARY_LENGTH) {
    return cleaned;
  }
  return `${cleaned.slice(0, MAX_INPUT_SUMMARY_LENGTH - 3)}...`;
}

export function buildFileWritePromptTitle(params: {
  readonly toolName: "write" | "edit";
  readonly mode: PermissionMode;
  readonly workspaceRoots: readonly string[];
  readonly requestedPath: string;
  readonly canonicalTarget: string;
  readonly platform?: NodeJS.Platform;
}): string {
  const platform = params.platform ?? process.platform;
  const header =
    params.mode === "read-only" ? "只读模式下请求写入文件" : "请求写入工作区外的文件";
  const impact = params.toolName === "edit" ? "仅修改这一个文件" : "仅写入这一个文件";
  const pathLines = isDirectSamePath(params.requestedPath, params.canonicalTarget, platform)
    ? [`目标文件   ${params.canonicalTarget}`]
    : [`请求路径   ${params.requestedPath}`, `实际目标   ${params.canonicalTarget}`];

  return [
    header,
    "",
    `工具       ${params.toolName}`,
    `工作区     ${params.workspaceRoots.join(", ")}`,
    ...pathLines,
    `影响       ${impact}`,
  ].join("\n");
}

export function buildShellWriteRootsPromptTitle(params: {
  readonly shell: "bash" | "powershell";
  readonly mode: PermissionMode;
  readonly cwd: string;
  readonly command: string;
  readonly roots: readonly ShellWriteRootCandidate[];
  readonly reason?: string;
  readonly singleCommandWriteRootsSupported: boolean;
  readonly platform?: NodeJS.Platform;
}): string {
  const platform = params.platform ?? process.platform;
  const rootsLines = params.roots.map((r) =>
    isDirectSamePath(r.requestedPath, r.canonicalRoot, platform)
      ? `  - ${r.canonicalRoot}`
      : `  - ${sanitizeForDialogText(r.requestedPath)} -> ${r.canonicalRoot}`,
  );
  const scopeNote = params.singleCommandWriteRootsSupported
    ? "仅本次命令或本次会话（仅限 Shell，不加入工作区，不可永久保存）"
    : "当前平台仅支持本次会话的 Shell 目录授权（不支持单次目录扩权，不加入工作区，不可永久保存）";

  return [
    "请求为受限 Shell 扩权写入额外目录",
    "",
    `工具       ${params.shell}`,
    `当前模式   ${params.mode}`,
    `工作目录   ${sanitizeForDialogText(params.cwd)}`,
    `完整命令   ${sanitizeForDialogText(params.command)}`,
    "额外可写目录:",
    ...rootsLines,
    ...(params.reason
      ? [`原因（仅供参考） ${sanitizeForDialogText(params.reason)}`]
      : []),
    `有效期     ${scopeNote}`,
  ].join("\n");
}

export function buildNetworkPromptTitle(params: {
  readonly targetKey: string;
  readonly host: string;
  readonly command: string;
  readonly mode: PermissionMode;
  readonly timeoutMs: number;
}): string {
  const loopbackTag = isLoopbackHost(params.host) ? "（本机回环地址）" : "";
  const timeoutSecs = Math.max(1, Math.round(params.timeoutMs / 1000));
  return [
    `沙箱内命令请求联网访问${loopbackTag}`,
    "",
    `目标主机   ${params.targetKey}`,
    `当前模式   ${params.mode}`,
    `来源命令   ${sanitizeForDialogText(params.command)}`,
    "授权范围   仅限此精确 host:port（不含子域名、其他端口或重定向目标）",
    `超时限制   ${timeoutSecs} 秒内无响应将自动拒绝`,
  ].join("\n");
}

export function buildShellCommandPromptTitle(params: {
  readonly shell: "bash" | "powershell";
  readonly mode: PermissionMode;
  readonly cwd: string;
  readonly command: string;
  readonly reason?: string;
}): string {
  return [
    "请求执行本机 Shell 命令（无沙箱隔离）",
    "⚠ 注意：命令及其子进程将以当前系统权限直接运行",
    "",
    `工具       ${params.shell}`,
    `当前模式   ${params.mode}`,
    `工作目录   ${sanitizeForDialogText(params.cwd)}`,
    `完整命令   ${sanitizeForDialogText(params.command)}`,
    ...(params.reason
      ? [`原因（仅供参考） ${sanitizeForDialogText(params.reason)}`]
      : []),
  ].join("\n");
}

export function buildUnmanagedToolPromptTitle(params: {
  readonly toolName: string;
  readonly mode: PermissionMode;
  readonly inputSummary: string;
}): string {
  return [
    "请求调用第三方/MCP 工具",
    "⚠ 注意：该工具不受沙箱保护，无法限制其文件读写、子进程或网络访问",
    "",
    `工具       ${sanitizeForDialogText(params.toolName)}`,
    `当前模式   ${params.mode}`,
    `参数摘要   ${params.inputSummary}`,
  ].join("\n");
}
