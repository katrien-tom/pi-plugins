import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import type { AuditRecorder } from "../core/audit-log.ts";
import type { PermissionManager } from "../core/permission-manager.ts";
import type { RuntimeExceptionEntry, ShellProtectionMode } from "../core/types.ts";
import type { SandboxRunner } from "../sandbox/types.ts";

export interface DiscoveredUnmanagedTool {
  readonly name: string;
  readonly namespace?: string;
}

export interface SentinelCommandDependencies {
  readonly permissionManager: PermissionManager;
  readonly auditRecorder: AuditRecorder;
  readonly getCurrentCwd: () => string;
  readonly homeDir: string;
  readonly platform: NodeJS.Platform;
  readonly shellProtectionMode: ShellProtectionMode;
  readonly sandboxRunner: SandboxRunner | undefined;
  readonly getUncontrolledEntries: () => readonly string[];
  readonly getDiscoveredUnmanagedTools: () => readonly DiscoveredUnmanagedTool[];
}

export function formatRuntimeException(entry: RuntimeExceptionEntry): string {
  switch (entry.kind) {
    case "isolated-temp-dir":
      return `单次命令隔离临时目录（于 ${entry.baseDir} 下独立创建并覆写 TEMP/TMP/TMPDIR，结束后自动清理；不含宿主机全局临时目录）`;
    case "local-binding":
      return "本地端口监听 (allowLocalBinding: true，由用户 config.json 显式开启)";
    default: {
      const _exhaustive: never = entry;
      return String(_exhaustive);
    }
  }
}

export function computeHealthSeverity(
  deps: SentinelCommandDependencies,
): "normal" | "warning" | "error" {
  const pm = deps.permissionManager;
  const health = pm.getStorageHealth();
  const sandboxHealth =
    deps.shellProtectionMode === "os-sandbox"
      ? (deps.sandboxRunner?.getStatus().health ?? "unavailable")
      : undefined;
  const hasUncontrolled = deps.getUncontrolledEntries().length > 0;
  if (pm.isConfigLocked() || sandboxHealth === "cleanup-dirty") {
    return "error";
  }
  if (
    health.approvals.status === "corrupted" ||
    hasUncontrolled ||
    pm.getMode() === "full-access" ||
    (sandboxHealth !== undefined && sandboxHealth !== "ready")
  ) {
    return "warning";
  }
  return "normal";
}

export function formatStatusBarText(deps: SentinelCommandDependencies): {
  readonly text: string;
  readonly severity: "normal" | "warning" | "error";
} {
  const pm = deps.permissionManager;
  const health = pm.getStorageHealth();
  const mode = pm.getMode();
  const wsCount = pm.getWorkspaceRootEntries().length;
  const uncontrolled = deps.getUncontrolledEntries();

  const configCorrupted = pm.isConfigLocked();
  const approvalsCorrupted = health.approvals.status === "corrupted";
  const hasUncontrolled = uncontrolled.length > 0;
  const severity = computeHealthSeverity(deps);

  let shellSegment: string;
  if (deps.shellProtectionMode === "approval-only") {
    shellSegment = hasUncontrolled
      ? `shell:unprotected(${uncontrolled.join(",")})`
      : "shell:approval";
  } else {
    const sandboxHealth = deps.sandboxRunner?.getStatus().health ?? "unavailable";
    // Never display `sandbox:ready` when any Shell entry failed takeover.
    shellSegment = hasUncontrolled
      ? `sandbox:unprotected(${uncontrolled.join(",")})[backend:${sandboxHealth}]`
      : `sandbox:${sandboxHealth}`;
  }
  const baseSegments = [mode, ...(wsCount > 1 ? [`ws:${wsCount}`] : []), shellSegment];
  const base = baseSegments.join(" · ");

  if (configCorrupted) {
    // Only show LOCKED in Restricted Mode; full-access disables restrictions so never imply a lock.
    const prefix = mode === "full-access" ? "WARN" : "LOCKED";
    const filesLabel = approvalsCorrupted
      ? "config.json + approvals.json corrupted"
      : "config.json corrupted";
    return {
      text: `${prefix} [${filesLabel}] · ${base}`,
      severity,
    };
  }
  if (approvalsCorrupted) {
    return {
      text: `WARN [approvals.json corrupted] · ${base}`,
      severity,
    };
  }
  if (hasUncontrolled) {
    return {
      text: `WARN [未受保护:${uncontrolled.join(",")}] · ${base}`,
      severity,
    };
  }
  return {
    text: `sentinel:${base}`,
    severity,
  };
}

export function refreshStatusBar(
  ctx: ExtensionContext,
  deps: SentinelCommandDependencies,
): void {
  const { text, severity } = formatStatusBarText(deps);
  const styled =
    severity === "error" && ctx.ui?.theme?.fg
      ? ctx.ui.theme.fg("error", text)
      : severity === "warning" && ctx.ui?.theme?.fg
        ? ctx.ui.theme.fg("warning", text)
        : text;
  ctx.ui?.setStatus("pi-sentinel", styled);
}

export function notifyStorageHealthIssues(
  ctx: ExtensionContext,
  permissionManager: PermissionManager,
): void {
  const health = permissionManager.getStorageHealth();
  if (health.config.status === "corrupted") {
    ctx.ui?.notify(
      `Pi Sentinel FAIL-CLOSED: config.json 损坏 (${health.config.filePath}: ${health.config.error})，受限模式已锁定写操作、沙箱与未接管工具 (UnmanagedTool)，请修复配置。`,
      "error",
    );
  }
  if (health.approvals.status === "corrupted") {
    ctx.ui?.notify(
      `Pi Sentinel 警告: approvals.json 损坏 (${health.approvals.filePath}: ${health.approvals.error})，已忽略永久放行记录并保留原文件。`,
      "warning",
    );
  }
}
