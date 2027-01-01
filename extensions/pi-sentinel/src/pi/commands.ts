import type { ExtensionAPI, ExtensionCommandContext } from "@earendil-works/pi-coding-agent";
import { formatApprovalGrantTarget } from "../core/permission-manager.ts";
import type { PermissionMode, RuntimeExceptionEntry, StorageHealth } from "../core/types.ts";
import { formatSandboxRemediation } from "../sandbox/types.ts";
import {
  computeHealthSeverity,
  formatRuntimeException,
  refreshStatusBar,
  type DiscoveredUnmanagedTool,
  type SentinelCommandDependencies,
} from "./status-bar.ts";

export {
  formatStatusBarText,
  notifyStorageHealthIssues,
  refreshStatusBar,
  type DiscoveredUnmanagedTool,
  type SentinelCommandDependencies,
} from "./status-bar.ts";

const formatGrantTarget = formatApprovalGrantTarget;

const CLEAR_CANCEL_OPTION = "取消";
const CLEAR_SESSION_OPTION = "清除本次会话的全部授权";
const CLEAR_PERMANENT_OPTION = "清除当前项目的全部永久授权…";
const RECOVER_OPTION = "执行自检与恢复 (/permissions recover)";
const COORD_WAIT_OPTION = "等待当前命令结束并清理完成后应用";
const COORD_CANCEL_OPTION = "立即取消当前命令并待清理完成后应用";
const COORD_ABORT_MUTATION_OPTION = "放弃本次策略变更";

const MODE_MENU_LABELS: Readonly<Record<PermissionMode, string>> = {
  "workspace-write": "workspace-write — 默认：项目内直接写，项目外审批",
  "read-only": "read-only — 只读：所有文件写入都需审批",
  "full-access": "full-access — 无限制：本次会话停用所有拦截（需二次确认）",
};

async function coordinatePolicyMutation<T>(
  actionLabel: string,
  ctx: ExtensionCommandContext,
  deps: SentinelCommandDependencies,
  applyMutation: () => Promise<T> | T,
): Promise<{ readonly applied: true; readonly value: T } | { readonly applied: false }> {
  const sandboxRunner = deps.sandboxRunner;
  if (!sandboxRunner || !sandboxRunner.isExecutionActive()) {
    return { applied: true, value: await applyMutation() };
  }

  // Pause new incoming restricted Shell commands until active command cleanup finishes & policy updates
  const resumeNewExecutions = sandboxRunner.pauseNewExecutions();
  try {
    if (!ctx.hasUI) {
      ctx.ui.notify(
        `当前有受限 Shell 正在执行，已暂停接收新命令，等待清理完成后应用「${actionLabel}」…`,
        "warning",
      );
      await sandboxRunner.waitForActiveExecution();
      return { applied: true, value: await applyMutation() };
    }

    const picked = await ctx.ui.select(
      `当前有受限 Shell 命令正在执行，已暂停接收新的受限 Shell 命令。\n请在当前命令清理完成后再应用「${actionLabel}」：`,
      [COORD_WAIT_OPTION, COORD_CANCEL_OPTION, COORD_ABORT_MUTATION_OPTION],
      { blockedKind: "permission" },
    );

    if (picked === COORD_CANCEL_OPTION) {
      ctx.ui.notify("正在取消当前受限 Shell 命令并等待沙箱清理完成…", "warning");
      await sandboxRunner.cancelActiveExecution();
      return { applied: true, value: await applyMutation() };
    }

    if (picked === COORD_WAIT_OPTION) {
      ctx.ui.notify("正在等待当前受限 Shell 命令结束并清理完成…", "info");
      await sandboxRunner.waitForActiveExecution();
      return { applied: true, value: await applyMutation() };
    }

    ctx.ui.notify(`已放弃「${actionLabel}」，恢复正常调度。`, "info");
    return { applied: false };
  } finally {
    resumeNewExecutions();
    refreshStatusBar(ctx, deps);
  }
}

function unquoteArg(raw: string): string {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2)
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function splitFirstToken(input: string): { readonly head: string; readonly rest: string } {
  const trimmed = input.trim();
  if (!trimmed) {
    return { head: "", rest: "" };
  }
  const spaceIdx = trimmed.search(/\s/);
  if (spaceIdx === -1) {
    return { head: trimmed, rest: "" };
  }
  return {
    head: trimmed.slice(0, spaceIdx),
    rest: trimmed.slice(spaceIdx + 1).trim(),
  };
}

function buildPermissionsSummaryText(deps: SentinelCommandDependencies): string {
  const pm = deps.permissionManager;
  const mode = pm.getMode();
  const storage = pm.getStorageHealth();
  const roots = pm.getWorkspaceRootEntries();
  const sessionShellRoots = pm.listActiveSessionShellWriteRoots();
  const uncontrolled = deps.getUncontrolledEntries();
  const unmanagedTools = deps.getDiscoveredUnmanagedTools();

  const writableLines: string[] = [];
  if (mode === "full-access") {
    writableLines.push("  - <当前按系统账号权限执行，插件限制已停用>");
  } else if (pm.isConfigLocked()) {
    writableLines.push("  - <已锁定：config.json 损坏，禁止所有写入>");
  } else {
    if (mode === "read-only") {
      writableLines.push("  - <只读模式：所有文件写入均需审批>");
    } else {
      for (const r of roots) {
        writableLines.push(
          `  - ${r.canonicalPath} (${r.source === "startup" ? "启动目录" : "手动添加"})`,
        );
      }
    }
    for (const grant of sessionShellRoots) {
      writableLines.push(
        `  - ${grant.canonicalRoot} (本次会话仅限 Shell，不加入工作区，id: ${grant.id})`,
      );
    }
  }
  const writableSummary = writableLines.join("\n");

  const shellProtectionLines: string[] = [];
  const runtimeExceptionLines: string[] = [];

  if (deps.shellProtectionMode === "approval-only") {
    const autoReadOnly = pm.isAutoAllowSafeReadOnlyShellCommandsEnabled() ? "已开启" : "已关闭";
    const extraSafe = pm.getExtraSafeReadOnlyShellCommands();
    shellProtectionLines.push(
      `Shell 防护 : approval-only（只读安全命令自动放行：${autoReadOnly}；其余需审批；! / !! 直接放行）`,
    );
    if (extraSafe.length > 0) {
      shellProtectionLines.push(`自定义免审 : ${extraSafe.join(" | ")}`);
    }
  } else {
    const sandbox = deps.sandboxRunner?.getStatus() ?? {
      health: "unavailable" as const,
      reason: "未配置沙箱后端",
    };
    const sandboxDisplay = `${sandbox.health}${sandbox.reason ? ` (${sandbox.reason})` : ""}`;
    const remediationText = formatSandboxRemediation(sandbox.health);
    const remediation = remediationText ? `修复指引   : ${remediationText}` : undefined;
    const runtimeExceptionEntries: readonly RuntimeExceptionEntry[] = [
      ...(deps.sandboxRunner?.getRuntimeExceptions() ?? []),
      ...(pm.isLocalBindingAllowed() ? [{ kind: "local-binding" as const }] : []),
    ];
    const runtimeExceptions = runtimeExceptionEntries.map(formatRuntimeException);

    shellProtectionLines.push(
      `沙箱状态   : ${sandboxDisplay}`,
      ...(remediation ? [remediation] : []),
      ...(!deps.sandboxRunner?.supportsSingleCommandWriteRoots()
        ? ["Shell 扩权 : 仅支持本次会话的目录授权（不支持单次目录扩权）"]
        : []),
      ...(pm.isLocalBindingAllowed()
        ? ["本地端口监听 : 已开启（config.json allowLocalBinding: true）"]
        : []),
    );
    if (runtimeExceptions.length > 0) {
      runtimeExceptionLines.push(
        "运行时例外:",
        ...runtimeExceptions.map((e) => `  - ${e}`),
      );
    }
  }

  const configStatusLabel =
    storage.config.status === "corrupted"
      ? `损坏：${storage.config.error}`
      : storage.config.status === "ok"
        ? "已加载"
        : "未创建，使用默认配置";
  const configLines = [
    `配置文件   : ${storage.config.filePath}（${configStatusLabel}）`,
    ...(storage.config.status === "corrupted"
      ? ["  -> 执行 /permissions recover 可重载已修复的配置，或经交互确认备份并重置"]
      : []),
  ];

  const auditPath = deps.auditRecorder.filePath;
  const auditLine = auditPath
    ? `审计日志   : ${auditPath}（${pm.isAuditLogEnabled() ? "已开启" : "已关闭"}）`
    : undefined;

  const lines: string[] = [
    "Pi Sentinel 权限状态",
    `当前模式   : ${mode}`,
    ...shellProtectionLines,
    ...configLines,
    ...(auditLine ? [auditLine] : []),
    "可写目录:",
    writableSummary,
    ...runtimeExceptionLines,
  ];

  if (uncontrolled.length > 0) {
    lines.push(
      "⚠ 未受控入口（未受保护）:",
      ...uncontrolled.map((e) => `  - ${e}`),
    );
  }

  if (unmanagedTools.length > 0) {
    const unmanagedHeading =
      mode === "full-access"
        ? "第三方/MCP 工具（不在沙箱约束范围内；当前为 full-access 模式，未拦截）:"
        : pm.isConfigLocked()
          ? "第三方/MCP 工具（不在沙箱约束范围内；当前配置损坏已锁定，直接拒绝）:"
          : "第三方/MCP 工具（不在沙箱约束范围内，受限模式下默认拦截审批）:";
    lines.push(
      unmanagedHeading,
      ...unmanagedTools.map((t) =>
        t.namespace ? `  - ${t.name} [${t.namespace}]` : `  - ${t.name}`,
      ),
    );
  }

  if (storage.approvals.status === "corrupted") {
    lines.push(
      `⚠ 授权文件损坏 (approvals.json): ${storage.approvals.filePath} -> ${storage.approvals.error}（修复或移走后可执行 /permissions recover 重新加载）`,
    );
  }

  return lines.join("\n");
}

function parseModeArg(raw: string): PermissionMode | undefined {
  const trimmed = raw.trim().toLowerCase();
  if (trimmed === "read-only" || trimmed === "workspace-write" || trimmed === "full-access") {
    return trimmed;
  }
  return undefined;
}

async function applyModeSwitch(
  targetMode: PermissionMode,
  ctx: ExtensionCommandContext,
  deps: SentinelCommandDependencies,
): Promise<void> {
  const pm = deps.permissionManager;
  const prevMode = pm.getMode();
  if (targetMode === prevMode) {
    ctx.ui.notify(`当前已处于 ${targetMode} 模式。`, "info");
    return;
  }

  if (targetMode === "full-access") {
    if (!ctx.hasUI) {
      const reason = "拒绝切换：仅支持在交互界面中经二次确认切换到 full-access 模式。";
      await deps.auditRecorder.emit({
        event: "policy.mode_change",
        outcome: "deny",
        decisionSource: "no-ui",
        reason,
        details: { from: prevMode, to: targetMode },
      });
      ctx.ui.notify(reason, "error");
      return;
    }
    const confirmed = await ctx.ui.confirm(
      "确认切换到 full-access 模式",
      [
        "进入 full-access 后，插件对文件、Shell 命令、网络与未接管工具 (UnmanagedTool) 的所有限制均将停用。",
        "该模式仅对当前 Pi Session 生效，重启、切换 Pi Session 或重载后将自动恢复默认 workspace-write 模式。",
        "确认进入 full-access？",
      ].join("\n"),
      { blockedKind: "permission" },
    );
    if (!confirmed) {
      await deps.auditRecorder.emit({
        event: "policy.mode_change",
        outcome: "cancelled",
        decisionSource: "user-cancelled",
        details: { from: prevMode, to: targetMode },
      });
      ctx.ui.notify(`已取消切换到 full-access，继续保持 ${pm.getMode()} 模式。`, "info");
      return;
    }
  }

  const outcome = await coordinatePolicyMutation(
    `切换 PermissionMode 为 ${targetMode}`,
    ctx,
    deps,
    () => {
      pm.setMode(targetMode);
    },
  );
  if (!outcome.applied) {
    await deps.auditRecorder.emit({
      event: "policy.mode_change",
      outcome: "cancelled",
      decisionSource: "coordination-aborted",
      details: { from: prevMode, to: targetMode },
    });
    return;
  }
  await deps.auditRecorder.emit({
    event: "policy.mode_change",
    outcome: "applied",
    details: { from: prevMode, to: targetMode },
  });
  refreshStatusBar(ctx, deps);
  ctx.ui.notify(
    `已切换 PermissionMode 为 ${targetMode} (PolicyVersion: ${pm.getPolicyVersion()})。`,
    targetMode === "full-access" ? "warning" : "info",
  );
}

async function runRecoveryAndNotify(
  ctx: ExtensionCommandContext,
  deps: SentinelCommandDependencies,
): Promise<void> {
  const pm = deps.permissionManager;
  const wasConfigLocked = pm.isConfigLocked();

  // 1. Safe reload of config.json and approvals.json (preserves current Pi Session state)
  let health: StorageHealth;
  try {
    const outcome = await coordinatePolicyMutation("重新加载配置", ctx, deps, () =>
      pm.reloadConfig(),
    );
    if (!outcome.applied) {
      return;
    }
    health = outcome.value;
    refreshStatusBar(ctx, deps);
    await deps.auditRecorder.emit({
      event: "config.reload",
      outcome: health.config.status === "corrupted" ? "error" : "applied",
      target: health.config.filePath,
      ...(health.config.status === "corrupted" ? { reason: health.config.error } : {}),
      details: { configStatus: health.config.status, approvalsStatus: health.approvals.status },
    });
  } catch (error) {
    refreshStatusBar(ctx, deps);
    ctx.ui.notify(error instanceof Error ? error.message : String(error), "error");
    return;
  }

  // 2. On os-sandbox platforms (Linux / macOS), also run sandbox self-check and residual cleanup
  let sandboxStatus:
    | Awaited<ReturnType<NonNullable<SentinelCommandDependencies["sandboxRunner"]>["runRecoveryCheck"]>>
    | undefined;
  let sandboxError: string | undefined;
  if (deps.shellProtectionMode === "os-sandbox" && deps.sandboxRunner) {
    try {
      sandboxStatus = await deps.sandboxRunner.runRecoveryCheck();
      refreshStatusBar(ctx, deps);
      await deps.auditRecorder.emit({
        event: "sandbox.recover",
        outcome: sandboxStatus.health === "ready" ? "applied" : "error",
        ...(sandboxStatus.reason ? { reason: sandboxStatus.reason } : {}),
        details: { sandboxHealth: sandboxStatus.health },
      });
    } catch (error) {
      refreshStatusBar(ctx, deps);
      sandboxError = error instanceof Error ? error.message : String(error);
    }
  }

  // 3. If config.json is still corrupted after reload, never silently overwrite (ADR-0005);
  //    in interactive mode, guide the user through explicit confirmed backup + reset.
  if (health.config.status === "corrupted") {
    const sandboxSuffix = sandboxError
      ? `；沙箱恢复异常 (${sandboxError})`
      : sandboxStatus
        ? sandboxStatus.health === "ready"
          ? "；沙箱自检已通过 (SandboxHealth: ready)"
          : `；沙箱自检未通过 (SandboxHealth: ${sandboxStatus.health}${sandboxStatus.reason ? `: ${sandboxStatus.reason}` : ""})`
        : "";

    if (!ctx.hasUI) {
      const reason = `config.json 仍存在错误 (${health.config.filePath}: ${health.config.error})，受限模式继续保持 Fail-Closed 锁定；无交互界面无法重置配置，已保留原文件${sandboxSuffix}。`;
      await deps.auditRecorder.emit({
        event: "config.reset",
        outcome: "deny",
        target: health.config.filePath,
        decisionSource: "no-ui",
        reason,
      });
      ctx.ui.notify(reason, "error");
      return;
    }

    const confirmed = await ctx.ui.confirm(
      "config.json 仍存在错误 — 确认备份并重置？",
      [
        `目标配置文件：${health.config.filePath}`,
        `错误原因：${health.config.error}`,
        "",
        "重置前会将当前损坏的 config.json 原样备份为同目录下的 .bak 文件，然后写入默认空配置（schemaVersion: 1）。",
        "注意：原损坏文件中自定义的所有 denyRead / denyWrite / denyDomains 规则不会自动迁移，重置后需按需手动恢复。",
        "确认继续重置？（取消将保留原文件并继续锁定）",
      ].join("\n"),
      { blockedKind: "permission" },
    );
    if (!confirmed) {
      await deps.auditRecorder.emit({
        event: "config.reset",
        outcome: "cancelled",
        target: health.config.filePath,
        decisionSource: "user-cancelled",
      });
      ctx.ui.notify(
        `已取消重置 config.json，受限模式继续保持 Fail-Closed 锁定${sandboxSuffix}。`,
        "warning",
      );
      return;
    }

    try {
      const resetOutcome = await coordinatePolicyMutation("显式重置 config.json", ctx, deps, () =>
        pm.resetConfig(),
      );
      if (!resetOutcome.applied) {
        return;
      }
      const { backupFilePath, storageHealth } = resetOutcome.value;
      refreshStatusBar(ctx, deps);
      await deps.auditRecorder.emit({
        event: "config.reset",
        outcome: storageHealth.config.status === "corrupted" ? "error" : "applied",
        target: health.config.filePath,
        ...(storageHealth.config.status === "corrupted"
          ? { reason: storageHealth.config.error }
          : {}),
        details: {
          ...(backupFilePath ? { backupFilePath } : {}),
          configStatus: storageHealth.config.status,
        },
      });
      if (storageHealth.config.status === "corrupted") {
        ctx.ui.notify(
          `重置后重新加载 config.json 仍失败 (${storageHealth.config.error})，继续保持 Fail-Closed 锁定${sandboxSuffix}。`,
          "error",
        );
        return;
      }
      const notifyType =
        sandboxError || sandboxStatus?.health === "cleanup-dirty" ? "error" : "warning";
      ctx.ui.notify(
        `已显式重置 config.json 并解除 Fail-Closed 锁定${backupFilePath ? `（原文件已备份至 ${backupFilePath}）` : ""} (PolicyVersion: ${pm.getPolicyVersion()})${sandboxSuffix}。`,
        notifyType,
      );
    } catch (error) {
      refreshStatusBar(ctx, deps);
      ctx.ui.notify(error instanceof Error ? error.message : String(error), "error");
    }
    return;
  }

  // 4. Config reload succeeded — summarize config, approvals, and sandbox status
  const approvalsWarning =
    health.approvals.status === "corrupted"
      ? `；但 approvals.json 仍损坏 (${health.approvals.filePath}: ${health.approvals.error})`
      : "";

  if (deps.shellProtectionMode !== "os-sandbox" || !deps.sandboxRunner) {
    const configMsg = wasConfigLocked
      ? `已重新加载 config.json，Fail-Closed 锁定已解除 (PolicyVersion: ${pm.getPolicyVersion()})`
      : `已重新加载配置，当前状态正常（approval-only 模式无需 OS 沙箱恢复，PolicyVersion: ${pm.getPolicyVersion()}）`;
    ctx.ui.notify(`${configMsg}${approvalsWarning}。`, approvalsWarning ? "warning" : "info");
    return;
  }

  if (sandboxError) {
    ctx.ui.notify(`已重新加载配置，但沙箱自检失败：${sandboxError}${approvalsWarning}。`, "error");
    return;
  }

  if (sandboxStatus?.health === "ready") {
    const configMsg = wasConfigLocked
      ? "已重新加载 config.json 并解除 Fail-Closed 锁定，"
      : "已重新加载配置，";
    ctx.ui.notify(
      `${configMsg}沙箱自检与清理通过，SandboxHealth 为 ready，受限 Shell 已就绪${approvalsWarning}。`,
      approvalsWarning ? "warning" : "info",
    );
    return;
  }

  const currentHealth = sandboxStatus?.health ?? "unavailable";
  const remediation = formatSandboxRemediation(currentHealth);
  ctx.ui.notify(
    `已重新加载配置，但沙箱自检未通过，当前 SandboxHealth 仍为 ${currentHealth}${sandboxStatus?.reason ? ` (${sandboxStatus.reason})` : ""}。${remediation ? ` ${remediation}` : ""}${approvalsWarning}`,
    currentHealth === "cleanup-dirty" ? "error" : "warning",
  );
}

async function revokeAndNotify(
  grantId: string,
  ctx: ExtensionCommandContext,
  deps: SentinelCommandDependencies,
): Promise<void> {
  if (!deps.permissionManager.hasGrantById(grantId)) {
    ctx.ui.notify(`未找到授权记录 "${grantId}"。`, "warning");
    return;
  }
  try {
    const outcome = await coordinatePolicyMutation(`撤销授权 ${grantId}`, ctx, deps, () =>
      deps.permissionManager.revokeGrantById(grantId),
    );
    if (!outcome.applied) {
      return;
    }
    const result = outcome.value;
    refreshStatusBar(ctx, deps);
    if (!result.revoked) {
      ctx.ui.notify(`未找到授权记录 "${grantId}"。`, "warning");
      return;
    }
    await deps.auditRecorder.emit({
      event: "approval.revoke",
      outcome: "applied",
      scope: result.scope,
      grantId: result.grant.id,
      target: formatGrantTarget(result.grant),
      details: { kind: result.grant.kind },
    });
    ctx.ui.notify(
      `已撤销 [${result.scope}] 授权: ${formatGrantTarget(result.grant)}（不会回滚已发生的文件改动）。`,
      "info",
    );
  } catch (error) {
    refreshStatusBar(ctx, deps);
    ctx.ui.notify(error instanceof Error ? error.message : String(error), "error");
  }
}

async function removeWorkspaceRootAndNotify(
  targetRaw: string,
  ctx: ExtensionCommandContext,
  deps: SentinelCommandDependencies,
): Promise<void> {
  const pm = deps.permissionManager;
  try {
    const effectiveCwd = ctx.cwd || deps.getCurrentCwd();
    // Validate target is removable BEFORE pausing/coordinating active Shell execution
    const validated = await pm.validateRemovableWorkspaceRoot(targetRaw, effectiveCwd);
    const outcome = await coordinatePolicyMutation(
      `移除工作区目录 (${validated.canonicalPath})`,
      ctx,
      deps,
      () => pm.removeWorkspaceRoot(validated.canonicalPath, effectiveCwd),
    );
    if (!outcome.applied) {
      return;
    }
    const { removed, remainingGrantsUnderRoot } = outcome.value;
    await deps.auditRecorder.emit({
      event: "workspace.remove",
      outcome: "applied",
      target: removed.canonicalPath,
      details: { remainingGrantsCount: remainingGrantsUnderRoot.length },
    });
    refreshStatusBar(ctx, deps);
    const lines = [`已从工作区移除: ${removed.canonicalPath}（不会回滚已发生的文件改动）`];
    if (remainingGrantsUnderRoot.length > 0) {
      lines.push("提示：以下独立授权仍可能对该目录内文件生效：");
      for (const grant of remainingGrantsUnderRoot) {
        lines.push(
          `  - [${grant.scope}] ${grant.kind} ${formatGrantTarget(grant)} (id: ${grant.id})`,
        );
      }
    }
    ctx.ui.notify(lines.join("\n"), remainingGrantsUnderRoot.length > 0 ? "warning" : "info");
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    await deps.auditRecorder.emit({
      event: "workspace.remove",
      outcome: "deny",
      target: targetRaw,
      reason: message,
    });
    ctx.ui.notify(message, "error");
  }
}

async function clearSessionGrantsAndNotify(
  ctx: ExtensionCommandContext,
  deps: SentinelCommandDependencies,
): Promise<void> {
  const outcome = await coordinatePolicyMutation("清除本次会话授权", ctx, deps, () => {
    deps.permissionManager.clearSessionGrants();
  });
  if (!outcome.applied) {
    return;
  }
  await deps.auditRecorder.emit({
    event: "approval.clear",
    outcome: "applied",
    scope: "session",
  });
  refreshStatusBar(ctx, deps);
  ctx.ui.notify("已清除本次会话的全部授权（不会回滚已发生的文件改动）。", "info");
}

async function clearPermanentGrantsAndNotify(
  ctx: ExtensionCommandContext,
  deps: SentinelCommandDependencies,
): Promise<void> {
  const pm = deps.permissionManager;
  if (!ctx.hasUI) {
    const reason = "拒绝操作：清除项目永久授权必须在交互界面经二次确认。";
    await deps.auditRecorder.emit({
      event: "approval.clear",
      outcome: "deny",
      scope: "permanent",
      decisionSource: "no-ui",
      reason,
    });
    ctx.ui.notify(reason, "error");
    return;
  }
  const confirmed = await ctx.ui.confirm(
    "确认清除当前项目永久授权",
    [
      `项目路径: ${pm.getProjectKey()}`,
      "将从 approvals.json 中移除当前项目的全部永久授权（不影响其他项目，也不会回滚已发生的文件改动）。",
      "确认清除？",
    ].join("\n"),
    { blockedKind: "permission" },
  );
  if (!confirmed) {
    await deps.auditRecorder.emit({
      event: "approval.clear",
      outcome: "cancelled",
      scope: "permanent",
      decisionSource: "user-cancelled",
    });
    ctx.ui.notify("已取消清除永久授权。", "info");
    return;
  }
  try {
    const outcome = await coordinatePolicyMutation("清除当前项目永久授权", ctx, deps, () =>
      pm.clearPermanentGrantsForCurrentProject(),
    );
    if (!outcome.applied) {
      return;
    }
    const count = outcome.value;
    await deps.auditRecorder.emit({
      event: "approval.clear",
      outcome: "applied",
      scope: "permanent",
      details: { count },
    });
    refreshStatusBar(ctx, deps);
    ctx.ui.notify(
      `已清除当前项目的 ${count} 条永久授权（不会回滚已发生的文件改动）。`,
      "info",
    );
  } catch (error) {
    refreshStatusBar(ctx, deps);
    ctx.ui.notify(error instanceof Error ? error.message : String(error), "error");
  }
}

export function registerSentinelCommands(
  pi: ExtensionAPI,
  deps: SentinelCommandDependencies,
): void {
  const pm = deps.permissionManager;

  pi.registerCommand("permissions", {
    description:
      "查看权限状态、切换模式或执行恢复/配置重载: /permissions [read-only | workspace-write | full-access | recover]",
    handler: async (args, ctx) => {
      const trimmed = args.trim();
      if (trimmed) {
        const lower = trimmed.toLowerCase();
        if (lower === "recover") {
          await runRecoveryAndNotify(ctx, deps);
          return;
        }
        const requestedMode = parseModeArg(trimmed);
        if (!requestedMode) {
          ctx.ui.notify(
            `无效参数 "${trimmed}"。用法: /permissions [read-only | workspace-write | full-access | recover]`,
            "error",
          );
          return;
        }
        await applyModeSwitch(requestedMode, ctx, deps);
        return;
      }

      const summary = buildPermissionsSummaryText(deps);
      const sandboxNeedsRecovery =
        deps.shellProtectionMode === "os-sandbox" &&
        deps.sandboxRunner !== undefined &&
        deps.sandboxRunner.getStatus().health !== "ready";
      const storage = pm.getStorageHealth();
      const needsRecovery =
        pm.isConfigLocked() ||
        storage.approvals.status === "corrupted" ||
        sandboxNeedsRecovery;
      const severity = computeHealthSeverity(deps);
      const notifyType = severity === "normal" ? "info" : severity;
      ctx.ui.notify(summary, notifyType);

      if (!ctx.hasUI) {
        return;
      }

      const currentMode = pm.getMode();
      const allModes: PermissionMode[] = ["read-only", "workspace-write", "full-access"];
      const keepLabel = `保持当前 (${currentMode})`;
      const modeByLabel = new Map<string, PermissionMode>(
        allModes
          .filter((m) => m !== currentMode)
          .map((m) => [MODE_MENU_LABELS[m], m] as const),
      );
      const options = [
        keepLabel,
        ...(needsRecovery ? [RECOVER_OPTION] : []),
        ...modeByLabel.keys(),
      ];
      const selectTitle = needsRecovery ? "切换权限模式或执行恢复" : "切换权限模式";
      const picked = await ctx.ui.select(selectTitle, options, {
        blockedKind: "permission",
      });
      if (!picked || picked === keepLabel) {
        return;
      }
      if (picked === RECOVER_OPTION) {
        await runRecoveryAndNotify(ctx, deps);
        return;
      }
      const nextMode = modeByLabel.get(picked) ?? parseModeArg(picked);
      if (nextMode) {
        await applyModeSwitch(nextMode, ctx, deps);
      }
    },
  });

  pi.registerCommand("workspace", {
    description: "查看或管理本次会话的可写工作区目录: /workspace [add <目录> | remove <目录>]",
    handler: async (args, ctx) => {
      const { head, rest } = splitFirstToken(args);
      const sub = head.toLowerCase();

      if (!sub) {
        const roots = pm.getWorkspaceRootEntries();
        const lines = [
          `当前工作区 (${roots.length} 个目录):`,
          ...roots.map(
            (r) =>
              `  - ${r.canonicalPath} [${r.source === "startup" ? "启动目录" : "手动添加"}]`,
          ),
        ];
        ctx.ui.notify(lines.join("\n"), "info");

        const manualRoots = roots.filter((r) => r.source === "manual");
        if (!ctx.hasUI || manualRoots.length === 0) {
          return;
        }
        const closeLabel = "关闭";
        const removeEntries = manualRoots.map((r) => ({
          canonicalPath: r.canonicalPath,
          label: `[移除] ${r.canonicalPath}`,
        }));
        const picked = await ctx.ui.select(
          "选择要移除的额外工作区目录（启动目录不可移除；移除不会回滚已修改的文件）",
          [closeLabel, ...removeEntries.map((e) => e.label)],
          { blockedKind: "permission" },
        );
        if (!picked || picked === closeLabel) {
          return;
        }
        const chosen = removeEntries.find((e) => e.label === picked);
        if (chosen) {
          await removeWorkspaceRootAndNotify(chosen.canonicalPath, ctx, deps);
        }
        return;
      }

      if (sub === "add") {
        const targetRaw = unquoteArg(rest);
        if (!targetRaw) {
          ctx.ui.notify("用法: /workspace add <目录>", "error");
          return;
        }
        try {
          const effectiveCwd = ctx.cwd || deps.getCurrentCwd();
          const preview = await pm.previewWorkspaceRoot(targetRaw, effectiveCwd);

          if (preview.resolvedViaLink) {
            if (!ctx.hasUI) {
              ctx.ui.notify(
                `拒绝添加：目录 "${targetRaw}" 解析到不同的真实路径 "${preview.canonicalPath}"，需在交互界面确认真实路径。`,
                "error",
              );
              return;
            }
            const confirmed = await ctx.ui.confirm(
              "确认添加工作区目录（解析到真实路径）",
              [
                `输入路径: ${targetRaw}`,
                `真实路径: ${preview.canonicalPath}`,
                "确认将该真实目录加入本次会话的工作区？",
              ].join("\n"),
              { blockedKind: "permission" },
            );
            if (!confirmed) {
              await deps.auditRecorder.emit({
                event: "workspace.add",
                outcome: "cancelled",
                target: preview.canonicalPath,
                decisionSource: "user-cancelled",
              });
              ctx.ui.notify("已取消添加工作区目录。", "info");
              return;
            }
          }

          const outcome = await coordinatePolicyMutation(
            `添加工作区目录 (${preview.canonicalPath})`,
            ctx,
            deps,
            () => pm.addWorkspaceRoot(preview.canonicalPath, effectiveCwd),
          );
          if (!outcome.applied) {
            return;
          }
          const added = outcome.value;
          await deps.auditRecorder.emit({
            event: "workspace.add",
            outcome: "applied",
            target: added.canonicalPath,
            details: { resolvedViaLink: preview.resolvedViaLink },
          });
          refreshStatusBar(ctx, deps);
          const extraNote =
            pm.getMode() === "read-only" ? "（当前处于 read-only 模式，写入仍需审批）" : "";
          ctx.ui.notify(`已加入工作区: ${added.canonicalPath}${extraNote}`, "info");
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          await deps.auditRecorder.emit({
            event: "workspace.add",
            outcome: "deny",
            target: targetRaw,
            reason: message,
          });
          ctx.ui.notify(message, "error");
        }
        return;
      }

      if (sub === "remove") {
        const targetRaw = unquoteArg(rest);
        if (!targetRaw) {
          ctx.ui.notify("用法: /workspace remove <目录>", "error");
          return;
        }
        await removeWorkspaceRootAndNotify(targetRaw, ctx, deps);
        return;
      }

      ctx.ui.notify(`未知子命令 "${head}"。用法: /workspace [add <目录> | remove <目录>]`, "error");
    },
  });

  pi.registerCommand("approvals", {
    description:
      "查看、撤销或清除当前项目的授权记录: /approvals [revoke <id> | clear [session|permanent]]",
    handler: async (args, ctx) => {
      const { head, rest } = splitFirstToken(args);
      const sub = head.toLowerCase();

      if (sub === "clear") {
        let scope: "session" | "permanent" | undefined;
        const rawScope = rest.trim().toLowerCase();
        if (rawScope === "session" || rawScope === "permanent") {
          scope = rawScope;
        } else if (!rawScope) {
          if (!ctx.hasUI) {
            ctx.ui.notify("用法: /approvals clear <session | permanent>", "error");
            return;
          }
          const picked = await ctx.ui.select(
            "选择要清除的授权范围（不会回滚已发生的文件改动）",
            [CLEAR_CANCEL_OPTION, CLEAR_SESSION_OPTION, CLEAR_PERMANENT_OPTION],
            { blockedKind: "permission" },
          );
          if (picked === CLEAR_SESSION_OPTION) {
            scope = "session";
          } else if (picked === CLEAR_PERMANENT_OPTION) {
            scope = "permanent";
          } else {
            return;
          }
        } else {
          ctx.ui.notify(
            `无效范围 "${rawScope}"。用法: /approvals clear [session | permanent]`,
            "error",
          );
          return;
        }

        if (scope === "session") {
          await clearSessionGrantsAndNotify(ctx, deps);
          return;
        }
        await clearPermanentGrantsAndNotify(ctx, deps);
        return;
      }

      if (sub === "revoke") {
        const grantId = rest.trim();
        if (!grantId) {
          ctx.ui.notify("用法: /approvals revoke <id>", "error");
          return;
        }
        await revokeAndNotify(grantId, ctx, deps);
        return;
      }

      if (sub) {
        ctx.ui.notify(
          `未知子命令 "${head}"。用法: /approvals [revoke <id> | clear [session|permanent]]`,
          "error",
        );
        return;
      }

      // Default: list current project grants and offer interactive revoke or bulk clear
      const { projectKey, session, permanent } = pm.listCurrentProjectGrants();
      const storage = pm.getStorageHealth();
      const lines: string[] = [
        `当前项目授权记录 (${projectKey}):`,
        `会话授权 (${session.length}):`,
        ...(session.length > 0
          ? session.map(
              (g) => `  - [${g.id}] ${g.kind} (${g.mode}) -> ${formatGrantTarget(g)}`,
            )
          : ["  - 无"]),
        `永久授权 (${permanent.length}):`,
        ...(permanent.length > 0
          ? permanent.map(
              (g) => `  - [${g.id}] ${g.kind} (${g.mode}) -> ${formatGrantTarget(g)}`,
            )
          : ["  - 无"]),
      ];
      if (storage.approvals.status === "corrupted") {
        lines.push(
          `⚠ 授权文件损坏: ${storage.approvals.filePath} (${storage.approvals.error})`,
        );
      }
      ctx.ui.notify(
        lines.join("\n"),
        storage.approvals.status === "corrupted" ? "warning" : "info",
      );

      const allGrants = [
        ...session.map((g) => ({
          id: g.id,
          label: `[撤销 会话] ${g.kind} ${formatGrantTarget(g)} (${g.id})`,
        })),
        ...permanent.map((g) => ({
          id: g.id,
          label: `[撤销 永久] ${g.kind} ${formatGrantTarget(g)} (${g.id})`,
        })),
      ];

      if (!ctx.hasUI || allGrants.length === 0) {
        return;
      }

      const closeLabel = "关闭";
      const menuOptions = [
        closeLabel,
        ...allGrants.map((g) => g.label),
        ...(session.length > 0 ? [CLEAR_SESSION_OPTION] : []),
        ...(permanent.length > 0 ? [CLEAR_PERMANENT_OPTION] : []),
      ];
      const picked = await ctx.ui.select(
        "选择要撤销或清除的授权（不会回滚已发生的文件改动）",
        menuOptions,
        { blockedKind: "permission" },
      );
      if (!picked || picked === closeLabel) {
        return;
      }
      if (picked === CLEAR_SESSION_OPTION) {
        await clearSessionGrantsAndNotify(ctx, deps);
        return;
      }
      if (picked === CLEAR_PERMANENT_OPTION) {
        await clearPermanentGrantsAndNotify(ctx, deps);
        return;
      }
      const chosen = allGrants.find((g) => g.label === picked);
      if (chosen) {
        await revokeAndNotify(chosen.id, ctx, deps);
      }
    },
  });
}
