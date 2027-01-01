import {
  createBashToolDefinition,
  createLocalBashOperations,
  createLocalPowerShellOperations,
  createPowerShellToolDefinition,
  type BashOperations,
  type ExtensionAPI,
  type ExtensionContext,
} from "@earendil-works/pi-coding-agent";
import type { ApprovalManager, AuthorizedShellWriteRoots } from "../core/approval-manager.ts";
import { type AuditRecorder, prepareAuditCommand } from "../core/audit-log.ts";
import type { PermissionManager } from "../core/permission-manager.ts";
import {
  type ApprovalUiPort,
  PermissionDeniedError,
  type ShellEntryKind,
  type ShellProtectionMode,
} from "../core/types.ts";
import {
  formatSandboxBlockedError,
  formatSandboxRemediation,
  type SandboxRunner,
} from "../sandbox/types.ts";

export interface DefaultShellToolsOverride {
  readonly bash?: ReturnType<typeof createBashToolDefinition>;
  readonly powershell?: ReturnType<typeof createPowerShellToolDefinition>;
}

export interface ShellToolsContext {
  readonly pi: ExtensionAPI;
  readonly registerManagedTool: ExtensionAPI["registerTool"];
  readonly unmanagedShellToolName: (name: string) => void;
  readonly permissionManager: PermissionManager;
  readonly approvalManager: ApprovalManager;
  readonly auditRecorder: AuditRecorder;
  readonly shellProtectionMode: ShellProtectionMode;
  readonly sandboxRunner: SandboxRunner | undefined;
  readonly getCurrentCwd: () => string;
  readonly normalizeCtx: (ctx: any) => { readonly effectiveCwd: string; readonly effectiveCtx: any };
  readonly createUiPort: (ctx: ExtensionContext | undefined) => ApprovalUiPort;
  readonly getLastUiCtx: () => ExtensionContext | undefined;
  readonly onContextSeen: (ctx: ExtensionContext | undefined) => void;
  readonly refreshStatusBarForCtx: (ctx: ExtensionContext | undefined) => void;
  readonly withApprovalsStatusRefresh: <T>(
    ctx: ExtensionContext | undefined,
    task: () => Promise<T>,
  ) => Promise<T>;
  readonly defaultShellTools?: DefaultShellToolsOverride;
}

function extendShellToolParameters(
  baseSchema: any,
  shellProtectionMode: ShellProtectionMode,
): any {
  const baseProps =
    baseSchema && typeof baseSchema === "object" && baseSchema.properties
      ? baseSchema.properties
      : {};
  return {
    ...(baseSchema && typeof baseSchema === "object"
      ? baseSchema
      : { type: "object", required: ["command"] }),
    properties: {
      ...baseProps,
      ...(shellProtectionMode === "os-sandbox"
        ? {
            writeRoots: {
              type: "array",
              items: { type: "string" },
              description:
                "Optional existing directories outside the active Workspace that this command needs write access to (requires user approval; never disables sandbox).",
            },
          }
        : {}),
      reason: {
        type: "string",
        description:
          shellProtectionMode === "os-sandbox"
            ? "Optional explanation for why extra writeRoots are requested (shown to the user for reference only)."
            : "Optional explanation for why this command is requested (shown to the user for reference only).",
      },
    },
  };
}

function normalizeWriteRootsParam(raw: unknown): readonly string[] {
  if (raw === undefined || raw === null) {
    return [];
  }
  if (!Array.isArray(raw)) {
    throw new PermissionDeniedError({
      effect: "deny",
      reason: "Permission denied: shell writeRoots parameter must be an array of directory paths.",
    });
  }
  return raw.map((item) => {
    if (typeof item !== "string") {
      throw new PermissionDeniedError({
        effect: "deny",
        reason: "Permission denied: every shell writeRoots entry must be a string path.",
      });
    }
    return item;
  });
}

export function registerShellTools(deps: ShellToolsContext): ReadonlySet<string> {
  const {
    pi,
    registerManagedTool,
    unmanagedShellToolName,
    permissionManager,
    approvalManager,
    auditRecorder,
    shellProtectionMode,
    sandboxRunner,
    getCurrentCwd,
    normalizeCtx,
    createUiPort,
    getLastUiCtx,
    onContextSeen,
    refreshStatusBarForCtx,
    withApprovalsStatusRefresh,
    defaultShellTools,
  } = deps;

  const refreshSandboxHealthUi = (ctx?: ExtensionContext) => {
    if (!sandboxRunner) return;
    const uiCtx = ctx ?? getLastUiCtx();
    if (!uiCtx) return;
    refreshStatusBarForCtx(uiCtx);
    const status = sandboxRunner.getStatus();
    if (status.health === "cleanup-dirty") {
      const remediation = formatSandboxRemediation("cleanup-dirty");
      uiCtx.ui?.notify(
        `Pi Sentinel 沙箱异常 (cleanup-dirty): ${status.reason ?? "清理状态异常"}，受限 Shell 已锁定。${remediation ? ` ${remediation}` : ""}`,
        "error",
      );
    }
  };

  const createSandboxedShellOperations = (
    shell: ShellEntryKind,
    optionsForCall?: {
      readonly getUiCtx?: () => ExtensionContext | undefined;
      readonly writeRootsAuth?: AuthorizedShellWriteRoots;
    },
  ): BashOperations => ({
    exec: async (command, execCwd, execOpts) => {
      const preDecision = permissionManager.evaluateShellExecution(
        shell,
        optionsForCall?.writeRootsAuth?.temporaryWriteRoots,
      );
      if (preDecision.effect === "deny") {
        throw new PermissionDeniedError({ effect: "deny", reason: preDecision.reason });
      }
      if (preDecision.effect === "allow-unrestricted") {
        const fallbackOps =
          shell === "powershell"
            ? createLocalPowerShellOperations()
            : createLocalBashOperations();
        return fallbackOps.exec(command, execCwd, execOpts);
      }

      if (!sandboxRunner) {
        throw new Error(
          formatSandboxBlockedError({
            health: "unavailable",
            reason: "未配置 OS 沙箱后端",
          }),
        );
      }

      const prevHealth = sandboxRunner.getStatus().health;
      let runResult;
      try {
        runResult = await sandboxRunner.runCommand({
          shell,
          command,
          cwd: execCwd,
          // Deferred policy evaluation inside the serial queue so queued commands never run with stale policy
          policy: () => {
            if (optionsForCall?.writeRootsAuth) {
              approvalManager.assertShellWriteRootsActive(optionsForCall.writeRootsAuth);
            }
            const liveDecision = permissionManager.evaluateShellExecution(
              shell,
              optionsForCall?.writeRootsAuth?.temporaryWriteRoots,
            );
            if (liveDecision.effect !== "allow-sandboxed") {
              throw new PermissionDeniedError({
                effect: "deny",
                reason:
                  liveDecision.effect === "deny"
                    ? liveDecision.reason
                    : `PermissionMode changed while shell "${shell}" was queued; please re-run command.`,
              });
            }
            return liveDecision.policy;
          },
          onData: execOpts.onData,
          onAskNetwork: async (host, port, executionSignal) => {
            const uiCtx = optionsForCall?.getUiCtx?.() ?? getLastUiCtx();
            return withApprovalsStatusRefresh(uiCtx, () =>
              approvalManager.authorizeNetworkAccess({
                host,
                port,
                command,
                uiPort: createUiPort(uiCtx),
                ...(executionSignal
                  ? { signal: executionSignal }
                  : execOpts.signal
                    ? { signal: execOpts.signal }
                    : {}),
              }),
            );
          },
          ...(execOpts.signal ? { signal: execOpts.signal } : {}),
          ...(execOpts.timeout !== undefined ? { timeoutSeconds: execOpts.timeout } : {}),
          ...(execOpts.env ? { env: execOpts.env } : {}),
        });
      } finally {
        if (sandboxRunner.getStatus().health !== prevHealth) {
          refreshSandboxHealthUi(optionsForCall?.getUiCtx?.());
        }
      }

      if (execOpts.signal?.aborted || runResult.aborted) {
        throw new Error("aborted");
      }
      if (runResult.timedOut) {
        throw new Error(`timeout:${execOpts.timeout ?? 0}`);
      }
      return { exitCode: runResult.exitCode };
    },
  });

  const registerShellTool = (
    shell: "bash" | "powershell",
    createDefault: () => ReturnType<typeof createBashToolDefinition>,
    createRestricted: (ops: BashOperations) => ReturnType<typeof createBashToolDefinition>,
  ): void => {
    const defaultTool = createDefault();
    registerManagedTool({
      ...(defaultTool as any),
      parameters: extendShellToolParameters(defaultTool.parameters, shellProtectionMode),
      defaultActive: false,
      async execute(toolCallId: any, params: any, signal: any, onUpdate: any, ctx: any) {
        onContextSeen(ctx);
        const { effectiveCwd, effectiveCtx } = normalizeCtx(ctx);

        if (shellProtectionMode === "approval-only") {
          const reason = typeof params?.reason === "string" ? params.reason : undefined;
          await approvalManager.authorizeUnsandboxedShellCommand({
            shell,
            command: String(params?.command ?? ""),
            cwd: effectiveCwd,
            ...(reason !== undefined ? { reason } : {}),
            uiPort: createUiPort(ctx),
            ...(signal ? { signal } : {}),
          });
          return defaultTool.execute(
            toolCallId,
            {
              command: params.command,
              ...(params.timeout !== undefined ? { timeout: params.timeout } : {}),
            },
            signal,
            onUpdate,
            effectiveCtx,
          );
        }

        if (!sandboxRunner) {
          throw new Error(
            formatSandboxBlockedError({
              health: "unavailable",
              reason: "未配置 OS 沙箱后端",
            }),
          );
        }

        // Pause before policy/approval checks if a mid-execution policy switch is coordinating
        await sandboxRunner.awaitIfPaused(signal);

        const decision = permissionManager.evaluateShellExecution(shell);
        const commandStr = String(params?.command ?? "");
        const commandFields = prepareAuditCommand(commandStr);
        if (decision.effect === "deny") {
          await auditRecorder.emit({
            event: "shell.command",
            outcome: "deny",
            tool: shell,
            cwd: effectiveCwd,
            ...commandFields,
            decisionSource: "policy",
            reason: decision.reason,
          });
          throw new PermissionDeniedError({ effect: "deny", reason: decision.reason });
        }
        if (decision.effect === "allow-unrestricted") {
          await auditRecorder.emit({
            event: "shell.command",
            outcome: "allow",
            tool: shell,
            cwd: effectiveCwd,
            ...commandFields,
            decisionSource: "full-access",
            reason: decision.reason,
          });
          return defaultTool.execute(toolCallId, params, signal, onUpdate, effectiveCtx);
        }

        // Fail-closed on unhealthy SandboxHealth BEFORE prompting for writeRoots so we never
        // show a dialog or save a session grant for a command that cannot run.
        if (sandboxRunner.getStatus().health === "uninitialized") {
          await sandboxRunner.initialize();
          refreshStatusBarForCtx(effectiveCtx);
        }
        const sandboxStatus = sandboxRunner.getStatus();
        if (sandboxStatus.health !== "ready") {
          const reason = formatSandboxBlockedError(sandboxStatus);
          await auditRecorder.emit({
            event: "shell.command",
            outcome: "deny",
            tool: shell,
            cwd: effectiveCwd,
            ...commandFields,
            decisionSource: "sandbox-unhealthy",
            reason,
            details: { sandboxHealth: sandboxStatus.health },
          });
          throw new Error(reason);
        }

        const requestedWriteRoots = normalizeWriteRootsParam(params?.writeRoots);
        const reason = typeof params?.reason === "string" ? params.reason : undefined;
        let writeRootsAuth: AuthorizedShellWriteRoots | undefined;

        if (requestedWriteRoots.length > 0) {
          writeRootsAuth = await approvalManager.authorizeShellWriteRoots({
            shell,
            command: commandStr,
            cwd: effectiveCwd,
            writeRoots: requestedWriteRoots,
            ...(reason !== undefined ? { reason } : {}),
            singleCommandWriteRootsSupported: sandboxRunner.supportsSingleCommandWriteRoots(),
            uiPort: createUiPort(ctx),
            ...(signal ? { signal } : {}),
          });
        }

        await auditRecorder.emit({
          event: "shell.command",
          outcome: "allow",
          tool: shell,
          cwd: effectiveCwd,
          ...commandFields,
          decisionSource: "os-sandbox",
          ...(requestedWriteRoots.length > 0
            ? {
                details: {
                  requestedWriteRootsCount: requestedWriteRoots.length,
                  temporaryWriteRootsCount: writeRootsAuth?.temporaryWriteRoots.length ?? 0,
                },
              }
            : {}),
        });

        const perCallRestricted = createRestricted(
          createSandboxedShellOperations(shell, {
            getUiCtx: () => ctx,
            ...(writeRootsAuth ? { writeRootsAuth } : {}),
          }),
        );
        try {
          return await perCallRestricted.execute(
            toolCallId,
            {
              command: params.command,
              ...(params.timeout !== undefined ? { timeout: params.timeout } : {}),
            },
            signal,
            onUpdate,
            effectiveCtx,
          );
        } catch (error) {
          if (error instanceof PermissionDeniedError) {
            await auditRecorder.emit({
              event: "shell.command",
              outcome: "deny",
              tool: shell,
              cwd: effectiveCwd,
              ...commandFields,
              decisionSource: "queued-policy-invalidated",
              reason: error.decision.reason,
            });
          }
          throw error;
        }
      },
    });
  };

  const uncontrolledEntries = new Set<string>();
  const initialCwd = getCurrentCwd();

  try {
    registerShellTool(
      "bash",
      () => defaultShellTools?.bash ?? createBashToolDefinition(initialCwd),
      (ops) => createBashToolDefinition(initialCwd, { operations: ops }),
    );
  } catch {
    unmanagedShellToolName("bash");
    uncontrolledEntries.add("bash");
  }

  try {
    registerShellTool(
      "powershell",
      () => defaultShellTools?.powershell ?? createPowerShellToolDefinition(initialCwd),
      (ops) => createPowerShellToolDefinition(initialCwd, { operations: ops }),
    );
  } catch {
    unmanagedShellToolName("powershell");
    uncontrolledEntries.add("powershell");
  }

  try {
    pi.on("user_bash", async (event, ctx) => {
      onContextSeen(ctx);
      const decision = permissionManager.evaluateShellExecution("user-bash");
      const commandFields = prepareAuditCommand(String(event.command ?? ""));
      const eventCwd = event.cwd || ctx.cwd || getCurrentCwd();
      const userBashDetails = { excludeFromContext: Boolean(event.excludeFromContext) };
      if (decision.effect === "deny") {
        return {
          operations: {
            exec: async () => {
              await auditRecorder.emit({
                event: "shell.command",
                outcome: "deny",
                tool: "user-bash",
                cwd: eventCwd,
                ...commandFields,
                decisionSource: "policy",
                reason: decision.reason,
                details: userBashDetails,
              });
              throw new PermissionDeniedError({ effect: "deny", reason: decision.reason });
            },
          },
        };
      }
      if (shellProtectionMode === "approval-only" || decision.effect === "allow-unrestricted") {
        await auditRecorder.emit({
          event: "shell.command",
          outcome: "allow",
          tool: "user-bash",
          cwd: eventCwd,
          ...commandFields,
          decisionSource:
            decision.effect === "allow-unrestricted" ? "full-access" : "user-bash:local",
          details: userBashDetails,
        });
        return undefined;
      }
      await auditRecorder.emit({
        event: "shell.command",
        outcome: "allow",
        tool: "user-bash",
        cwd: eventCwd,
        ...commandFields,
        decisionSource: "user-bash:os-sandbox",
        details: userBashDetails,
      });
      return { operations: createSandboxedShellOperations("user-bash", { getUiCtx: () => ctx }) };
    });
  } catch {
    uncontrolledEntries.add("!");
    uncontrolledEntries.add("!!");
  }

  return uncontrolledEntries;
}
