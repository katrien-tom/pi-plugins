import {
  type AuditRecorder,
  prepareAuditCommand,
} from "./audit-log.ts";
import {
  buildFileWritePromptTitle,
  buildNetworkPromptTitle,
  buildShellCommandPromptTitle,
  buildShellWriteRootsPromptTitle,
  buildUnmanagedToolPromptTitle,
  summarizeToolInput,
} from "./approval-prompts.ts";
import { ApprovalQueue, runWithTimeout } from "./approval-queue.ts";
import { sameCanonicalPath } from "./path-utils.ts";
import type { PermissionManager } from "./permission-manager.ts";
import {
  type ApprovalUiPort,
  type FileIdentity,
  PermissionDeniedError,
  type PolicyDecision,
} from "./types.ts";

const OPTION_DENY = "拒绝";
const OPTION_ONCE = "仅允许本次";
const OPTION_SESSION = "本次会话允许写入此文件";
const OPTION_PERMANENT = "记住此项目对该文件的写入授权…";
const UNMANAGED_OPTION_SESSION = "本次会话允许此工具";
const SHELL_WRITEROOT_OPTION_ONCE = "仅允许本次命令";
const SHELL_WRITEROOT_OPTION_SESSION = "本次会话允许 Shell 写入这些目录";
const SHELL_CMD_OPTION_ONCE = "仅允许本次执行";
const SHELL_CMD_OPTION_SESSION = "本次会话允许执行此精确命令";
const NETWORK_OPTION_ONCE = "仅允许本次连接";
const NETWORK_OPTION_SESSION = "本次会话允许此 host:port";
const NETWORK_OPTION_PERMANENT = "记住此项目对该 host:port 的永久联网授权…";

export const DEFAULT_NETWORK_APPROVAL_TIMEOUT_MS = 60_000;

export interface NetworkAuthorizationRequest {
  readonly host: string;
  readonly port: number | undefined;
  readonly command: string;
  readonly uiPort: ApprovalUiPort;
  readonly signal?: AbortSignal;
}

export interface NetworkAuthorizationResult {
  readonly allow: boolean;
  readonly reason?: string;
}

export interface ShellWriteRootsAuthorizationRequest {
  readonly shell: "bash" | "powershell";
  readonly command: string;
  readonly cwd: string;
  readonly writeRoots: readonly string[];
  readonly reason?: string;
  readonly singleCommandWriteRootsSupported: boolean;
  readonly uiPort: ApprovalUiPort;
  readonly signal?: AbortSignal;
}

export interface AuthorizedShellWriteRoots {
  readonly temporaryWriteRoots: readonly string[];
  readonly invalidationVersion: number;
}

export interface UnsandboxedShellCommandAuthorizationRequest {
  readonly shell: "bash" | "powershell";
  readonly command: string;
  readonly cwd: string;
  readonly reason?: string;
  readonly uiPort: ApprovalUiPort;
  readonly signal?: AbortSignal;
}

export interface UnmanagedToolAuthorizationRequest {
  readonly toolName: string;
  readonly input: Record<string, unknown> | undefined;
  readonly uiPort: ApprovalUiPort;
  readonly signal?: AbortSignal;
}

export type UnmanagedToolAuthorizationResult =
  | { readonly allowed: true }
  | { readonly allowed: false; readonly reason: string };

export interface FileWriteAuthorizationRequest {
  readonly toolName: "write" | "edit";
  readonly requestedPath: string;
  readonly normalizedTargetPath: string;
  readonly cwd: string;
  readonly uiPort: ApprovalUiPort;
  readonly signal?: AbortSignal;
}

export interface AuthorizedFileWrite {
  readonly canonicalTarget: string;
  /** Parent directories frozen at authorization time (canonical target parent + distinct logical parent if symlinked). */
  readonly approvedParentDirs: readonly string[];
  readonly expectedIdentity?: FileIdentity;
  readonly invalidationVersion: number;
  readonly unrestricted?: boolean;
}

function sameFileIdentity(a: FileIdentity | undefined, b: FileIdentity | undefined): boolean {
  if (a === undefined && b === undefined) {
    return true;
  }
  if (a === undefined || b === undefined) {
    return false;
  }
  return a.dev === b.dev && a.ino === b.ino;
}

function sameCanonicalPathList(
  a: readonly string[],
  b: readonly string[],
  platform: NodeJS.Platform,
): boolean {
  if (a.length !== b.length) {
    return false;
  }
  return a.every((entry, idx) => sameCanonicalPath(entry, b[idx]!, platform));
}

function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) {
    throw new Error("Operation aborted");
  }
}

export interface ApprovalManagerOptions {
  readonly permissionManager: PermissionManager;
  readonly platform?: NodeJS.Platform;
  readonly networkApprovalTimeoutMs?: number;
  readonly auditRecorder?: AuditRecorder;
}

type PermanentConfirmOutcome =
  | { readonly confirmed: true }
  | { readonly confirmed: false; readonly reason: "cancelled" | "aborted" | "timeout" };

/**
 * Coordinates interactive approval prompts through a single serial ApprovalQueue,
 * enforcing PolicyVersion checks, secondary confirmations for permanent grants,
 * and post-approval target identity re-verification.
 */
export class ApprovalManager {
  private readonly permissionManager: PermissionManager;
  private readonly platform: NodeJS.Platform;
  private readonly networkApprovalTimeoutMs: number;
  private readonly auditRecorder: AuditRecorder | undefined;
  private readonly queue = new ApprovalQueue();

  constructor(options: ApprovalManagerOptions) {
    this.permissionManager = options.permissionManager;
    this.platform = options.platform ?? process.platform;
    this.networkApprovalTimeoutMs =
      options.networkApprovalTimeoutMs ?? DEFAULT_NETWORK_APPROVAL_TIMEOUT_MS;
    this.auditRecorder = options.auditRecorder;
  }

  private async confirmPermanentGrant(params: {
    readonly targetLabel: string;
    readonly title: string;
    readonly buildMessage: (projectKey: string, approvalsFilePath: string) => string;
    readonly uiPort: ApprovalUiPort;
    readonly signal: AbortSignal | undefined;
    readonly deadlineAt?: number;
  }): Promise<PermanentConfirmOutcome> {
    this.permissionManager.assertCanSavePermanentApproval(params.targetLabel);
    const health = this.permissionManager.getStorageHealth();
    const message = params.buildMessage(
      this.permissionManager.getProjectKey(),
      health.approvals.filePath,
    );

    if (params.deadlineAt !== undefined) {
      const remainingMs = params.deadlineAt - Date.now();
      if (remainingMs <= 0) {
        return { confirmed: false, reason: "timeout" };
      }
      const outcome = await runWithTimeout(remainingMs, params.signal, (combinedSignal) =>
        params.uiPort.confirm(params.title, message, {
          signal: combinedSignal,
          timeout: remainingMs,
          blockedKind: "permission",
        }),
      );
      if (params.signal?.aborted) {
        return { confirmed: false, reason: "aborted" };
      }
      if (outcome.timedOut) {
        return { confirmed: false, reason: "timeout" };
      }
      return outcome.value
        ? { confirmed: true }
        : { confirmed: false, reason: "cancelled" };
    }

    const confirmed = await params.uiPort.confirm(params.title, message, {
      ...(params.signal ? { signal: params.signal } : {}),
      blockedKind: "permission",
    });
    if (params.signal?.aborted) {
      return { confirmed: false, reason: "aborted" };
    }
    return confirmed ? { confirmed: true } : { confirmed: false, reason: "cancelled" };
  }

  private async buildFileWriteAuthorization(
    request: FileWriteAuthorizationRequest,
    decision: Extract<PolicyDecision, { effect: "allow" }>,
    prefrozenParents?: readonly string[],
  ): Promise<AuthorizedFileWrite> {
    const approvedParentDirs =
      prefrozenParents ??
      (await this.permissionManager.resolveApprovedParentDirs(
        request.normalizedTargetPath,
        request.cwd,
        decision.canonicalTarget,
      ));
    return {
      canonicalTarget: decision.canonicalTarget,
      approvedParentDirs,
      ...(decision.expectedIdentity ? { expectedIdentity: decision.expectedIdentity } : {}),
      invalidationVersion: this.permissionManager.getInvalidationVersion(),
      ...(decision.unrestricted ? { unrestricted: true } : {}),
    };
  }

  private async evaluateWriteStep(
    request: FileWriteAuthorizationRequest,
  ): Promise<
    | {
        readonly kind: "authorized";
        readonly auth: AuthorizedFileWrite;
        readonly decision: Extract<PolicyDecision, { effect: "allow" }>;
      }
    | { readonly kind: "ask"; readonly decision: Extract<PolicyDecision, { effect: "ask" }> }
  > {
    const decision = await this.permissionManager.evaluateFileOperation(
      "write",
      request.normalizedTargetPath,
      request.cwd,
    );

    if (decision.effect === "deny") {
      await this.auditRecorder?.emit({
        event: "file.write",
        outcome: "deny",
        tool: request.toolName,
        target: decision.canonicalTarget ?? request.requestedPath,
        cwd: request.cwd,
        decisionSource: "policy",
        reason: decision.reason,
      });
      throw new PermissionDeniedError(decision);
    }

    if (decision.effect === "allow") {
      return {
        kind: "authorized",
        auth: await this.buildFileWriteAuthorization(request, decision),
        decision,
      };
    }

    // For edit, verify target file exists before showing a misleading modification prompt
    // or risking saving a session grant for a non-existent file.
    if (request.toolName === "edit" && decision.expectedIdentity === undefined) {
      throw Object.assign(
        new Error(`Could not edit file: ${request.requestedPath}. File not found.`),
        { code: "ENOENT" },
      );
    }

    return { kind: "ask", decision };
  }

  async authorizeFileWrite(request: FileWriteAuthorizationRequest): Promise<AuthorizedFileWrite> {
    throwIfAborted(request.signal);

    const initialStep = await this.evaluateWriteStep(request);
    if (initialStep.kind === "authorized") {
      await this.auditRecorder?.emit({
        event: "file.write",
        outcome: "allow",
        tool: request.toolName,
        target: initialStep.auth.canonicalTarget,
        cwd: request.cwd,
        decisionSource: initialStep.decision.decisionSource ?? "policy",
        reason: initialStep.decision.reason,
      });
      return initialStep.auth;
    }

    return this.queue.enqueue(async () => {
      throwIfAborted(request.signal);

      // Re-evaluate once at the head of ApprovalQueue: an earlier queued request may have
      // changed PolicyVersion (e.g., granted a session approval or reloaded session).
      const beforeStep = await this.evaluateWriteStep(request);
      if (beforeStep.kind === "authorized") {
        await this.auditRecorder?.emit({
          event: "file.write",
          outcome: "allow",
          tool: request.toolName,
          target: beforeStep.auth.canonicalTarget,
          cwd: request.cwd,
          decisionSource: beforeStep.decision.decisionSource ?? "policy",
          reason: beforeStep.decision.reason,
        });
        return beforeStep.auth;
      }

      const beforePrompt = beforeStep.decision;
      if (!request.uiPort.hasUI) {
        const reason = `Permission denied: interactive approval is required to write "${beforePrompt.canonicalTarget}", but no interactive UI is available.`;
        await this.auditRecorder?.emit({
          event: "file.write",
          outcome: "deny",
          tool: request.toolName,
          target: beforePrompt.canonicalTarget,
          cwd: request.cwd,
          decisionSource: "no-ui",
          reason,
        });
        throw new PermissionDeniedError({
          effect: "deny",
          reason,
          canonicalTarget: beforePrompt.canonicalTarget,
        });
      }

      const versionBeforePrompt = this.permissionManager.getPolicyVersion();
      const targetBeforePrompt = beforePrompt.canonicalTarget;
      const identityBeforePrompt = beforePrompt.expectedIdentity;
      const parentsBeforePrompt = await this.permissionManager.resolveApprovedParentDirs(
        request.normalizedTargetPath,
        request.cwd,
        targetBeforePrompt,
      );

      const title = buildFileWritePromptTitle({
        toolName: request.toolName,
        mode: this.permissionManager.getMode(),
        workspaceRoots: this.permissionManager.getWorkspaceRoots(),
        requestedPath: request.requestedPath,
        canonicalTarget: targetBeforePrompt,
        platform: this.platform,
      });

      // Default (index 0) is always Deny; file approvals have no auto-timeout.
      const options = [OPTION_DENY, OPTION_ONCE, OPTION_SESSION, OPTION_PERMANENT] as const;
      const choice = await request.uiPort.select(title, options, {
        ...(request.signal ? { signal: request.signal } : {}),
        blockedKind: "permission",
      });

      throwIfAborted(request.signal);

      if (choice !== OPTION_ONCE && choice !== OPTION_SESSION && choice !== OPTION_PERMANENT) {
        const reason = `Permission denied: user rejected writing "${targetBeforePrompt}".`;
        await this.auditRecorder?.emit({
          event: "file.write",
          outcome: "deny",
          tool: request.toolName,
          target: targetBeforePrompt,
          cwd: request.cwd,
          decisionSource: "user-rejected",
          reason,
        });
        throw new PermissionDeniedError({
          effect: "deny",
          reason,
          canonicalTarget: targetBeforePrompt,
        });
      }

      if (choice === OPTION_PERMANENT) {
        let confirmOutcome: PermanentConfirmOutcome;
        try {
          confirmOutcome = await this.confirmPermanentGrant({
            targetLabel: targetBeforePrompt,
            title: "确认永久写入授权",
            buildMessage: (projectKey, approvalsFilePath) =>
              [
                `项目 (ProjectKey): ${projectKey}`,
                `目标文件: ${targetBeforePrompt}`,
                `保存位置: ${approvalsFilePath}`,
                "确认将此文件的写入授权永久保存到当前项目？",
              ].join("\n"),
            uiPort: request.uiPort,
            signal: request.signal,
          });
        } catch (error) {
          await this.auditRecorder?.emit({
            event: "file.write",
            outcome: "deny",
            tool: request.toolName,
            target: targetBeforePrompt,
            cwd: request.cwd,
            decisionSource: "storage-error",
            reason: error instanceof Error ? error.message : String(error),
          });
          throw error;
        }

        throwIfAborted(request.signal);
        if (!confirmOutcome.confirmed) {
          const reason = `Permission denied: user cancelled permanent approval confirmation for "${targetBeforePrompt}".`;
          await this.auditRecorder?.emit({
            event: "file.write",
            outcome: "deny",
            tool: request.toolName,
            target: targetBeforePrompt,
            cwd: request.cwd,
            decisionSource: "permanent-confirm-cancelled",
            reason,
          });
          throw new PermissionDeniedError({
            effect: "deny",
            reason,
            canonicalTarget: targetBeforePrompt,
          });
        }
      }

      // Post-approval re-verification: reject if PolicyVersion, target identity, or parent dirs changed while waiting
      if (this.permissionManager.getPolicyVersion() !== versionBeforePrompt) {
        const reason = `Permission denied: PolicyVersion changed while waiting for approval of "${targetBeforePrompt}"; approval invalidated.`;
        await this.auditRecorder?.emit({
          event: "file.write",
          outcome: "deny",
          tool: request.toolName,
          target: targetBeforePrompt,
          cwd: request.cwd,
          decisionSource: "post-approval-invalidated",
          reason,
        });
        throw new PermissionDeniedError({
          effect: "deny",
          reason,
          canonicalTarget: targetBeforePrompt,
        });
      }

      const afterPrompt = await this.permissionManager.evaluateFileOperation(
        "write",
        request.normalizedTargetPath,
        request.cwd,
      );

      if (afterPrompt.effect === "deny") {
        await this.auditRecorder?.emit({
          event: "file.write",
          outcome: "deny",
          tool: request.toolName,
          target: afterPrompt.canonicalTarget ?? targetBeforePrompt,
          cwd: request.cwd,
          decisionSource: "post-approval-invalidated",
          reason: afterPrompt.reason,
        });
        throw new PermissionDeniedError(afterPrompt);
      }

      if (!sameCanonicalPath(afterPrompt.canonicalTarget, targetBeforePrompt, this.platform)) {
        const reason = `Permission denied: target path changed while waiting for approval ("${targetBeforePrompt}" -> "${afterPrompt.canonicalTarget}"); approval invalidated.`;
        await this.auditRecorder?.emit({
          event: "file.write",
          outcome: "deny",
          tool: request.toolName,
          target: afterPrompt.canonicalTarget,
          cwd: request.cwd,
          decisionSource: "post-approval-invalidated",
          reason,
        });
        throw new PermissionDeniedError({
          effect: "deny",
          reason,
          canonicalTarget: afterPrompt.canonicalTarget,
        });
      }

      if (!sameFileIdentity(identityBeforePrompt, afterPrompt.expectedIdentity)) {
        const reason = `Permission denied: target file identity changed while waiting for approval of "${targetBeforePrompt}"; approval invalidated.`;
        await this.auditRecorder?.emit({
          event: "file.write",
          outcome: "deny",
          tool: request.toolName,
          target: targetBeforePrompt,
          cwd: request.cwd,
          decisionSource: "post-approval-invalidated",
          reason,
        });
        throw new PermissionDeniedError({
          effect: "deny",
          reason,
          canonicalTarget: targetBeforePrompt,
        });
      }

      const parentsAfterPrompt = await this.permissionManager.resolveApprovedParentDirs(
        request.normalizedTargetPath,
        request.cwd,
        targetBeforePrompt,
      );
      if (!sameCanonicalPathList(parentsBeforePrompt, parentsAfterPrompt, this.platform)) {
        const reason = `Permission denied: parent directory changed while waiting for approval of "${targetBeforePrompt}"; approval invalidated.`;
        await this.auditRecorder?.emit({
          event: "file.write",
          outcome: "deny",
          tool: request.toolName,
          target: targetBeforePrompt,
          cwd: request.cwd,
          decisionSource: "post-approval-invalidated",
          reason,
        });
        throw new PermissionDeniedError({
          effect: "deny",
          reason,
          canonicalTarget: targetBeforePrompt,
        });
      }

      let scope: "once" | "session" | "permanent" = "once";
      let grantId: string | undefined;
      if (choice === OPTION_SESSION) {
        scope = "session";
        grantId = this.permissionManager.grantSessionFileWrite(targetBeforePrompt).id;
      } else if (choice === OPTION_PERMANENT) {
        scope = "permanent";
        try {
          grantId = (await this.permissionManager.grantPermanentFileWrite(targetBeforePrompt)).id;
        } catch (error) {
          await this.auditRecorder?.emit({
            event: "file.write",
            outcome: "deny",
            tool: request.toolName,
            target: targetBeforePrompt,
            cwd: request.cwd,
            decisionSource: "storage-error",
            reason: error instanceof Error ? error.message : String(error),
          });
          throw error;
        }
      }

      await this.auditRecorder?.emit({
        event: "file.write",
        outcome: "allow",
        tool: request.toolName,
        target: targetBeforePrompt,
        cwd: request.cwd,
        decisionSource: "user-approved",
        scope,
        ...(grantId ? { grantId } : {}),
      });

      return {
        canonicalTarget: targetBeforePrompt,
        approvedParentDirs: parentsAfterPrompt,
        ...(afterPrompt.expectedIdentity ? { expectedIdentity: afterPrompt.expectedIdentity } : {}),
        invalidationVersion: this.permissionManager.getInvalidationVersion(),
      };
    });
  }

  async authorizeShellWriteRoots(
    request: ShellWriteRootsAuthorizationRequest,
  ): Promise<AuthorizedShellWriteRoots> {
    throwIfAborted(request.signal);

    const emptyAuth = (): AuthorizedShellWriteRoots => ({
      temporaryWriteRoots: [],
      invalidationVersion: this.permissionManager.getInvalidationVersion(),
    });

    if (request.writeRoots.length === 0) {
      return emptyAuth();
    }

    const evaluateRoots = async () => {
      const evaluation = await this.permissionManager.evaluateShellWriteRoots(
        request.writeRoots,
        request.cwd,
      );
      if (evaluation.effect === "deny") {
        await this.auditRecorder?.emit({
          event: "shell.write_roots",
          outcome: "deny",
          tool: request.shell,
          cwd: request.cwd,
          ...prepareAuditCommand(request.command),
          decisionSource: "policy",
          reason: evaluation.reason,
          details: { requestedRoots: [...request.writeRoots] },
        });
        throw new PermissionDeniedError({ effect: "deny", reason: evaluation.reason });
      }
      return evaluation;
    };

    const initialEval = await evaluateRoots();
    if (initialEval.effect === "allow") {
      return emptyAuth();
    }

    return this.queue.enqueue(async () => {
      throwIfAborted(request.signal);

      const beforeEval = await evaluateRoots();
      if (beforeEval.effect === "allow") {
        return emptyAuth();
      }

      if (!request.uiPort.hasUI) {
        const reason = `Permission denied: interactive approval is required for Shell writeRoots (${beforeEval.rootsNeedingApproval.map((r) => r.canonicalRoot).join(", ")}), but no interactive UI is available.`;
        await this.auditRecorder?.emit({
          event: "shell.write_roots",
          outcome: "deny",
          tool: request.shell,
          cwd: request.cwd,
          ...prepareAuditCommand(request.command),
          decisionSource: "no-ui",
          reason,
          details: { roots: beforeEval.rootsNeedingApproval.map((r) => r.canonicalRoot) },
        });
        throw new PermissionDeniedError({
          effect: "deny",
          reason,
        });
      }

      const versionBeforePrompt = this.permissionManager.getPolicyVersion();
      const targetRootsBefore = beforeEval.rootsNeedingApproval.map((r) => r.canonicalRoot);

      const title = buildShellWriteRootsPromptTitle({
        shell: request.shell,
        mode: this.permissionManager.getMode(),
        cwd: request.cwd,
        command: request.command,
        roots: beforeEval.rootsNeedingApproval,
        ...(request.reason !== undefined ? { reason: request.reason } : {}),
        singleCommandWriteRootsSupported: request.singleCommandWriteRootsSupported,
        platform: this.platform,
      });

      // Default (index 0) is always Deny; permanent grants are explicitly forbidden for Shell writeRoots.
      const options = request.singleCommandWriteRootsSupported
        ? ([OPTION_DENY, SHELL_WRITEROOT_OPTION_ONCE, SHELL_WRITEROOT_OPTION_SESSION] as const)
        : ([OPTION_DENY, SHELL_WRITEROOT_OPTION_SESSION] as const);

      const choice = await request.uiPort.select(title, options, {
        ...(request.signal ? { signal: request.signal } : {}),
        blockedKind: "permission",
      });

      throwIfAborted(request.signal);

      const allowedOnce =
        request.singleCommandWriteRootsSupported && choice === SHELL_WRITEROOT_OPTION_ONCE;
      const allowedSession = choice === SHELL_WRITEROOT_OPTION_SESSION;
      if (!allowedOnce && !allowedSession) {
        const reason = `Permission denied: user rejected Shell writeRoots (${targetRootsBefore.join(", ")}).`;
        await this.auditRecorder?.emit({
          event: "shell.write_roots",
          outcome: "deny",
          tool: request.shell,
          cwd: request.cwd,
          ...prepareAuditCommand(request.command),
          decisionSource: "user-rejected",
          reason,
          details: { roots: targetRootsBefore },
        });
        throw new PermissionDeniedError({
          effect: "deny",
          reason,
        });
      }

      if (this.permissionManager.getPolicyVersion() !== versionBeforePrompt) {
        const reason =
          "Permission denied: PolicyVersion changed while waiting for Shell writeRoots approval; approval invalidated.";
        await this.auditRecorder?.emit({
          event: "shell.write_roots",
          outcome: "deny",
          tool: request.shell,
          cwd: request.cwd,
          ...prepareAuditCommand(request.command),
          decisionSource: "post-approval-invalidated",
          reason,
          details: { roots: targetRootsBefore },
        });
        throw new PermissionDeniedError({
          effect: "deny",
          reason,
        });
      }

      const afterEval = await evaluateRoots();
      const afterRoots =
        afterEval.effect === "ask"
          ? afterEval.rootsNeedingApproval.map((r) => r.canonicalRoot)
          : afterEval.canonicalRoots;
      for (const expectedRoot of targetRootsBefore) {
        if (!afterRoots.some((r) => sameCanonicalPath(r, expectedRoot, this.platform))) {
          const reason = `Permission denied: Shell writeRoot "${expectedRoot}" changed while waiting for approval; approval invalidated.`;
          await this.auditRecorder?.emit({
            event: "shell.write_roots",
            outcome: "deny",
            tool: request.shell,
            cwd: request.cwd,
            ...prepareAuditCommand(request.command),
            decisionSource: "post-approval-invalidated",
            reason,
            details: { roots: targetRootsBefore },
          });
          throw new PermissionDeniedError({
            effect: "deny",
            reason,
          });
        }
      }

      if (allowedSession) {
        const grantIds: string[] = [];
        for (const root of targetRootsBefore) {
          grantIds.push(this.permissionManager.grantSessionShellWriteRoot(root).id);
        }
        await this.auditRecorder?.emit({
          event: "shell.write_roots",
          outcome: "allow",
          tool: request.shell,
          cwd: request.cwd,
          target: targetRootsBefore.join(", "),
          ...prepareAuditCommand(request.command),
          decisionSource: "user-approved",
          scope: "session",
          details: { roots: targetRootsBefore, grantIds },
        });
        return emptyAuth();
      }

      await this.auditRecorder?.emit({
        event: "shell.write_roots",
        outcome: "allow",
        tool: request.shell,
        cwd: request.cwd,
        target: targetRootsBefore.join(", "),
        ...prepareAuditCommand(request.command),
        decisionSource: "user-approved",
        scope: "once",
        details: { roots: targetRootsBefore },
      });

      return {
        temporaryWriteRoots: targetRootsBefore,
        invalidationVersion: this.permissionManager.getInvalidationVersion(),
      };
    });
  }

  async authorizeNetworkAccess(
    request: NetworkAuthorizationRequest,
  ): Promise<NetworkAuthorizationResult> {
    const commandFields = prepareAuditCommand(request.command);
    const emitNetwork = (params: {
      readonly outcome: "allow" | "deny";
      readonly target: string;
      readonly decisionSource: string;
      readonly reason?: string;
      readonly scope?: "once" | "session" | "permanent";
      readonly grantId?: string;
    }) =>
      this.auditRecorder?.emit({
        event: "network.access",
        outcome: params.outcome,
        target: params.target,
        ...commandFields,
        decisionSource: params.decisionSource,
        ...(params.scope ? { scope: params.scope } : {}),
        ...(params.grantId ? { grantId: params.grantId } : {}),
        ...(params.reason ? { reason: params.reason } : {}),
      });

    if (request.signal?.aborted) {
      await emitNetwork({
        outcome: "deny",
        target: `${request.host}:${String(request.port)}`,
        decisionSource: "aborted",
        reason: "network-request-aborted",
      });
      return { allow: false, reason: "network-request-aborted" };
    }

    const initialDecision = this.permissionManager.evaluateNetworkAccess(
      request.host,
      request.port,
    );
    if (initialDecision.effect === "allow") {
      await emitNetwork({
        outcome: "allow",
        target: initialDecision.targetKey,
        decisionSource: initialDecision.decisionSource ?? "policy",
        reason: initialDecision.reason,
      });
      return { allow: true };
    }
    if (initialDecision.effect === "deny") {
      await emitNetwork({
        outcome: "deny",
        target: initialDecision.targetKey,
        decisionSource: initialDecision.decisionSource ?? "policy",
        reason: initialDecision.reason,
      });
      return { allow: false, reason: initialDecision.reason };
    }

    // Start total 60s budget BEFORE entering the serial ApprovalQueue and atomically reserve
    // a FIFO slot so later non-timeout approvals cannot jump ahead or stall the SRT proxy.
    const deadlineAt = Date.now() + this.networkApprovalTimeoutMs;
    let enteredQueue = false;

    const result = await this.queue.enqueueWithDeadline(
      deadlineAt,
      request.signal,
      (reason) =>
        reason === "aborted"
          ? { allow: false, reason: "network-request-aborted" }
          : {
              allow: false,
              reason: `Network approval timeout (${Math.round(this.networkApprovalTimeoutMs / 1000)}s while waiting in ApprovalQueue) for "${initialDecision.targetKey}"; denied by default.`,
            },
      async () => {
        enteredQueue = true;
        if (request.signal?.aborted) {
          await emitNetwork({
            outcome: "deny",
            target: initialDecision.targetKey,
            decisionSource: "aborted",
            reason: "network-request-aborted",
          });
          return { allow: false, reason: "network-request-aborted" };
        }

        const beforePrompt = this.permissionManager.evaluateNetworkAccess(
          request.host,
          request.port,
        );
        if (beforePrompt.effect === "allow") {
          await emitNetwork({
            outcome: "allow",
            target: beforePrompt.targetKey,
            decisionSource: beforePrompt.decisionSource ?? "policy",
            reason: beforePrompt.reason,
          });
          return { allow: true };
        }
        if (beforePrompt.effect === "deny") {
          await emitNetwork({
            outcome: "deny",
            target: beforePrompt.targetKey,
            decisionSource: beforePrompt.decisionSource ?? "policy",
            reason: beforePrompt.reason,
          });
          return { allow: false, reason: beforePrompt.reason };
        }
        if (beforePrompt.port === undefined) {
          await emitNetwork({
            outcome: "deny",
            target: beforePrompt.targetKey,
            decisionSource: "invalid-target",
            reason: "invalid-network-port",
          });
          return { allow: false, reason: "invalid-network-port" };
        }

        if (!request.uiPort.hasUI) {
          const reason = `Network access denied: interactive approval is required for "${beforePrompt.targetKey}", but no interactive UI is available.`;
          await emitNetwork({
            outcome: "deny",
            target: beforePrompt.targetKey,
            decisionSource: "no-ui",
            reason,
          });
          return { allow: false, reason };
        }

        const remainingForSelectMs = deadlineAt - Date.now();
        if (remainingForSelectMs <= 0) {
          const reason = `Network approval timeout (${Math.round(this.networkApprovalTimeoutMs / 1000)}s) for "${beforePrompt.targetKey}"; denied by default.`;
          await emitNetwork({
            outcome: "deny",
            target: beforePrompt.targetKey,
            decisionSource: "timeout",
            reason,
          });
          return { allow: false, reason };
        }

        const versionBeforePrompt = this.permissionManager.getPolicyVersion();
        const targetKey = beforePrompt.targetKey;
        const targetHost = beforePrompt.host;
        const targetPort = beforePrompt.port;

        const title = buildNetworkPromptTitle({
          targetKey,
          host: targetHost,
          command: request.command,
          mode: this.permissionManager.getMode(),
          timeoutMs: this.networkApprovalTimeoutMs,
        });

        const options = [
          OPTION_DENY,
          NETWORK_OPTION_ONCE,
          NETWORK_OPTION_SESSION,
          NETWORK_OPTION_PERMANENT,
        ] as const;

        const selectOutcome = await runWithTimeout(
          remainingForSelectMs,
          request.signal,
          (combinedSignal) =>
            request.uiPort.select(title, options, {
              signal: combinedSignal,
              timeout: remainingForSelectMs,
              blockedKind: "permission",
            }),
        );

        if (request.signal?.aborted) {
          await emitNetwork({
            outcome: "deny",
            target: targetKey,
            decisionSource: "aborted",
            reason: "network-request-aborted",
          });
          return { allow: false, reason: "network-request-aborted" };
        }
        if (selectOutcome.timedOut) {
          const reason = `Network approval timeout (${Math.round(this.networkApprovalTimeoutMs / 1000)}s) for "${targetKey}"; denied by default.`;
          await emitNetwork({
            outcome: "deny",
            target: targetKey,
            decisionSource: "timeout",
            reason,
          });
          return { allow: false, reason };
        }

        const choice = selectOutcome.value;
        if (
          choice !== NETWORK_OPTION_ONCE &&
          choice !== NETWORK_OPTION_SESSION &&
          choice !== NETWORK_OPTION_PERMANENT
        ) {
          const reason = `Network access denied: user rejected "${targetKey}".`;
          await emitNetwork({
            outcome: "deny",
            target: targetKey,
            decisionSource: "user-rejected",
            reason,
          });
          return { allow: false, reason };
        }

        if (choice === NETWORK_OPTION_PERMANENT) {
          let confirmOutcome: PermanentConfirmOutcome;
          try {
            confirmOutcome = await this.confirmPermanentGrant({
              targetLabel: targetKey,
              title: "确认永久联网授权",
              buildMessage: (projectKey, approvalsFilePath) =>
                [
                  `项目 (ProjectKey): ${projectKey}`,
                  `精确目标 (host:port): ${targetKey}`,
                  `保存位置: ${approvalsFilePath}`,
                  "仅放行该精确 host:port（不含父域名、子域名、其他端口或重定向目标）。确认永久保存？",
                ].join("\n"),
              uiPort: request.uiPort,
              signal: request.signal,
              deadlineAt,
            });
          } catch (error) {
            const reason = error instanceof Error ? error.message : String(error);
            await emitNetwork({
              outcome: "deny",
              target: targetKey,
              decisionSource: "storage-error",
              reason,
            });
            return { allow: false, reason };
          }

          if (!confirmOutcome.confirmed) {
            if (confirmOutcome.reason === "aborted") {
              await emitNetwork({
                outcome: "deny",
                target: targetKey,
                decisionSource: "aborted",
                reason: "network-request-aborted",
              });
              return { allow: false, reason: "network-request-aborted" };
            }
            if (confirmOutcome.reason === "timeout") {
              const reason = `Network permanent approval confirmation timeout for "${targetKey}"; denied by default.`;
              await emitNetwork({
                outcome: "deny",
                target: targetKey,
                decisionSource: "timeout",
                reason,
              });
              return { allow: false, reason };
            }
            const reason = `Network access denied: user cancelled permanent approval confirmation for "${targetKey}".`;
            await emitNetwork({
              outcome: "deny",
              target: targetKey,
              decisionSource: "permanent-confirm-cancelled",
              reason,
            });
            return { allow: false, reason };
          }
        }

        if (this.permissionManager.getPolicyVersion() !== versionBeforePrompt) {
          const reason = `Network access denied: PolicyVersion changed while waiting for approval of "${targetKey}"; approval invalidated.`;
          await emitNetwork({
            outcome: "deny",
            target: targetKey,
            decisionSource: "post-approval-invalidated",
            reason,
          });
          return { allow: false, reason };
        }

        const afterPrompt = this.permissionManager.evaluateNetworkAccess(targetHost, targetPort);
        if (afterPrompt.effect === "deny") {
          await emitNetwork({
            outcome: "deny",
            target: targetKey,
            decisionSource: "post-approval-invalidated",
            reason: afterPrompt.reason,
          });
          return { allow: false, reason: afterPrompt.reason };
        }

        let scope: "once" | "session" | "permanent" = "once";
        let grantId: string | undefined;
        if (choice === NETWORK_OPTION_SESSION) {
          scope = "session";
          grantId = this.permissionManager.grantSessionNetworkAccess(targetHost, targetPort).id;
        } else if (choice === NETWORK_OPTION_PERMANENT) {
          scope = "permanent";
          try {
            grantId = (
              await this.permissionManager.grantPermanentNetworkAccess(targetHost, targetPort)
            ).id;
          } catch (error) {
            const reason = error instanceof Error ? error.message : String(error);
            await emitNetwork({
              outcome: "deny",
              target: targetKey,
              decisionSource: "storage-error",
              reason,
            });
            return { allow: false, reason };
          }
        }

        await emitNetwork({
          outcome: "allow",
          target: targetKey,
          decisionSource: "user-approved",
          scope,
          ...(grantId ? { grantId } : {}),
        });
        return { allow: true };
      },
    );

    // Emit audit when rejected before entering the queue body (queue deadline timeout / abort).
    if (!enteredQueue && !result.allow) {
      await emitNetwork({
        outcome: "deny",
        target: initialDecision.targetKey,
        decisionSource:
          result.reason === "network-request-aborted" ? "aborted" : "queue-timeout",
        ...(result.reason ? { reason: result.reason } : {}),
      });
    }
    return result;
  }

  async authorizeUnsandboxedShellCommand(
    request: UnsandboxedShellCommandAuthorizationRequest,
  ): Promise<void> {
    throwIfAborted(request.signal);

    const commandFields = prepareAuditCommand(request.command);
    const emitShell = (params: {
      readonly outcome: "allow" | "deny";
      readonly decisionSource: string;
      readonly reason?: string;
      readonly scope?: "once" | "session";
      readonly grantId?: string;
    }) =>
      this.auditRecorder?.emit({
        event: "shell.command",
        outcome: params.outcome,
        tool: request.shell,
        cwd: request.cwd,
        ...commandFields,
        decisionSource: params.decisionSource,
        ...(params.scope ? { scope: params.scope } : {}),
        ...(params.grantId ? { grantId: params.grantId } : {}),
        ...(params.reason ? { reason: params.reason } : {}),
      });

    const initialDecision = await this.permissionManager.evaluateUnsandboxedShellCommand(
      request.shell,
      request.command,
      request.cwd,
    );
    if (initialDecision.effect === "allow") {
      await emitShell({
        outcome: "allow",
        decisionSource: initialDecision.decisionSource ?? "policy",
        reason: initialDecision.reason,
      });
      return;
    }
    if (initialDecision.effect === "deny") {
      await emitShell({
        outcome: "deny",
        decisionSource: "policy",
        reason: initialDecision.reason,
      });
      throw new PermissionDeniedError({ effect: "deny", reason: initialDecision.reason });
    }

    await this.queue.enqueue(async () => {
      throwIfAborted(request.signal);

      const beforePrompt = await this.permissionManager.evaluateUnsandboxedShellCommand(
        request.shell,
        request.command,
        request.cwd,
      );
      if (beforePrompt.effect === "allow") {
        await emitShell({
          outcome: "allow",
          decisionSource: beforePrompt.decisionSource ?? "policy",
          reason: beforePrompt.reason,
        });
        return;
      }
      if (beforePrompt.effect === "deny") {
        await emitShell({
          outcome: "deny",
          decisionSource: "policy",
          reason: beforePrompt.reason,
        });
        throw new PermissionDeniedError({ effect: "deny", reason: beforePrompt.reason });
      }

      if (!request.uiPort.hasUI) {
        const reason = `Permission denied: interactive approval is required to run "${request.shell}" command without an OS sandbox, but no interactive UI is available.`;
        await emitShell({
          outcome: "deny",
          decisionSource: "no-ui",
          reason,
        });
        throw new PermissionDeniedError({ effect: "deny", reason });
      }

      const versionBeforePrompt = this.permissionManager.getPolicyVersion();
      const title = buildShellCommandPromptTitle({
        shell: request.shell,
        mode: this.permissionManager.getMode(),
        cwd: request.cwd,
        command: request.command,
        ...(request.reason !== undefined ? { reason: request.reason } : {}),
      });

      // Default (index 0) is always Deny; permanent grants are forbidden for unsandboxed Shell commands.
      const options = [OPTION_DENY, SHELL_CMD_OPTION_ONCE, SHELL_CMD_OPTION_SESSION] as const;
      const choice = await request.uiPort.select(title, options, {
        ...(request.signal ? { signal: request.signal } : {}),
        blockedKind: "permission",
      });

      throwIfAborted(request.signal);

      if (choice !== SHELL_CMD_OPTION_ONCE && choice !== SHELL_CMD_OPTION_SESSION) {
        const reason = `Permission denied: user rejected "${request.shell}" command.`;
        await emitShell({
          outcome: "deny",
          decisionSource: "user-rejected",
          reason,
        });
        throw new PermissionDeniedError({ effect: "deny", reason });
      }

      if (this.permissionManager.getPolicyVersion() !== versionBeforePrompt) {
        const reason = `Permission denied: PolicyVersion changed while waiting for "${request.shell}" command approval; approval invalidated.`;
        await emitShell({
          outcome: "deny",
          decisionSource: "post-approval-invalidated",
          reason,
        });
        throw new PermissionDeniedError({ effect: "deny", reason });
      }

      const afterPrompt = await this.permissionManager.evaluateUnsandboxedShellCommand(
        request.shell,
        request.command,
        request.cwd,
      );
      if (afterPrompt.effect === "deny") {
        await emitShell({
          outcome: "deny",
          decisionSource: "post-approval-invalidated",
          reason: afterPrompt.reason,
        });
        throw new PermissionDeniedError({ effect: "deny", reason: afterPrompt.reason });
      }

      let scope: "once" | "session" = "once";
      let grantId: string | undefined;
      if (choice === SHELL_CMD_OPTION_SESSION) {
        scope = "session";
        grantId = this.permissionManager.grantSessionShellCommand(
          request.shell,
          beforePrompt.normalizedCommand,
        ).id;
      }

      await emitShell({
        outcome: "allow",
        decisionSource: "user-approved",
        scope,
        ...(grantId ? { grantId } : {}),
      });
    });
  }

  async authorizeUnmanagedTool(
    request: UnmanagedToolAuthorizationRequest,
  ): Promise<UnmanagedToolAuthorizationResult> {
    const inputSummary = summarizeToolInput(request.input);
    const emitUnmanaged = (params: {
      readonly outcome: "allow" | "deny";
      readonly decisionSource: string;
      readonly reason?: string;
      readonly scope?: "once" | "session";
      readonly grantId?: string;
    }) =>
      this.auditRecorder?.emit({
        event: "unmanaged_tool",
        outcome: params.outcome,
        tool: request.toolName,
        decisionSource: params.decisionSource,
        ...(params.scope ? { scope: params.scope } : {}),
        ...(params.grantId ? { grantId: params.grantId } : {}),
        ...(params.reason ? { reason: params.reason } : {}),
        details: { inputSummary },
      });

    if (request.signal?.aborted) {
      await emitUnmanaged({
        outcome: "deny",
        decisionSource: "aborted",
        reason: "Operation aborted",
      });
      return { allowed: false, reason: "Operation aborted" };
    }

    const initialDecision = this.permissionManager.evaluateUnmanagedTool(request.toolName);
    if (initialDecision.effect === "allow") {
      await emitUnmanaged({
        outcome: "allow",
        decisionSource: initialDecision.decisionSource ?? "policy",
        reason: initialDecision.reason,
      });
      return { allowed: true };
    }
    if (initialDecision.effect === "deny") {
      await emitUnmanaged({
        outcome: "deny",
        decisionSource: initialDecision.decisionSource ?? "policy",
        reason: initialDecision.reason,
      });
      return { allowed: false, reason: initialDecision.reason };
    }

    return this.queue.enqueue(async () => {
      if (request.signal?.aborted) {
        await emitUnmanaged({
          outcome: "deny",
          decisionSource: "aborted",
          reason: "Operation aborted",
        });
        return { allowed: false, reason: "Operation aborted" };
      }

      const beforePrompt = this.permissionManager.evaluateUnmanagedTool(request.toolName);
      if (beforePrompt.effect === "allow") {
        await emitUnmanaged({
          outcome: "allow",
          decisionSource: beforePrompt.decisionSource ?? "policy",
          reason: beforePrompt.reason,
        });
        return { allowed: true };
      }
      if (beforePrompt.effect === "deny") {
        await emitUnmanaged({
          outcome: "deny",
          decisionSource: beforePrompt.decisionSource ?? "policy",
          reason: beforePrompt.reason,
        });
        return { allowed: false, reason: beforePrompt.reason };
      }

      if (!request.uiPort.hasUI) {
        const reason = `Permission denied: interactive approval is required to call UnmanagedTool "${request.toolName}", but no interactive UI is available.`;
        await emitUnmanaged({
          outcome: "deny",
          decisionSource: "no-ui",
          reason,
        });
        return { allowed: false, reason };
      }

      const versionBeforePrompt = this.permissionManager.getPolicyVersion();
      const title = buildUnmanagedToolPromptTitle({
        toolName: request.toolName,
        mode: this.permissionManager.getMode(),
        inputSummary,
      });

      // Default (index 0) is always Deny; permanent grants are explicitly forbidden for UnmanagedTool.
      const options = [OPTION_DENY, OPTION_ONCE, UNMANAGED_OPTION_SESSION] as const;
      const choice = await request.uiPort.select(title, options, {
        ...(request.signal ? { signal: request.signal } : {}),
        blockedKind: "permission",
      });

      if (request.signal?.aborted) {
        await emitUnmanaged({
          outcome: "deny",
          decisionSource: "aborted",
          reason: "Operation aborted",
        });
        return { allowed: false, reason: "Operation aborted" };
      }

      if (choice !== OPTION_ONCE && choice !== UNMANAGED_OPTION_SESSION) {
        const reason = `Permission denied: user rejected UnmanagedTool "${request.toolName}".`;
        await emitUnmanaged({
          outcome: "deny",
          decisionSource: "user-rejected",
          reason,
        });
        return { allowed: false, reason };
      }

      if (this.permissionManager.getPolicyVersion() !== versionBeforePrompt) {
        const reason = `Permission denied: PolicyVersion changed while waiting for approval of UnmanagedTool "${request.toolName}"; approval invalidated.`;
        await emitUnmanaged({
          outcome: "deny",
          decisionSource: "post-approval-invalidated",
          reason,
        });
        return { allowed: false, reason };
      }

      const afterPrompt = this.permissionManager.evaluateUnmanagedTool(request.toolName);
      if (afterPrompt.effect === "deny") {
        await emitUnmanaged({
          outcome: "deny",
          decisionSource: "post-approval-invalidated",
          reason: afterPrompt.reason,
        });
        return { allowed: false, reason: afterPrompt.reason };
      }

      let scope: "once" | "session" = "once";
      let grantId: string | undefined;
      if (choice === UNMANAGED_OPTION_SESSION) {
        scope = "session";
        grantId = this.permissionManager.grantSessionUnmanagedTool(request.toolName).id;
      }

      await emitUnmanaged({
        outcome: "allow",
        decisionSource: "user-approved",
        scope,
        ...(grantId ? { grantId } : {}),
      });
      return { allowed: true };
    });
  }

  assertShellWriteRootsActive(auth: AuthorizedShellWriteRoots): void {
    if (this.permissionManager.getInvalidationVersion() !== auth.invalidationVersion) {
      throw new PermissionDeniedError({
        effect: "deny",
        reason:
          "Permission denied: PolicyVersion changed before starting Shell command with approved writeRoots; approval invalidated.",
      });
    }
  }
}
