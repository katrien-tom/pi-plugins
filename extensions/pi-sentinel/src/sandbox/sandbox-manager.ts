import { mkdir, mkdtemp, readdir, realpath, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { SandboxManager as SrtSandboxManager } from "@anthropic-ai/sandbox-runtime";
import type { RuntimeExceptionEntry, ShellEntryKind } from "../core/types.ts";
import {
  quotePosixSingle,
  type SrtWorkerRunRequest,
  type SrtWorkerRunResponse,
} from "./srt-worker.ts";
import {
  formatSandboxBlockedError,
  type SandboxExecutionRequest,
  type SandboxExecutionResult,
  type SandboxRunner,
  type SandboxStatus,
} from "./types.ts";
import {
  DEFAULT_CANCEL_GRACE_MS,
  DEFAULT_FORCE_KILL_VERIFY_MS,
  invokeSrtWorker,
  type SandboxWorkerLike,
} from "./worker-client.ts";

export type { SandboxWorkerLike };

export interface SandboxManagerOptions {
  readonly platform?: NodeJS.Platform;
  readonly tempBaseDir?: string;
  /** Optional seam hook for deterministic health-state tests (`uninitialized` / `unavailable` / `ready`). */
  readonly environmentProbe?: () => Promise<SandboxStatus>;
  /** Optional seam hook for deterministic fault-injected worker tests (`resetError`, crash, kill failure). */
  readonly workerFactory?: (workerPath: string) => SandboxWorkerLike;
  /** Override cancel grace timeout before force-kill (ms); defaults to 8000ms. */
  readonly cancelGraceMs?: number;
  /** Override wait after force-kill before declaring kill failure / cleanup-dirty (ms); defaults to 2000ms. */
  readonly forceKillVerifyMs?: number;
}

const DEFAULT_WATCHDOG_OVERHEAD_MS = 30_000;

function abortedExecutionResult(): SandboxExecutionResult {
  return {
    exitCode: null,
    timedOut: false,
    aborted: true,
    isolatedTempDir: "",
    tempDirCleaned: true,
  };
}

function adaptPosixShellInvocation(
  shell: ShellEntryKind,
  command: string,
): { readonly binShell: string | undefined; readonly effectiveCommand: string } {
  if (shell === "powershell") {
    return {
      binShell: undefined,
      effectiveCommand: `pwsh -NoProfile -Command ${quotePosixSingle(command)}`,
    };
  }
  return { binShell: undefined, effectiveCommand: command };
}

function extractSafeExtraEnv(
  env: Readonly<Record<string, string | undefined>> | undefined,
  shell: ShellEntryKind,
): Record<string, string> {
  const result: Record<string, string> = {};
  if (env) {
    for (const [key, value] of Object.entries(env)) {
      if (value === undefined) continue;
      if (key.startsWith("PI_") || key === "POWERSHELL_TELEMETRY_OPTOUT") {
        result[key] = value;
      }
    }
  }
  if (shell === "powershell" && result.POWERSHELL_TELEMETRY_OPTOUT === undefined) {
    result.POWERSHELL_TELEMETRY_OPTOUT = "1";
  }
  return result;
}

async function removeTempDirWithRetry(targetDir: string): Promise<{ cleaned: boolean; error?: string }> {
  const maxAttempts = 2;
  let lastError: string | undefined;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    try {
      await rm(targetDir, { recursive: true, force: true });
      return { cleaned: true };
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
      if (attempt < maxAttempts - 1) {
        await new Promise((r) => setTimeout(r, 150 * (attempt + 1)));
      }
    }
  }
  return { cleaned: false, ...(lastError ? { error: lastError } : {}) };
}

function waitForPromiseOrAbort(target: Promise<void>, signal?: AbortSignal): Promise<boolean> {
  if (!signal) {
    return target.then(() => false);
  }
  if (signal.aborted) {
    return Promise.resolve(true);
  }
  return new Promise<boolean>((resolve) => {
    const onAbort = () => resolve(true);
    signal.addEventListener("abort", onAbort, { once: true });
    void target.then(() => {
      signal.removeEventListener("abort", onAbort);
      resolve(signal.aborted);
    });
  });
}

/**
 * POSIX (Linux `bwrap` / macOS Seatbelt) OS sandbox runner backed by per-command isolated SRT workers.
 * Windows intentionally uses zero-host-pollution `approval-only` mode (ADR-0006) instead of `srt-win`.
 */
export class SandboxManager implements SandboxRunner {
  private readonly platform: NodeJS.Platform;
  private readonly tempBaseDir: string;
  private readonly workerPath: string;
  private readonly environmentProbe: (() => Promise<SandboxStatus>) | undefined;
  private readonly workerFactory: ((workerPath: string) => SandboxWorkerLike) | undefined;
  private readonly cancelGraceMs: number;
  private readonly forceKillVerifyMs: number;

  private status: SandboxStatus = {
    health: "uninitialized",
    reason: "沙箱尚未完成初始化自检",
  };
  private executionTail: Promise<void> = Promise.resolve();
  private initPromise: Promise<SandboxStatus> | undefined;

  private activeExecution = false;
  private activeDonePromise: Promise<void> = Promise.resolve();
  private cancelActiveWorker: (() => void) | undefined;

  private pauseCount = 0;
  private pauseGate: Promise<void> = Promise.resolve();
  private releasePauseGate: (() => void) | undefined;

  constructor(options: SandboxManagerOptions = {}) {
    this.platform = options.platform ?? process.platform;
    this.tempBaseDir =
      options.tempBaseDir ?? path.join(os.tmpdir(), "pi-sentinel-sandbox-tmp");
    this.workerPath = fileURLToPath(new URL("./srt-worker.ts", import.meta.url));
    this.environmentProbe = options.environmentProbe;
    this.workerFactory = options.workerFactory;
    this.cancelGraceMs = options.cancelGraceMs ?? DEFAULT_CANCEL_GRACE_MS;
    this.forceKillVerifyMs = options.forceKillVerifyMs ?? DEFAULT_FORCE_KILL_VERIFY_MS;
  }

  getStatus(): SandboxStatus {
    return this.status;
  }

  supportsSingleCommandWriteRoots(): boolean {
    return this.platform !== "win32";
  }

  isExecutionActive(): boolean {
    return this.activeExecution;
  }

  pauseNewExecutions(): () => void {
    this.pauseCount += 1;
    if (this.pauseCount === 1) {
      this.pauseGate = new Promise<void>((resolve) => {
        this.releasePauseGate = resolve;
      });
    }
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.pauseCount = Math.max(0, this.pauseCount - 1);
      if (this.pauseCount === 0) {
        const fn = this.releasePauseGate;
        this.releasePauseGate = undefined;
        fn?.();
      }
    };
  }

  async awaitIfPaused(signal?: AbortSignal): Promise<void> {
    while (this.pauseCount > 0) {
      const aborted = await waitForPromiseOrAbort(this.pauseGate, signal);
      if (aborted) {
        throw new Error("aborted");
      }
    }
  }

  async waitForActiveExecution(): Promise<void> {
    await this.activeDonePromise;
  }

  async cancelActiveExecution(): Promise<void> {
    this.cancelActiveWorker?.();
    await this.activeDonePromise;
  }

  getRuntimeExceptions(): readonly RuntimeExceptionEntry[] {
    return [{ kind: "isolated-temp-dir", baseDir: this.tempBaseDir }];
  }

  async initialize(): Promise<SandboxStatus> {
    // cleanup-dirty MUST NOT auto-recover on initialize(); only explicit runRecoveryCheck() clears it.
    if (this.status.health === "cleanup-dirty") {
      return this.status;
    }
    if (this.initPromise) {
      return this.initPromise;
    }
    this.initPromise = this.performInitialize().finally(() => {
      this.initPromise = undefined;
    });
    return this.initPromise;
  }

  async runRecoveryCheck(): Promise<SandboxStatus> {
    if (this.activeExecution) {
      throw new Error("当前仍有受限 Shell 命令在运行，请等待其结束或取消后再执行沙箱自检清理。");
    }

    // 1. Clean up any residual per-execution temp directories left behind by a dirty exit
    try {
      const entries = await readdir(this.tempBaseDir, { withFileTypes: true }).catch(() => []);
      const failedCleanups: string[] = [];
      for (const entry of entries) {
        if (!entry.name.startsWith("pi-sentinel-exec-")) continue;
        const fullPath = path.join(this.tempBaseDir, entry.name);
        const res = await removeTempDirWithRetry(fullPath);
        if (!res.cleaned) {
          failedCleanups.push(`${fullPath}: ${res.error ?? "unknown"}`);
        }
      }
      if (failedCleanups.length > 0) {
        this.status = {
          health: "cleanup-dirty",
          reason: `自检清理残留隔离临时目录失败: ${failedCleanups.join("; ")}`,
        };
        return this.status;
      }
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      this.status = {
        health: "cleanup-dirty",
        reason: `自检扫描临时目录失败: ${detail}`,
      };
      return this.status;
    }

    // 2. Re-probe POSIX SRT sandbox backend health cleanly
    return this.performInitialize();
  }

  private async performInitialize(): Promise<SandboxStatus> {
    try {
      if (this.environmentProbe) {
        this.status = await this.environmentProbe();
        return this.status;
      }

      if (this.platform === "win32") {
        this.status = {
          health: "unavailable",
          reason:
            "Windows 平台已停用 srt-win 沙箱后端（ADR-0006：零宿主机/ACL 污染策略），原生 Shell 改由交互审批模式保护。",
        };
        return this.status;
      }

      if (!SrtSandboxManager.isSupportedPlatform()) {
        this.status = {
          health: "unavailable",
          reason: `当前平台 (${this.platform}) 不受 @anthropic-ai/sandbox-runtime 支持。`,
        };
        return this.status;
      }

      const deps = await SrtSandboxManager.checkDependenciesAsync();
      if (deps.errors.length > 0) {
        this.status = {
          health: "unavailable",
          reason: `SRT 沙箱依赖缺失: ${deps.errors.join("; ")}`,
        };
        return this.status;
      }

      this.status = { health: "ready" };
      return this.status;
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      this.status = {
        health: "unavailable",
        reason: `沙箱自检失败: ${detail}`,
      };
      return this.status;
    }
  }

  async runCommand(request: SandboxExecutionRequest): Promise<SandboxExecutionResult> {
    if (request.signal?.aborted) {
      return abortedExecutionResult();
    }

    const prev = this.executionTail;
    let releaseQueue!: () => void;
    const myTurnDone = new Promise<void>((resolve) => {
      releaseQueue = resolve;
    });
    this.executionTail = prev.then(
      () => myTurnDone,
      () => myTurnDone,
    );

    const abortedWhileQueued = await waitForPromiseOrAbort(prev, request.signal);
    if (abortedWhileQueued) {
      void prev.finally(() => releaseQueue());
      return abortedExecutionResult();
    }

    while (this.pauseCount > 0) {
      const abortedWhilePaused = await waitForPromiseOrAbort(this.pauseGate, request.signal);
      if (abortedWhilePaused) {
        releaseQueue();
        return abortedExecutionResult();
      }
    }

    try {
      return await this.executeAtQueueHead(request);
    } finally {
      releaseQueue();
    }
  }

  private async executeAtQueueHead(
    request: SandboxExecutionRequest,
  ): Promise<SandboxExecutionResult> {
    if (request.signal?.aborted) {
      return abortedExecutionResult();
    }

    if (this.status.health === "uninitialized") {
      await this.initialize();
    }
    if (this.status.health !== "ready") {
      throw new Error(formatSandboxBlockedError(this.status));
    }

    // Mark active BEFORE evaluating policy and creating isolated temp dir so mid-command policy
    // mutations cannot slip through a race window with a stale policy snapshot.
    this.activeExecution = true;
    let resolveActiveDone!: () => void;
    this.activeDonePromise = new Promise<void>((resolve) => {
      resolveActiveDone = resolve;
    });

    let isolatedTempDir = "";
    try {
      const policy = typeof request.policy === "function" ? request.policy() : request.policy;

      const { binShell, effectiveCommand } = adaptPosixShellInvocation(
        request.shell,
        request.command,
      );

      await mkdir(this.tempBaseDir, { recursive: true });
      const rawTempDir = await mkdtemp(path.join(this.tempBaseDir, "pi-sentinel-exec-"));
      isolatedTempDir = await realpath(rawTempDir).catch(() => rawTempDir);

      const allowWrite = [...policy.allowWrite, isolatedTempDir];
      const timeoutMs =
        request.timeoutSeconds !== undefined && request.timeoutSeconds > 0
          ? Math.round(request.timeoutSeconds * 1000)
          : undefined;
      const extraEnv = extractSafeExtraEnv(request.env, request.shell);

      const workerRequest: SrtWorkerRunRequest = {
        type: "run",
        command: effectiveCommand,
        cwd: request.cwd,
        ...(binShell !== undefined ? { binShell } : {}),
        policy: {
          ...policy,
          allowWrite,
        },
        useAskCallback: true,
        ...(timeoutMs !== undefined ? { timeoutMs } : {}),
        isolatedTempDir,
        streamOutput: true,
        ...(Object.keys(extraEnv).length > 0 ? { extraEnv } : {}),
      };

      let response: SrtWorkerRunResponse | undefined;
      let workerCrashError: Error | undefined;

      try {
        response = await this.invokeWorker(workerRequest, request);
      } catch (err) {
        workerCrashError = err instanceof Error ? err : new Error(String(err));
      }

      const cleanup = await removeTempDirWithRetry(isolatedTempDir);
      const resetError = response?.resetError;

      if (resetError || !cleanup.cleaned) {
        const parts: string[] = [];
        if (resetError) parts.push(`SRT reset 失败: ${resetError}`);
        if (!cleanup.cleaned) {
          parts.push(`隔离临时目录清理失败 (${isolatedTempDir}): ${cleanup.error ?? "unknown"}`);
        }
        this.status = {
          health: "cleanup-dirty",
          reason: parts.join("；"),
        };
      }

      if (workerCrashError) {
        if (this.status.health === "ready") {
          this.status = {
            health: "cleanup-dirty",
            reason: `独立 SRT Worker 异常退出或强杀失败，无法确认沙箱状态已完全清理: ${workerCrashError.message}`,
          };
        }
        throw workerCrashError;
      }

      if (!response) {
        throw new Error("SRT worker did not return an execution result.");
      }

      if (!response.ok) {
        const errMessage = response.error ?? "SRT sandbox execution failed.";
        if (!response.aborted && !response.timedOut && this.status.health === "ready") {
          this.status = {
            health: "unavailable",
            reason: `SRT 启动或封装失败: ${errMessage}`,
          };
        }
        throw new Error(errMessage);
      }

      return {
        exitCode: response.exitCode,
        timedOut: response.timedOut,
        aborted: Boolean(response.aborted),
        isolatedTempDir,
        tempDirCleaned: cleanup.cleaned,
        ...(resetError ? { resetError } : {}),
      };
    } finally {
      this.activeExecution = false;
      this.cancelActiveWorker = undefined;
      resolveActiveDone();
    }
  }

  private invokeWorker(
    workerRequest: SrtWorkerRunRequest,
    execRequest: SandboxExecutionRequest,
  ): Promise<SrtWorkerRunResponse> {
    const watchdogMs =
      workerRequest.timeoutMs !== undefined
        ? workerRequest.timeoutMs + DEFAULT_WATCHDOG_OVERHEAD_MS
        : undefined;

    return invokeSrtWorker({
      workerPath: this.workerPath,
      request: workerRequest,
      platform: this.platform,
      cancelGraceMs: this.cancelGraceMs,
      forceKillVerifyMs: this.forceKillVerifyMs,
      ...(watchdogMs !== undefined ? { watchdogMs } : {}),
      ...(execRequest.signal ? { signal: execRequest.signal } : {}),
      ...(this.workerFactory ? { workerFactory: this.workerFactory } : {}),
      ...(execRequest.onData ? { onData: execRequest.onData } : {}),
      ...(execRequest.onAskNetwork ? { onAskNetwork: execRequest.onAskNetwork } : {}),
      onCancelRegistered: (triggerCancel) => {
        this.cancelActiveWorker = triggerCancel;
      },
    });
  }
}
