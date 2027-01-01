import type {
  RuntimeExceptionEntry,
  ShellEntryKind,
  ShellSandboxPolicy,
} from "../core/types.ts";

export type SandboxHealth = "ready" | "uninitialized" | "unavailable" | "cleanup-dirty";

export interface SandboxStatus {
  readonly health: SandboxHealth;
  readonly reason?: string;
}

export interface SandboxNetworkDecision {
  readonly allow: boolean;
  readonly reason?: string;
}

export interface SandboxExecutionRequest {
  readonly shell: ShellEntryKind;
  readonly command: string;
  readonly cwd: string;
  /** Policy snapshot or deferred evaluator called right before execution at the head of the serial queue. */
  readonly policy: ShellSandboxPolicy | (() => ShellSandboxPolicy);
  readonly onData?: (chunk: Buffer) => void;
  readonly signal?: AbortSignal;
  readonly timeoutSeconds?: number;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly onAskNetwork?: (
    host: string,
    port: number | undefined,
    executionSignal?: AbortSignal,
  ) => Promise<SandboxNetworkDecision> | SandboxNetworkDecision;
}

export interface SandboxExecutionResult {
  readonly exitCode: number | null;
  readonly timedOut: boolean;
  readonly aborted: boolean;
  readonly isolatedTempDir: string;
  readonly tempDirCleaned: boolean;
  readonly resetError?: string;
}

export interface SandboxRunner {
  initialize(): Promise<SandboxStatus>;
  getStatus(): SandboxStatus;
  getRuntimeExceptions(): readonly RuntimeExceptionEntry[];
  supportsSingleCommandWriteRoots(): boolean;
  isExecutionActive(): boolean;
  pauseNewExecutions(): () => void;
  awaitIfPaused(signal?: AbortSignal): Promise<void>;
  waitForActiveExecution(): Promise<void>;
  cancelActiveExecution(): Promise<void>;
  runRecoveryCheck(): Promise<SandboxStatus>;
  runCommand(request: SandboxExecutionRequest): Promise<SandboxExecutionResult>;
}

export function formatSandboxRemediation(health: SandboxHealth): string | undefined {
  if (health === "cleanup-dirty") {
    return "请执行 `/permissions recover`（或在 `/permissions` 菜单触发沙箱自检清理）或重启 Pi，自检通过后才解除受限 Shell 拦截。";
  }
  if (health === "uninitialized") {
    return "请先完成当前平台的 SRT 沙箱初始化，随后执行 `/permissions recover`。";
  }
  if (health === "unavailable") {
    return "请安装或修复对应平台的 SRT 沙箱依赖（如 Linux 的 bubblewrap/socat/ripgrep）后执行 `/permissions recover`；期间内置文件工具仍可按策略正常工作。";
  }
  return undefined;
}

export function formatSandboxBlockedError(status: SandboxStatus): string {
  const reasonPart = status.reason ? ` (${status.reason})` : "";
  const remediation = formatSandboxRemediation(status.health);
  return `Restricted Shell blocked: SandboxHealth is "${status.health}"${reasonPart}.${remediation ? ` ${remediation}` : ""}`;
}
