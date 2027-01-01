import type { RuntimeExceptionEntry, ShellSandboxPolicy } from "../../src/core/types.ts";
import type {
  SandboxExecutionRequest,
  SandboxExecutionResult,
  SandboxRunner,
  SandboxStatus,
} from "../../src/sandbox/types.ts";

export interface RecordedSandboxRun {
  readonly request: SandboxExecutionRequest;
  readonly resolvedPolicy: ShellSandboxPolicy;
}

export interface FakeSandboxRunControl {
  readonly onCancel: (fn: () => void) => void;
}

export type FakeSandboxHandler = (
  req: SandboxExecutionRequest,
  resolvedPolicy: ShellSandboxPolicy,
  control: FakeSandboxRunControl,
) => Promise<SandboxExecutionResult>;

export interface FakeSandboxRunnerOptions {
  readonly status?: SandboxStatus;
  readonly runtimeExceptions?: readonly RuntimeExceptionEntry[];
  readonly singleCommandSupported?: boolean;
  /** When `true`, `isExecutionActive()` tracks active runs so policy-switch coordination triggers. Defaults to `false`. */
  readonly trackActiveExecution?: boolean;
  readonly handler?: FakeSandboxHandler;
}

/**
 * Shared programmable Seam 1 SandboxRunner stub supporting serial execution,
 * pause/cancel policy-switch coordination, SandboxHealth transitions, and custom run handlers.
 */
export class FakeSandboxRunner implements SandboxRunner {
  readonly calls: RecordedSandboxRun[] = [];
  status: SandboxStatus;
  runtimeExceptions: RuntimeExceptionEntry[];
  singleCommandSupported: boolean;
  handler: FakeSandboxHandler;

  private readonly trackActiveExecution: boolean;
  private active = false;
  private activeDone: Promise<void> = Promise.resolve();
  private cancelActiveFn: (() => void) | undefined;
  private pausePromise: Promise<void> = Promise.resolve();
  private tail: Promise<void> = Promise.resolve();

  constructor(options: FakeSandboxRunnerOptions = {}) {
    this.status = options.status ?? { health: "ready" };
    this.runtimeExceptions = [
      ...(options.runtimeExceptions ?? [
        { kind: "isolated-temp-dir" as const, baseDir: "/tmp/pi-sentinel-sandbox-tmp" },
      ]),
    ];
    this.singleCommandSupported = options.singleCommandSupported ?? true;
    this.trackActiveExecution = options.trackActiveExecution ?? false;
    this.handler =
      options.handler ??
      (async (req) => {
        req.onData?.(Buffer.from(`sandboxed:${req.shell}:${req.command}\n`));
        return {
          exitCode: 0,
          timedOut: false,
          aborted: false,
          isolatedTempDir: "/tmp/pi-sentinel-exec-stub",
          tempDirCleaned: true,
        };
      });
  }

  async initialize(): Promise<SandboxStatus> {
    return this.status;
  }

  getStatus(): SandboxStatus {
    return this.status;
  }

  getRuntimeExceptions(): readonly RuntimeExceptionEntry[] {
    return [...this.runtimeExceptions];
  }

  supportsSingleCommandWriteRoots(): boolean {
    return this.singleCommandSupported;
  }

  isExecutionActive(): boolean {
    return this.trackActiveExecution && this.active;
  }

  pauseNewExecutions(): () => void {
    let release!: () => void;
    const prev = this.pausePromise;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    this.pausePromise = prev.then(() => next);
    return release;
  }

  async awaitIfPaused(): Promise<void> {
    await this.pausePromise;
  }

  async waitForActiveExecution(): Promise<void> {
    await this.activeDone;
  }

  async cancelActiveExecution(): Promise<void> {
    this.cancelActiveFn?.();
    await this.activeDone;
  }

  async runRecoveryCheck(): Promise<SandboxStatus> {
    this.status = { health: "ready" };
    return this.status;
  }

  runCommand(request: SandboxExecutionRequest): Promise<SandboxExecutionResult> {
    const run = this.tail.then(async () => {
      await this.pausePromise;
      if (this.status.health !== "ready") {
        throw new Error(`Restricted Shell blocked: SandboxHealth is "${this.status.health}".`);
      }
      const resolvedPolicy =
        typeof request.policy === "function" ? request.policy() : request.policy;
      this.calls.push({ request, resolvedPolicy });

      this.active = true;
      let finishActive!: () => void;
      this.activeDone = new Promise<void>((resolve) => {
        finishActive = resolve;
      });
      try {
        return await this.handler(request, resolvedPolicy, {
          onCancel: (fn) => {
            this.cancelActiveFn = fn;
          },
        });
      } finally {
        this.active = false;
        this.cancelActiveFn = undefined;
        finishActive();
      }
    });
    this.tail = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }
}
