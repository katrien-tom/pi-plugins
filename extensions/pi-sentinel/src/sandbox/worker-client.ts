import { fork } from "node:child_process";
import type { EventEmitter } from "node:events";
import { killProcessTreeBestEffort } from "./process-utils.ts";
import type {
  SrtWorkerAskRequest,
  SrtWorkerAskResponse,
  SrtWorkerAsksDrainedMessage,
  SrtWorkerCancelMessage,
  SrtWorkerOutputMessage,
  SrtWorkerRunRequest,
  SrtWorkerRunResponse,
} from "./srt-worker.ts";

/** Minimal ChildProcess-compatible worker handle so Seam 2 fault-injection tests can stub worker failures cleanly. */
export interface SandboxWorkerLike extends EventEmitter {
  readonly pid?: number | undefined;
  readonly connected: boolean;
  readonly stderr: EventEmitter | null;
  send(message: unknown, callback?: (error: Error | null) => void): boolean;
  kill(signal?: NodeJS.Signals | number): boolean;
}

export interface InvokeSrtWorkerOptions {
  readonly workerPath: string;
  readonly request: SrtWorkerRunRequest;
  readonly platform?: NodeJS.Platform;
  readonly watchdogMs?: number;
  readonly cancelGraceMs?: number;
  readonly forceKillVerifyMs?: number;
  readonly signal?: AbortSignal;
  readonly workerFactory?: (workerPath: string) => SandboxWorkerLike;
  readonly onData?: (chunk: Buffer) => void;
  readonly onAskNetwork?: (
    host: string,
    port: number | undefined,
    signal: AbortSignal,
  ) =>
    | Promise<{ readonly allow: boolean; readonly reason?: string }>
    | { readonly allow: boolean; readonly reason?: string };
  readonly onCancelRegistered?: (triggerCancel: () => void) => void;
}

export const DEFAULT_CANCEL_GRACE_MS = 8_000;
export const DEFAULT_FORCE_KILL_VERIFY_MS = 2_000;

export function invokeSrtWorker(options: InvokeSrtWorkerOptions): Promise<SrtWorkerRunResponse> {
  const platform = options.platform ?? process.platform;
  const cancelGraceMs = options.cancelGraceMs ?? DEFAULT_CANCEL_GRACE_MS;
  const forceKillVerifyMs = options.forceKillVerifyMs ?? DEFAULT_FORCE_KILL_VERIFY_MS;

  return new Promise((resolve, reject) => {
    const child: SandboxWorkerLike = options.workerFactory
      ? options.workerFactory(options.workerPath)
      : fork(options.workerPath, [], {
          stdio: ["ignore", "pipe", "pipe", "ipc"],
        });

    let response: SrtWorkerRunResponse | undefined;
    let settled = false;
    const executionAbort = new AbortController();
    const workerStderr: Buffer[] = [];
    child.stderr?.on("data", (chunk: Buffer) => workerStderr.push(chunk));

    let cancelGraceTimer: NodeJS.Timeout | undefined;
    let forceKillFailTimer: NodeJS.Timeout | undefined;

    const cleanupListeners = () => {
      if (watchdog) clearTimeout(watchdog);
      if (cancelGraceTimer) clearTimeout(cancelGraceTimer);
      if (forceKillFailTimer) clearTimeout(forceKillFailTimer);
      if (options.signal) {
        options.signal.removeEventListener("abort", triggerCancel);
      }
    };

    const watchdog = options.watchdogMs
      ? setTimeout(() => {
          if (settled) return;
          settled = true;
          executionAbort.abort();
          cleanupListeners();
          killProcessTreeBestEffort(child, { platform, forceImmediate: true });
          reject(new Error(`SRT worker watchdog timed out after ${options.watchdogMs}ms`));
        }, options.watchdogMs)
      : undefined;

    const triggerCancel = () => {
      executionAbort.abort();
      if (child.connected) {
        const cancelMsg: SrtWorkerCancelMessage = { type: "cancel" };
        child.send(cancelMsg, () => {});
      }
      cancelGraceTimer ??= setTimeout(() => {
        if (settled) return;
        killProcessTreeBestEffort(child, { platform, forceImmediate: true });
        forceKillFailTimer ??= setTimeout(() => {
          if (settled) return;
          settled = true;
          cleanupListeners();
          reject(
            new Error(
              `Force-killing SRT worker timed out after ${cancelGraceMs + forceKillVerifyMs}ms`,
            ),
          );
        }, forceKillVerifyMs);
      }, cancelGraceMs);
    };

    options.onCancelRegistered?.(triggerCancel);

    if (options.signal) {
      if (options.signal.aborted) {
        triggerCancel();
      } else {
        options.signal.addEventListener("abort", triggerCancel, { once: true });
      }
    }

    child.on(
      "message",
      (
        msg:
          | SrtWorkerAskRequest
          | SrtWorkerAsksDrainedMessage
          | SrtWorkerOutputMessage
          | SrtWorkerRunResponse,
      ) => {
        if (!msg || typeof msg !== "object") return;
        if (msg.type === "output") {
          options.onData?.(Buffer.from(msg.dataBase64, "base64"));
          return;
        }
        if (msg.type === "asks_drained") {
          executionAbort.abort();
          return;
        }
        if (msg.type === "ask_network") {
          void Promise.resolve(
            options.onAskNetwork
              ? options.onAskNetwork(msg.host, msg.port, executionAbort.signal)
              : { allow: false, reason: "network-denied-by-default" },
          )
            .catch((err) => ({
              allow: false,
              reason: err instanceof Error ? err.message : "network-callback-error",
            }))
            .then((decision) => {
              if (!child.connected) return;
              const reply: SrtWorkerAskResponse = {
                type: "ask_network_result",
                requestId: msg.requestId,
                allow: decision.allow,
                ...(decision.reason !== undefined ? { reason: decision.reason } : {}),
              };
              child.send(reply, () => {});
            });
          return;
        }
        if (msg.type === "result") {
          response = msg;
        }
      },
    );

    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      executionAbort.abort();
      cleanupListeners();
      reject(err);
    });

    child.on("exit", (code, signal) => {
      if (settled) return;
      settled = true;
      executionAbort.abort();
      cleanupListeners();
      if (response) {
        resolve(response);
        return;
      }
      const extra = Buffer.concat(workerStderr).toString("utf-8").trim();
      reject(
        new Error(
          `SRT worker exited unexpectedly (code=${String(code)}, signal=${String(signal)})${extra ? `: ${extra}` : ""}`,
        ),
      );
    });

    child.send(options.request);
  });
}
