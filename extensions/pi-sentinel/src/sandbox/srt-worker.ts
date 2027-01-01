import { spawn, type ChildProcess } from "node:child_process";
import { constants as osConstants } from "node:os";
import process from "node:process";
import type { Readable } from "node:stream";
import {
  SandboxManager,
  type SandboxRuntimeConfig,
} from "@anthropic-ai/sandbox-runtime";
import type { ShellSandboxPolicy } from "../core/types.ts";
import { killProcessTreeBestEffort } from "./process-utils.ts";

export interface SrtWorkerRunRequest {
  readonly type: "run";
  readonly command: string;
  readonly cwd: string;
  readonly binShell?: string;
  readonly policy: ShellSandboxPolicy;
  readonly useAskCallback?: boolean;
  readonly timeoutMs?: number;
  readonly isolatedTempDir?: string;
  readonly streamOutput?: boolean;
  readonly extraEnv?: Readonly<Record<string, string>>;
}

export interface SrtWorkerCancelMessage {
  readonly type: "cancel";
}

export interface SrtWorkerOutputMessage {
  readonly type: "output";
  readonly stream: "stdout" | "stderr";
  readonly dataBase64: string;
}

export interface SrtWorkerAskRequest {
  readonly type: "ask_network";
  readonly requestId: string;
  readonly host: string;
  readonly port: number | undefined;
}

export interface SrtWorkerAskResponse {
  readonly type: "ask_network_result";
  readonly requestId: string;
  readonly allow: boolean;
  readonly reason?: string;
}

export interface SrtWorkerAsksDrainedMessage {
  readonly type: "asks_drained";
}

export interface SrtWorkerRunResponse {
  readonly type: "result";
  readonly ok: boolean;
  readonly exitCode: number | null;
  readonly timedOut: boolean;
  readonly aborted?: boolean;
  readonly stdout: string;
  readonly stderr: string;
  readonly error?: string;
  readonly resetError?: string;
  readonly timings: {
    readonly initializeMs: number;
    readonly wrapMs: number;
    readonly execMs: number;
    readonly resetMs: number;
    readonly totalMs: number;
  };
}

type ParentMessage = SrtWorkerRunRequest | SrtWorkerAskResponse | SrtWorkerCancelMessage;

type WorkerOutgoingMessage =
  | SrtWorkerAskRequest
  | SrtWorkerAsksDrainedMessage
  | SrtWorkerOutputMessage
  | SrtWorkerRunResponse;

const PROTECTED_ENV_KEYS = new Set([
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "ALL_PROXY",
  "NO_PROXY",
  "SANDBOX_RUNTIME",
  "SSL_CERT_FILE",
  "NODE_EXTRA_CA_CERTS",
  "REQUESTS_CA_BUNDLE",
  "CURL_CA_BUNDLE",
  "GIT_SSL_CAINFO",
  "GIT_CONFIG_COUNT",
  "TEMP",
  "TMP",
  "TMPDIR",
]);

const POSIX_SIGKILL_ESCALATION_MS = 2_000;

const pendingAsks = new Map<
  string,
  (response: { allow: boolean; reason?: string }) => void
>();
let askSeq = 0;
let cancelRequested = false;
let activeChild: ChildProcess | undefined;

export function quotePosixSingle(arg: string): string {
  return `'${arg.replace(/'/g, `'\\''`)}'`;
}

/**
 * Prepends an inner POSIX shell prologue so per-execution `TEMP`/`TMP`/`TMPDIR` and
 * `unset NO_PROXY no_proxy` take effect INSIDE the sandbox after SRT's own `bwrap --setenv`
 * (Linux) or `env ... /usr/bin/sandbox-exec` (macOS) injection — using only public SRT APIs
 * without depending on private SRT internal environment variables.
 */
export function applyPosixCommandEnvOverlay(
  command: string,
  isolatedTempDir: string | undefined,
  allowLocalBinding: boolean | undefined,
): string {
  const statements: string[] = [];
  if (isolatedTempDir) {
    const quoted = quotePosixSingle(isolatedTempDir);
    statements.push(`export TEMP=${quoted} TMP=${quoted} TMPDIR=${quoted}`);
  }
  if (!allowLocalBinding) {
    statements.push("unset NO_PROXY no_proxy");
  }
  if (statements.length === 0) {
    return command;
  }
  return `${statements.join("; ")}\n${command}`;
}

function toLiteralFsEntries(
  paths: readonly string[] | undefined,
): Array<string | { path: string; literal: true }> {
  if (!paths || paths.length === 0) {
    return [];
  }
  return paths.map((p) => (/[*?[\]]/.test(p) ? { path: p, literal: true as const } : p));
}

function sendMessageAsync(msg: WorkerOutgoingMessage): Promise<void> {
  return new Promise((resolve) => {
    if (typeof process.send !== "function" || !process.connected) {
      resolve();
      return;
    }
    process.send(msg, () => {
      resolve();
    });
  });
}

function drainPendingAsks(reason: string): void {
  for (const resolver of pendingAsks.values()) {
    resolver({ allow: false, reason });
  }
  pendingAsks.clear();
}

function killChildProcessTree(child: ChildProcess): void {
  killProcessTreeBestEffort(child, {
    platform: process.platform,
    forceImmediate: false,
    escalationMs: POSIX_SIGKILL_ESCALATION_MS,
  });
}

function resolveExitCode(code: number | null, signal: NodeJS.Signals | null): number | null {
  if (code !== null) {
    return code;
  }
  if (signal) {
    const signalNum = osConstants.signals[signal];
    return typeof signalNum === "number" ? 128 + signalNum : 1;
  }
  return null;
}

function askParentForNetwork(
  host: string,
  port: number | undefined,
): Promise<boolean | { allow: false; reason: string }> {
  if (cancelRequested) {
    return Promise.resolve(
      SandboxManager.askCallbackDenyReason
        ? { allow: false, reason: "command-aborted" }
        : false,
    );
  }
  return new Promise((resolve) => {
    const requestId = `ask-${++askSeq}`;
    pendingAsks.set(requestId, (answer) => {
      if (answer.allow) {
        resolve(true);
      } else if (answer.reason && SandboxManager.askCallbackDenyReason) {
        resolve({ allow: false, reason: answer.reason });
      } else {
        resolve(false);
      }
    });
    void sendMessageAsync({
      type: "ask_network",
      requestId,
      host,
      port,
    });
  });
}

async function resetSandboxSafe(): Promise<{ resetMs: number; resetError?: string }> {
  const start = performance.now();
  try {
    await SandboxManager.reset();
    return { resetMs: performance.now() - start };
  } catch (err) {
    return {
      resetMs: performance.now() - start,
      resetError: err instanceof Error ? err.message : String(err),
    };
  }
}

function buildFilteredExtraEnv(
  extraEnv: Readonly<Record<string, string>> | undefined,
): Record<string, string> {
  const safe: Record<string, string> = {};
  if (!extraEnv) {
    return safe;
  }
  for (const [key, value] of Object.entries(extraEnv)) {
    const upper = key.toUpperCase();
    if (PROTECTED_ENV_KEYS.has(upper) || upper.startsWith("GIT_CONFIG_")) {
      continue;
    }
    safe[key] = value;
  }
  return safe;
}

function injectOverlayEnv(
  argv: readonly string[],
  baseEnv: NodeJS.ProcessEnv,
  isolatedTempDir: string | undefined,
  extraEnv: Readonly<Record<string, string>> | undefined,
  allowLocalBinding: boolean | undefined,
): { readonly argv: string[]; readonly env: NodeJS.ProcessEnv } {
  const safeExtra = buildFilteredExtraEnv(extraEnv);
  const overlayPairs: Record<string, string> = { ...safeExtra };
  if (isolatedTempDir) {
    overlayPairs.TEMP = isolatedTempDir;
    overlayPairs.TMP = isolatedTempDir;
    overlayPairs.TMPDIR = isolatedTempDir;
  }

  const nextEnv: NodeJS.ProcessEnv = { ...baseEnv, ...overlayPairs };
  // Defense-in-depth on outer spawn env; actual inner sandbox NO_PROXY/TMPDIR override is
  // enforced by applyPosixCommandEnvOverlay() before wrapWithSandboxArgv().
  if (!allowLocalBinding) {
    delete nextEnv.NO_PROXY;
    delete nextEnv.no_proxy;
  }

  return {
    argv: [...argv],
    env: nextEnv,
  };
}

function attachOutputStream(
  stream: Readable | null,
  streamName: "stdout" | "stderr",
  streamOutput: boolean,
  chunks: Buffer[],
): void {
  stream?.on("data", (chunk: Buffer) => {
    if (streamOutput) {
      void sendMessageAsync({
        type: "output",
        stream: streamName,
        dataBase64: chunk.toString("base64"),
      });
    } else {
      chunks.push(chunk);
    }
  });
}

async function handleRun(req: SrtWorkerRunRequest): Promise<void> {
  const totalStart = performance.now();
  let initializeMs = 0;
  let wrapMs = 0;
  let execMs = 0;
  let resetMs = 0;
  let initialized = false;
  let resetError: string | undefined;

  let ok = false;
  let exitCode: number | null = null;
  let timedOut = false;
  let aborted = false;
  let stdout = "";
  let stderr = "";
  let error: string | undefined;

  try {
    if (cancelRequested) {
      aborted = true;
      ok = true;
      return;
    }

    const config: SandboxRuntimeConfig = {
      filesystem: {
        allowWrite: toLiteralFsEntries(req.policy.allowWrite),
        denyRead: toLiteralFsEntries(req.policy.denyRead),
        denyWrite: toLiteralFsEntries(req.policy.denyWrite),
      },
      network: {
        allowedDomains: [...req.policy.allowedDomains],
        deniedDomains: [...req.policy.deniedDomains],
        allowLocalBinding: req.policy.allowLocalBinding,
      },
    };

    const initStart = performance.now();
    await SandboxManager.initialize(
      config,
      req.useAskCallback
        ? (params) => askParentForNetwork(params.host, params.port)
        : undefined,
    );
    initializeMs = performance.now() - initStart;
    initialized = true;

    if (cancelRequested) {
      aborted = true;
      ok = true;
      return;
    }

    const commandForWrap = applyPosixCommandEnvOverlay(
      req.command,
      req.isolatedTempDir,
      req.policy.allowLocalBinding,
    );

    const wrapStart = performance.now();
    const wrapped = await SandboxManager.wrapWithSandboxArgv(
      commandForWrap,
      req.binShell,
      undefined,
      undefined,
      req.cwd,
    );
    wrapMs = performance.now() - wrapStart;

    const { argv: spawnArgv, env: spawnEnv } = injectOverlayEnv(
      wrapped.argv,
      wrapped.env,
      req.isolatedTempDir,
      req.extraEnv,
      req.policy.allowLocalBinding,
    );

    const exe = spawnArgv[0];
    if (!exe) {
      throw new Error("SandboxManager.wrapWithSandboxArgv returned empty argv");
    }

    if (cancelRequested) {
      aborted = true;
      ok = true;
      return;
    }

    const execStart = performance.now();
    const execResult = await new Promise<{
      exitCode: number | null;
      timedOut: boolean;
      aborted: boolean;
      stdout: string;
      stderr: string;
    }>((resolve, reject) => {
      const child = spawn(exe, spawnArgv.slice(1), {
        cwd: req.cwd,
        env: spawnEnv,
        shell: false,
        detached: process.platform !== "win32",
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true,
      });
      activeChild = child;

      const stdoutChunks: Buffer[] = [];
      const stderrChunks: Buffer[] = [];
      let childTimedOut = false;

      attachOutputStream(child.stdout, "stdout", Boolean(req.streamOutput), stdoutChunks);
      attachOutputStream(child.stderr, "stderr", Boolean(req.streamOutput), stderrChunks);

      if (cancelRequested) {
        killChildProcessTree(child);
      }

      const timer = req.timeoutMs
        ? setTimeout(() => {
            childTimedOut = true;
            killChildProcessTree(child);
          }, req.timeoutMs)
        : undefined;

      child.on("error", (err) => {
        activeChild = undefined;
        if (timer) clearTimeout(timer);
        reject(err);
      });

      child.on("close", (code, signal) => {
        activeChild = undefined;
        if (timer) clearTimeout(timer);
        resolve({
          exitCode: resolveExitCode(code, signal),
          timedOut: childTimedOut,
          aborted: cancelRequested,
          stdout: req.streamOutput ? "" : Buffer.concat(stdoutChunks).toString("utf-8"),
          stderr: req.streamOutput ? "" : Buffer.concat(stderrChunks).toString("utf-8"),
        });
      });
    });
    execMs = performance.now() - execStart;

    ok = true;
    exitCode = execResult.exitCode;
    timedOut = execResult.timedOut;
    aborted = execResult.aborted;
    stdout = execResult.stdout;
    stderr = execResult.stderr;
  } catch (err) {
    error = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
  } finally {
    const hadPendingAsks = pendingAsks.size > 0;
    drainPendingAsks("sandbox-execution-ended");
    if (hadPendingAsks) {
      // Abort any still-open interactive network approval dialog immediately on child exit
      // instead of leaving it dangling while reset() tears down ACLs and proxies.
      await sendMessageAsync({ type: "asks_drained" });
    }

    if (initialized) {
      const resetResult = await resetSandboxSafe();
      resetMs = resetResult.resetMs;
      resetError = resetResult.resetError;
    }

    await sendMessageAsync({
      type: "result",
      ok,
      exitCode,
      timedOut,
      ...(aborted ? { aborted: true } : {}),
      stdout,
      stderr,
      ...(error !== undefined ? { error } : {}),
      ...(resetError !== undefined ? { resetError } : {}),
      timings: {
        initializeMs,
        wrapMs,
        execMs,
        resetMs,
        totalMs: performance.now() - totalStart,
      },
    });

    // Exit once IPC flushes so lingering half-open upstream proxy sockets cannot keep the
    // single-command worker alive after SandboxManager.reset() has already finished.
    if (typeof process.disconnect === "function" && process.connected) {
      const fallback = setTimeout(() => process.exit(0), 250);
      fallback.unref();
      process.once("disconnect", () => process.exit(0));
      process.disconnect();
    } else {
      process.exit(0);
    }
  }
}

if (typeof process.send === "function") {
  process.on("message", (msg: ParentMessage) => {
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "cancel") {
      cancelRequested = true;
      drainPendingAsks("command-aborted");
      if (activeChild) {
        killChildProcessTree(activeChild);
      }
      return;
    }
    if (msg.type === "ask_network_result") {
      const resolver = pendingAsks.get(msg.requestId);
      if (resolver) {
        pendingAsks.delete(msg.requestId);
        resolver(
          msg.reason !== undefined
            ? { allow: msg.allow, reason: msg.reason }
            : { allow: msg.allow },
        );
      }
      return;
    }
    if (msg.type === "run") {
      void handleRun(msg);
    }
  });
}
