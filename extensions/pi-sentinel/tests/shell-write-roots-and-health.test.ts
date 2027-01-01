import { EventEmitter } from "node:events";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { createPiSentinelExtension } from "../src/pi/extension.ts";
import { SandboxManager, type SandboxWorkerLike } from "../src/sandbox/sandbox-manager.ts";
import type { SrtWorkerRunRequest } from "../src/sandbox/srt-worker.ts";
import {
  createTempTestEnvironment,
  FakeExtensionHost,
  type TestTempEnvironment,
} from "./helpers/fake-extension-host.ts";
import { FakeSandboxRunner, type FakeSandboxRunnerOptions } from "./helpers/fake-sandbox-runner.ts";

class FakeFaultWorker extends EventEmitter implements SandboxWorkerLike {
  readonly stderr = new EventEmitter();
  readonly pid = 99999;
  connected = true;
  private readonly behavior: (
    req: SrtWorkerRunRequest,
    worker: FakeFaultWorker,
  ) => void;

  constructor(behavior: (req: SrtWorkerRunRequest, worker: FakeFaultWorker) => void) {
    super();
    this.behavior = behavior;
  }

  send(msg: any, cb?: (err: Error | null) => void): boolean {
    cb?.(null);
    if (msg?.type === "run") {
      setTimeout(() => this.behavior(msg, this), 5);
    } else if (msg?.type === "cancel") {
      this.emit("cancel_received");
    }
    return true;
  }

  kill(_signal?: NodeJS.Signals | number): boolean {
    this.connected = false;
    setTimeout(() => this.emit("exit", null, "SIGKILL"), 5);
    return true;
  }
}

class CoordinatingStubSandboxRunner extends FakeSandboxRunner {
  constructor(options?: FakeSandboxRunnerOptions) {
    super({
      trackActiveExecution: true,
      ...(options ?? {}),
      handler:
        options?.handler ??
        (async (req) => {
          req.onData?.(Buffer.from(`ok:${req.command}\n`));
          return {
            exitCode: 0,
            timedOut: false,
            aborted: false,
            isolatedTempDir: "/tmp/exec-stub",
            tempDirCleaned: true,
          };
        }),
    });
  }
}

describe("Ticket 09: Shell writeRoots, policy-switch coordination, and SandboxHealth recovery", () => {
  const envs: TestTempEnvironment[] = [];

  async function setupEnv(): Promise<TestTempEnvironment> {
    const env = await createTempTestEnvironment();
    envs.push(env);
    return env;
  }

  afterEach(async () => {
    while (envs.length > 0) {
      const env = envs.pop();
      if (env) {
        await env.cleanup();
      }
    }
  });

  it("prompts with default-deny details for writeRoots + reason, blocks on reject/invalid target, and never lets model disable sandbox", async () => {
    const env = await setupEnv();
    const extraDir = join(env.outsideDir, "build-out");
    await mkdir(extraDir, { recursive: true });
    const runner = new CoordinatingStubSandboxRunner({ singleCommandSupported: true });

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      onSelect: (_title, options) => options[0], // Default: 拒绝
    });

    await host.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        sandboxRunner: runner,
      }),
    );

    // Schema exposes writeRoots and reason on both bash and powershell, and NO sandbox-disable option
    for (const toolName of ["bash", "powershell"] as const) {
      const tool = host.getRegisteredTool(toolName);
      const props = (tool?.parameters as any)?.properties ?? {};
      expect(props.writeRoots).toBeDefined();
      expect(props.reason).toBeDefined();
      expect(props.dangerouslyDisableSandbox).toBeUndefined();
      expect(props.noSandbox).toBeUndefined();
    }

    // 1. Default deny does not execute command, displays full command, cwd, canonical path, reference-only reason, no permanent option
    await expect(
      host.executeTool("bash", {
        command: "npm run build",
        writeRoots: [extraDir],
        reason: "emit bundle artifacts",
        dangerouslyDisableSandbox: true,
      }),
    ).rejects.toThrow(/rejected|denied/i);
    await expect(
      host.executeTool("powershell", {
        command: "Write-Output build",
        writeRoots: [extraDir],
        reason: "powershell artifact output",
      }),
    ).rejects.toThrow(/rejected|denied/i);
    expect(runner.calls).toHaveLength(0);
    expect(host.uiRecord.selectCalls).toHaveLength(2);

    const dialog = host.uiRecord.selectCalls[0]!;
    expect(dialog.options[0]).toBe("拒绝");
    expect(dialog.options).toHaveLength(3);
    expect(dialog.options.some((o) => /永久|记住/.test(o))).toBe(false);
    expect(dialog.title).toContain("npm run build");
    expect(dialog.title).toContain("build-out");
    expect(dialog.title).toContain("emit bundle artifacts");
    expect(dialog.title).toMatch(/仅供参考/);

    expect(host.uiRecord.selectCalls[1]!.title).toContain("powershell");
    expect(host.uiRecord.selectCalls[1]!.title).toContain("powershell artifact output");

    // 2. Non-existent writeRoot or HardProtectedPath writeRoot is hard-denied without prompting
    await expect(
      host.executeTool("bash", {
        command: "echo x",
        writeRoots: [join(env.outsideDir, "does-not-exist")],
      }),
    ).rejects.toThrow(/exist|directory|denied/i);
    await expect(
      host.executeTool("bash", {
        command: "echo x",
        writeRoots: [env.sentinelHomeDir],
      }),
    ).rejects.toThrow(/Hard-Protected|denied/i);
    expect(host.uiRecord.selectCalls).toHaveLength(2);
    expect(runner.calls).toHaveLength(0);

    // 3. Even if model passes dangerouslyDisableSandbox: true without writeRoots, command still executes inside sandbox
    await host.executeTool("bash", {
      command: "echo still-sandboxed",
      dangerouslyDisableSandbox: true,
    });
    expect(runner.calls).toHaveLength(1);
  });

  it("enforces platform gate for single-command vs session-only writeRoots, isolates session shell grants from Workspace and file-write grants", async () => {
    const env = await setupEnv();
    const extraDir = join(env.outsideDir, "shared-artifacts");
    await mkdir(extraDir, { recursive: true });
    const fileInExtraDir = join(extraDir, "single.txt");
    await writeFile(fileInExtraDir, "initial", "utf8");

    // Part A: Degraded platform (singleCommandSupported = false) -> ONLY deny + session options (no single-command, no permanent)
    const degradedRunner = new CoordinatingStubSandboxRunner({ singleCommandSupported: false });
    const degradedHost = new FakeExtensionHost({
      cwd: env.workspaceDir,
      onSelect: (_title, options) => options[1], // session shell writeRoot
    });
    await degradedHost.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        sandboxRunner: degradedRunner,
      }),
    );

    await degradedHost.executeTool("bash", {
      command: "echo build",
      writeRoots: [extraDir],
      reason: "write artifacts",
    });

    const degradedDialog = degradedHost.uiRecord.selectCalls[0]!;
    expect(degradedDialog.options).toHaveLength(2);
    expect(degradedDialog.options[0]).toBe("拒绝");
    expect(degradedDialog.options.some((o) => /本次命令|TemporaryWriteRoot/.test(o))).toBe(false);
    expect(degradedDialog.options.some((o) => /永久|记住/.test(o))).toBe(false);
    expect(degradedDialog.title).toMatch(/会话级|关闭.*单次|不支持.*单次/);
    expect(degradedRunner.calls[0]?.resolvedPolicy.allowWrite.some((p) => p.includes("shared-artifacts"))).toBe(
      true,
    );

    // Session shell writeRoot is NOT added to Workspace -> /workspace does not list it,
    // /permissions DOES surface it as Shell-only writable, and `write` file tool STILL prompts!
    degradedHost.uiRecord.notifications.length = 0;
    await degradedHost.runCommand("workspace");
    expect(degradedHost.uiRecord.notifications.at(-1)?.message).not.toContain("shared-artifacts");

    degradedHost.uiRecord.notifications.length = 0;
    degradedHost.setSelectHandler((_title, options) => options[0]); // keep current mode
    await degradedHost.runCommand("permissions");
    expect(degradedHost.uiRecord.notifications.at(-1)?.message).toContain("shared-artifacts");
    expect(degradedHost.uiRecord.notifications.at(-1)?.message).toMatch(/仅限 Shell/);

    const promptsBeforeFileWrite = degradedHost.uiRecord.selectCalls.length;
    degradedHost.setSelectHandler((_title, options) => options[0]); // Reject file write
    await expect(
      degradedHost.executeTool("write", { path: fileInExtraDir, content: "from-write-tool" }),
    ).rejects.toThrow(/rejected|denied/i);
    expect(degradedHost.uiRecord.selectCalls.length).toBe(promptsBeforeFileWrite + 1);

    // /approvals lists the session shell-write-root grant and revoking it forces the next bash writeRoots call to prompt again
    degradedHost.uiRecord.notifications.length = 0;
    degradedHost.setSelectHandler((_title, options) =>
      options.find((opt) => opt.includes("shared-artifacts")),
    );
    await degradedHost.runCommand("approvals");
    const approvalsText = degradedHost.uiRecord.notifications.map((n) => n.message).join("\n");
    expect(approvalsText).toContain("shell-write-root");
    expect(approvalsText).toContain("shared-artifacts");

    const promptsBeforeRetry = degradedHost.uiRecord.selectCalls.length;
    degradedHost.setSelectHandler((_title, options) => options[0]); // Reject
    await expect(
      degradedHost.executeTool("bash", { command: "echo build2", writeRoots: [extraDir] }),
    ).rejects.toThrow(/rejected|denied/i);
    expect(degradedHost.uiRecord.selectCalls.length).toBe(promptsBeforeRetry + 1);

    // Part B: Approving a single file write does NOT grant Shell access to its parent directory
    degradedHost.setSelectHandler((_title, options) => options[2]); // 当前 Pi Session 允许写入此文件
    await degradedHost.executeTool("write", { path: fileInExtraDir, content: "file-only-ok" });
    expect(await readFile(fileInExtraDir, "utf-8")).toBe("file-only-ok");

    // Plain bash call must NOT have extraDir in allowWrite
    await degradedHost.executeTool("bash", { command: "echo check-policy" });
    const latestShellPolicy = degradedRunner.calls.at(-1)!.resolvedPolicy;
    expect(latestShellPolicy.allowWrite.some((p) => p.includes("shared-artifacts"))).toBe(false);

    // Requesting extraDir via bash writeRoots must STILL prompt (file grant does not satisfy directory grant)
    const promptsBeforeDirAsk = degradedHost.uiRecord.selectCalls.length;
    degradedHost.setSelectHandler((_title, options) => options[0]);
    await expect(
      degradedHost.executeTool("bash", { command: "echo need-dir", writeRoots: [extraDir] }),
    ).rejects.toThrow(/rejected|denied/i);
    expect(degradedHost.uiRecord.selectCalls.length).toBe(promptsBeforeDirAsk + 1);
  });

  it("pauses new shell commands and coordinates wait or cancel when policy changes mid-execution", async () => {
    const env = await setupEnv();
    let releaseWaitCmd!: () => void;
    let cmd1Cancelled = false;
    const events: string[] = [];

    const runner = new CoordinatingStubSandboxRunner({
      handler: async (req, _policy, control) => {
        events.push(`start:${req.command}`);
        if (req.command === "long-cmd") {
          await new Promise<void>((resolve) => {
            control.onCancel(() => {
              cmd1Cancelled = true;
              resolve();
            });
          });
        } else if (req.command === "wait-cmd") {
          await new Promise<void>((resolve) => {
            releaseWaitCmd = resolve;
          });
        }
        events.push(`end:${req.command}`);
        return {
          exitCode: cmd1Cancelled && req.command === "long-cmd" ? null : 0,
          timedOut: false,
          aborted: cmd1Cancelled && req.command === "long-cmd",
          isolatedTempDir: "/tmp/exec-coord",
          tempDirCleaned: true,
        };
      },
    });

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      onSelect: (_title, options) => {
        // First coordination: choose "立即取消当前命令并待清理完成后应用"
        return options.find((o) => /取消当前命令/.test(o)) ?? options[0];
      },
    });

    await host.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        sandboxRunner: runner,
      }),
    );

    const runningCmd = host.executeTool("bash", { command: "long-cmd" });
    await new Promise((r) => setTimeout(r, 15));
    expect(runner.isExecutionActive()).toBe(true);

    const switchPromise = host.runCommand("permissions", "read-only");
    const queuedNewCmd = host.executeTool("bash", { command: "after-switch" });

    await expect(runningCmd).rejects.toThrow(/aborted/i);
    await switchPromise;
    await queuedNewCmd;

    expect(cmd1Cancelled).toBe(true);
    expect(events).toEqual([
      "start:long-cmd",
      "end:long-cmd",
      "start:after-switch",
      "end:after-switch",
    ]);
    expect(runner.calls[1]?.resolvedPolicy.allowWrite).toEqual([]);

    // Second coordination: choose WAIT branch while switching back to workspace-write
    host.setSelectHandler((_title, options) => options.find((o) => /等待当前命令结束/.test(o)) ?? options[0]);
    const waitCmd = host.executeTool("bash", { command: "wait-cmd" });
    await new Promise((r) => setTimeout(r, 15));
    const waitSwitch = host.runCommand("permissions", "workspace-write");
    const afterWaitCmd = host.executeTool("bash", { command: "after-wait" });
    await new Promise((r) => setTimeout(r, 20));
    releaseWaitCmd();
    await Promise.all([waitCmd, waitSwitch, afterWaitCmd]);
    expect(runner.calls.at(-1)?.resolvedPolicy.allowWrite.length).toBe(1);
  });

  it("enforces all 4 SandboxHealth states with fault-injected workers, keeps file tools working, and requires explicit /permissions recovery to exit cleanup-dirty", async () => {
    const env = await setupEnv();
    const wsFile = join(env.workspaceDir, "still-works.txt");

    // 1. uninitialized (sandbox backend not initialized yet)
    const uninitManager = new SandboxManager({
      platform: "linux",
      environmentProbe: async () => ({
        health: "uninitialized",
        reason: "SRT 沙箱后端尚未初始化",
      }),
    });
    const uninitHost = new FakeExtensionHost({ cwd: env.workspaceDir });
    await uninitHost.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        sandboxRunner: uninitManager,
      }),
    );
    expect(uninitHost.uiRecord.statuses.get("pi-sentinel")).toContain("sandbox:uninitialized");
    await expect(uninitHost.executeTool("bash", { command: "echo blocked" })).rejects.toThrow(
      /uninitialized/i,
    );
    // Built-in file tools continue working normally
    await uninitHost.executeTool("write", { path: wsFile, content: "file-tools-ok" });
    expect(await readFile(wsFile, "utf-8")).toBe("file-tools-ok");

    // 2. unavailable (e.g., SRT dependency missing)
    const unavailManager = new SandboxManager({
      platform: "linux",
      environmentProbe: async () => ({
        health: "unavailable",
        reason: "缺少 bwrap 依赖",
      }),
    });
    const unavailHost = new FakeExtensionHost({ cwd: env.workspaceDir });
    await unavailHost.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        sandboxRunner: unavailManager,
      }),
    );
    expect(unavailHost.uiRecord.statuses.get("pi-sentinel")).toContain("sandbox:unavailable");
    await expect(unavailHost.executeTool("bash", { command: "echo blocked" })).rejects.toThrow(
      /unavailable|bwrap/i,
    );

    // 3. ready -> worker returns resetError -> transitions to cleanup-dirty -> blocks subsequent shell -> /permissions recover restores ready
    let workerCallCount = 0;
    const dirtyManager = new SandboxManager({
      tempBaseDir: join(env.rootDir, "sandbox-tmp"),
      environmentProbe: async () => ({ health: "ready" }),
      workerFactory: () => {
        workerCallCount += 1;
        return new FakeFaultWorker((_req, w) => {
          w.emit("message", {
            type: "result",
            ok: true,
            exitCode: 0,
            timedOut: false,
            stdout: "",
            stderr: "",
            ...(workerCallCount === 1 ? { resetError: "simulated ACL reset failure" } : {}),
            timings: { initializeMs: 1, wrapMs: 1, execMs: 1, resetMs: 1, totalMs: 4 },
          });
          w.connected = false;
          w.emit("exit", 0, null);
        });
      },
    });

    const dirtyHost = new FakeExtensionHost({ cwd: env.workspaceDir });
    await dirtyHost.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        sandboxRunner: dirtyManager,
      }),
    );

    // First command completes but worker reports resetError -> SandboxHealth becomes cleanup-dirty
    await dirtyHost.executeTool("bash", { command: "echo trigger-dirty" });
    expect(dirtyManager.getStatus().health).toBe("cleanup-dirty");
    expect(dirtyHost.uiRecord.statuses.get("pi-sentinel")).toMatch(/^\[error\].*sandbox:cleanup-dirty/);

    // Subsequent restricted shell command (even with writeRoots) is blocked BEFORE prompting!
    const promptsBeforeDirtyCall = dirtyHost.uiRecord.selectCalls.length;
    await expect(
      dirtyHost.executeTool("bash", {
        command: "echo blocked-while-dirty",
        writeRoots: [env.outsideDir],
      }),
    ).rejects.toThrow(/cleanup-dirty[\s\S]*permissions recover/i);
    expect(dirtyHost.uiRecord.selectCalls.length).toBe(promptsBeforeDirtyCall);
    expect(workerCallCount).toBe(1);

    // Built-in file tools STILL work while sandbox is cleanup-dirty
    await dirtyHost.executeTool("write", { path: wsFile, content: "still-works-during-dirty" });
    expect(await readFile(wsFile, "utf-8")).toBe("still-works-during-dirty");

    // Explicit recovery via interactive `/permissions` menu clears cleanup-dirty -> ready
    dirtyHost.setSelectHandler((_title, options) =>
      options.find((o) => /SandboxHealth recovery|自检/.test(o)),
    );
    await dirtyHost.runCommand("permissions");
    expect(dirtyManager.getStatus().health).toBe("ready");
    expect(dirtyHost.uiRecord.statuses.get("pi-sentinel")).toContain("sandbox:ready");

    // Restricted shell works again after explicit recovery
    await dirtyHost.executeTool("bash", { command: "echo after-recover" });
    expect(workerCallCount).toBe(2);

    // 4. Force-kill failure on cancel -> transitions cleanly to cleanup-dirty (no deadlock!)
    const stubbornManager = new SandboxManager({
      platform: "linux",
      tempBaseDir: join(env.rootDir, "sandbox-tmp-stubborn"),
      environmentProbe: async () => ({ health: "ready" }),
      cancelGraceMs: 25,
      forceKillVerifyMs: 25,
      workerFactory: () => {
        const w = new FakeFaultWorker(() => {
          // Intentionally never emits result or exit even on cancel/kill
        });
        w.kill = () => false;
        return w;
      },
    });
    await stubbornManager.initialize();
    const ac = new AbortController();
    const stubbornRun = stubbornManager.runCommand({
      shell: "bash",
      command: "hang-forever",
      cwd: env.workspaceDir,
      signal: ac.signal,
      policy: {
        allowWrite: [env.workspaceDir],
        denyRead: [],
        denyWrite: [],
        allowedDomains: [],
        deniedDomains: [],
        allowLocalBinding: false,
      },
    });
    setTimeout(() => ac.abort(), 10);
    await expect(stubbornRun).rejects.toThrow(/Force-killing SRT worker timed out/i);
    expect(stubbornManager.getStatus().health).toBe("cleanup-dirty");

    // 5. Worker SRT startup failure (ok: false) -> transitions to unavailable
    const startupFailManager = new SandboxManager({
      platform: "linux",
      tempBaseDir: join(env.rootDir, "sandbox-tmp-startfail"),
      environmentProbe: async () => ({ health: "ready" }),
      workerFactory: () =>
        new FakeFaultWorker((_req, w) => {
          w.emit("message", {
            type: "result",
            ok: false,
            exitCode: null,
            timedOut: false,
            stdout: "",
            stderr: "",
            error: "srt initialize failed: bwrap execve error",
            timings: { initializeMs: 1, wrapMs: 0, execMs: 0, resetMs: 0, totalMs: 1 },
          });
          w.connected = false;
          w.emit("exit", 0, null);
        }),
    });
    await startupFailManager.initialize();
    await expect(
      startupFailManager.runCommand({
        shell: "bash",
        command: "echo fail-init",
        cwd: env.workspaceDir,
        policy: {
          allowWrite: [env.workspaceDir],
          denyRead: [],
          denyWrite: [],
          allowedDomains: [],
          deniedDomains: [],
          allowLocalBinding: false,
        },
      }),
    ).rejects.toThrow(/bwrap execve error/i);
    expect(startupFailManager.getStatus().health).toBe("unavailable");
  });

  it("SandboxManager rejects win32 cleanly as unavailable (ADR-0006 retired Windows srt-win)", async () => {
    const winManager = new SandboxManager({ platform: "win32" });
    const status = await winManager.initialize();
    expect(status.health).toBe("unavailable");
    expect(status.reason).toMatch(/approval-only|ADR-0006/i);
  });

  it("aborts pending onAskNetwork executionSignal immediately when worker emits asks_drained before reset finishes", async () => {
    const env = await setupEnv();
    let abortedAtDrained = false;
    let askSignal: AbortSignal | undefined;

    const manager = new SandboxManager({
      platform: "linux",
      tempBaseDir: join(env.rootDir, "sandbox-tmp-asks-drained"),
      environmentProbe: async () => ({ health: "ready" }),
      workerFactory: () =>
        new FakeFaultWorker((_req, w) => {
          w.emit("message", {
            type: "ask_network",
            requestId: "ask-1",
            host: "example.com",
            port: 443,
          });
          setTimeout(() => {
            w.emit("message", { type: "asks_drained" });
            abortedAtDrained = Boolean(askSignal?.aborted);
            setTimeout(() => {
              w.emit("message", {
                type: "result",
                ok: true,
                exitCode: 28,
                timedOut: false,
                stdout: "",
                stderr: "",
                timings: { initializeMs: 1, wrapMs: 1, execMs: 10, resetMs: 25, totalMs: 37 },
              });
              w.connected = false;
              w.emit("exit", 0, null);
            }, 25);
          }, 15);
        }),
    });
    await manager.initialize();

    const res = await manager.runCommand({
      shell: "bash",
      command: "curl -m 1 https://example.com/",
      cwd: env.workspaceDir,
      onAskNetwork: async (_host, _port, signal) => {
        askSignal = signal;
        await new Promise<void>((resolve) => {
          if (signal?.aborted) {
            resolve();
            return;
          }
          signal?.addEventListener("abort", () => resolve(), { once: true });
        });
        return { allow: false, reason: "aborted" };
      },
      policy: {
        allowWrite: [env.workspaceDir],
        denyRead: [],
        denyWrite: [],
        allowedDomains: [],
        deniedDomains: [],
        allowLocalBinding: false,
      },
    });

    expect(res.exitCode).toBe(28);
    expect(abortedAtDrained).toBe(true);
  });
});
