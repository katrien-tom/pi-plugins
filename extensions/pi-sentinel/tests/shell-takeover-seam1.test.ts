import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { validateConfigObject } from "../src/core/storage.ts";
import type { ShellSandboxPolicy } from "../src/core/types.ts";
import { createPiSentinelExtension } from "../src/pi/extension.ts";
import type {
  SandboxExecutionRequest,
  SandboxExecutionResult,
  SandboxRunner,
  SandboxStatus,
} from "../src/sandbox/types.ts";
import {
  createTempTestEnvironment,
  FakeExtensionHost,
  type TestTempEnvironment,
} from "./helpers/fake-extension-host.ts";
import { FakeSandboxRunner } from "./helpers/fake-sandbox-runner.ts";

class ProgrammableSandboxRunner extends FakeSandboxRunner {
  constructor(
    handler?: (
      req: SandboxExecutionRequest,
      resolvedPolicy: ShellSandboxPolicy,
    ) => Promise<SandboxExecutionResult>,
  ) {
    super(handler ? { handler } : {});
  }
}

describe("Ticket 08: Restricted Shell Takeover via Extension Host Seam (Seam 1)", () => {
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

  it("takes over bash, powershell, !, and !! while preserving active tool set (does not auto-activate powershell)", async () => {
    const env = await setupEnv();
    const runner = new ProgrammableSandboxRunner();

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      initialActiveTools: ["read", "bash", "edit", "write"],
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

    expect(host.getActiveTools()).toEqual(["read", "bash", "edit", "write"]);
    expect(host.getRegisteredTool("bash")).toBeDefined();
    expect(host.getRegisteredTool("powershell")).toBeDefined();
    expect(host.uiRecord.statuses.get("pi-sentinel")).toMatch(/workspace-write.*sandbox:ready/i);

    const bashRes = await host.executeTool("bash", { command: "echo hi-bash" });
    expect(bashRes.content[0].text).toContain("sandboxed:bash:echo hi-bash");

    const psRes = await host.executeTool("powershell", { command: "Write-Output hi-ps" });
    expect(psRes.content[0].text).toContain("sandboxed:powershell:Write-Output hi-ps");

    const bangChunks: string[] = [];
    const bangRes = await host.executeUserBash("echo hi-bang", {
      excludeFromContext: false,
      onChunk: (c) => bangChunks.push(c),
    });
    expect(bangRes.exitCode).toBe(0);
    expect(bangRes.output).toContain("sandboxed:user-bash:echo hi-bang");
    expect(bangChunks.join("")).toContain("sandboxed:user-bash:echo hi-bang");
    expect(host.bashExecutionHistory[0]?.excludeFromContext).toBe(false);

    const doubleBangRes = await host.executeUserBash("echo hi-double-bang", {
      excludeFromContext: true,
    });
    expect(doubleBangRes.exitCode).toBe(0);
    expect(doubleBangRes.output).toContain("sandboxed:user-bash:echo hi-double-bang");
    expect(host.bashExecutionHistory[1]?.excludeFromContext).toBe(true);

    expect(runner.calls).toHaveLength(4);
    for (const call of runner.calls) {
      expect(call.resolvedPolicy.allowWrite.length).toBeGreaterThanOrEqual(1);
      expect(call.resolvedPolicy.allowLocalBinding).toBe(false);
    }
  });

  it("uses empty allowWrite in read-only mode, bypasses SRT in full-access, and hard-blocks when config.json is corrupted", async () => {
    const env = await setupEnv();
    const runner = new ProgrammableSandboxRunner();
    const localBashSpy = vi.fn(async () => ({
      content: [{ type: "text" as const, text: "local-unrestricted-bash" }],
      details: undefined,
    }));
    const localUserBashSpy = vi.fn(
      async (cmd: string, _cwd: string, opts: { onData: (d: Buffer) => void }) => {
        opts.onData(Buffer.from(`local-user-bash:${cmd}\n`));
        return { exitCode: 0 };
      },
    );

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      onConfirm: () => true,
      localBashOperations: { exec: localUserBashSpy },
    });

    await host.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        sandboxRunner: runner,
        defaultShellTools: {
          bash: {
            name: "bash",
            label: "bash",
            description: "local bash",
            parameters: {} as any,
            execute: localBashSpy,
          } as any,
        },
      }),
    );

    await host.runCommand("permissions", "read-only");
    await host.executeTool("bash", { command: "ls" });
    expect(runner.calls).toHaveLength(1);
    expect(runner.calls[0]?.resolvedPolicy.allowWrite).toEqual([]);

    await host.runCommand("permissions", "full-access");
    const fullBash = await host.executeTool("bash", { command: "echo unrestricted" });
    expect(fullBash.content[0].text).toBe("local-unrestricted-bash");
    expect(localBashSpy).toHaveBeenCalledTimes(1);

    const fullUserBang = await host.executeUserBash("echo local-bang", {
      excludeFromContext: true,
    });
    expect(fullUserBang.output).toContain("local-user-bash:echo local-bang");
    expect(localUserBashSpy).toHaveBeenCalledTimes(1);
    expect(runner.calls).toHaveLength(1);

    await writeFile(join(env.sentinelHomeDir, "config.json"), "{ broken", "utf8");
    await host.emitSessionStart("reload");
    await expect(host.executeTool("bash", { command: "echo nope" })).rejects.toThrow(
      /corrupted|fail-closed|denied/i,
    );
    await expect(host.executeUserBash("echo nope")).rejects.toThrow(/corrupted|fail-closed|denied/i);
    expect(runner.calls).toHaveLength(1);
  });

  it("preserves real-time streaming updates, user abort, command timeout, and non-zero exit codes", async () => {
    const env = await setupEnv();
    const runner = new ProgrammableSandboxRunner(async (req) => {
      if (req.command === "stream-me") {
        req.onData?.(Buffer.from("chunk-1\n"));
        await new Promise((r) => setTimeout(r, 20));
        req.onData?.(Buffer.from("chunk-2\n"));
        return {
          exitCode: 0,
          timedOut: false,
          aborted: false,
          isolatedTempDir: "/tmp/exec-1",
          tempDirCleaned: true,
        };
      }
      if (req.command === "abort-me") {
        req.onData?.(Buffer.from("partial-before-abort\n"));
        return {
          exitCode: null,
          timedOut: false,
          aborted: true,
          isolatedTempDir: "/tmp/exec-2",
          tempDirCleaned: true,
        };
      }
      if (req.command === "timeout-me") {
        req.onData?.(Buffer.from("partial-before-timeout\n"));
        return {
          exitCode: null,
          timedOut: true,
          aborted: false,
          isolatedTempDir: "/tmp/exec-3",
          tempDirCleaned: true,
        };
      }
      req.onData?.(Buffer.from("err-body\n"));
      return {
        exitCode: 42,
        timedOut: false,
        aborted: false,
        isolatedTempDir: "/tmp/exec-4",
        tempDirCleaned: true,
      };
    });

    const host = new FakeExtensionHost({ cwd: env.workspaceDir });
    await host.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        sandboxRunner: runner,
      }),
    );

    const updates: string[] = [];
    const streamRes = await host.executeTool(
      "bash",
      { command: "stream-me" },
      {
        onUpdate: (partial) => {
          const text = partial?.content?.[0]?.text;
          if (text) updates.push(text);
        },
      },
    );
    expect(streamRes.content[0].text).toContain("chunk-1");
    expect(streamRes.content[0].text).toContain("chunk-2");
    expect(updates.length).toBeGreaterThanOrEqual(1);

    const ac = new AbortController();
    await expect(
      host.executeTool("bash", { command: "abort-me" }, { signal: ac.signal }),
    ).rejects.toThrow(/partial-before-abort[\s\S]*Command aborted/i);

    await expect(
      host.executeTool("bash", { command: "timeout-me", timeout: 2 }),
    ).rejects.toThrow(/partial-before-timeout[\s\S]*timed out after 2 seconds/i);

    const failRes = await host.executeTool("bash", { command: "fail-42" });
    expect(failRes.isError).toBe(true);
    expect(failRes.content[0].text).toMatch(/err-body[\s\S]*exited with code 42/i);
    expect(failRes.structuredContent?.exit_code).toBe(42);
  });

  it("serializes concurrent shell executions, evaluates fresh policy at queue head, and refreshes status bar on cleanup-dirty", async () => {
    const env = await setupEnv();
    let inFlight = 0;
    let maxInFlight = 0;
    let releaseFirst!: () => void;

    const runner = new ProgrammableSandboxRunner(async (req) => {
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      if (req.command === "cmd-1") {
        await new Promise<void>((resolve) => {
          releaseFirst = resolve;
        });
      } else if (req.command === "cmd-dirty") {
        runner.status = { health: "cleanup-dirty", reason: "mock reset failed" };
      }
      inFlight -= 1;
      req.onData?.(Buffer.from(`done:${req.command}\n`));
      return {
        exitCode: 0,
        timedOut: false,
        aborted: false,
        isolatedTempDir: "/tmp/exec-q",
        tempDirCleaned: true,
      };
    });

    const host = new FakeExtensionHost({ cwd: env.workspaceDir });
    await host.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        sandboxRunner: runner,
      }),
    );

    const p1 = host.executeTool("bash", { command: "cmd-1" });
    const p2 = host.executeTool("bash", { command: "cmd-2" });
    await new Promise((r) => setTimeout(r, 10));

    // Switch mode to read-only while cmd-1 is running and cmd-2 is queued
    await host.runCommand("permissions", "read-only");
    releaseFirst();

    await Promise.all([p1, p2]);
    expect(maxInFlight).toBe(1);
    expect(runner.calls).toHaveLength(2);
    expect(runner.calls[0]?.resolvedPolicy.allowWrite.length).toBe(1);
    // Queued cmd-2 must pick up the new read-only policy (allowWrite = []), not stale workspace-write
    expect(runner.calls[1]?.resolvedPolicy.allowWrite).toEqual([]);

    // Transition to cleanup-dirty immediately updates status bar to error styling + sends alert
    host.uiRecord.notifications.length = 0;
    await host.executeTool("bash", { command: "cmd-dirty" });
    const status = host.uiRecord.statuses.get("pi-sentinel") ?? "";
    expect(status).toMatch(/^\[error\]/);
    expect(status).toContain("sandbox:cleanup-dirty");
    expect(host.uiRecord.notifications.some((n) => n.type === "error" && /cleanup-dirty/.test(n.message))).toBe(
      true,
    );
  });

  it("reports uncontrolled shell entries in both /permissions and status bar (never claiming ready) when takeover fails", async () => {
    const env = await setupEnv();
    const runner = new ProgrammableSandboxRunner();

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      failingRegistrations: {
        tools: ["powershell"],
        events: ["user_bash"],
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

    const status = host.uiRecord.statuses.get("pi-sentinel") ?? "";
    expect(status).not.toMatch(/sandbox:ready/i);
    expect(status).toMatch(/powershell/);
    expect(status).toMatch(/未受保护|unprotected/i);

    host.uiRecord.notifications.length = 0;
    await host.runCommand("permissions");
    const permNote = host.uiRecord.notifications.at(-1);
    expect(permNote?.type).toBe("warning");
    expect(permNote?.message).toContain("powershell");
    expect(permNote?.message).toContain("!");
    expect(permNote?.message).toContain("!!");
    expect(permNote?.message).toMatch(/未受控入口/);
    expect(permNote?.message).toMatch(/沙箱状态\s*:\s*ready/);
  });

  it("builds POSIX os-sandbox denyRead/denyWrite cleanly (keeping pluginRootDir out of denyRead) and validates shell auto-allow config fields", async () => {
    const env = await setupEnv();
    const makeMockFs = () => ({
      realpath: async (p: string) => p,
      lstat: async () => ({
        isSymbolicLink: false,
        isDirectory: true,
        isFile: false,
        isSpecialDevice: false,
        nlink: 1n,
        dev: 1n,
        ino: 1n,
      }),
      access: async () => {},
      readFile: async () => Buffer.from("", "utf-8"),
      writeFile: async () => {},
      readFileSafe: async () => Buffer.from("", "utf-8"),
      writeFileSafe: async () => {},
      mkdir: async () => {},
      readdirWithTypes: async () => [],
    });

    const linuxRunner = new ProgrammableSandboxRunner();
    const linuxHost = new FakeExtensionHost({ cwd: "/workspace" });
    await linuxHost.load(
      createPiSentinelExtension({
        startupCwd: "/workspace",
        homeDir: "/home/dev",
        sentinelHomeDir: "/home/dev/.pi/agent/pi-sentinel",
        pluginRootDir: "/opt/pi-sentinel",
        platform: "linux",
        fsPort: makeMockFs(),
        storage: {
          configFilePath: "/home/dev/.pi/agent/pi-sentinel/config.json",
          approvalsFilePath: "/home/dev/.pi/agent/pi-sentinel/approvals.json",
          loadConfig: async () => ({
            status: "ok",
            filePath: "/home/dev/.pi/agent/pi-sentinel/config.json",
            config: {
              schemaVersion: 1,
              denyRead: [
                { path: "/home/dev/FutureDir", match: "subtree", isDirectory: true },
                { path: "/home/dev/.npmrc", match: "subtree" },
              ],
              denyWrite: [
                { path: "/home/dev/.pi/agent/pi-sentinel", match: "subtree" },
                { path: "/home/dev/.gitconfig", match: "exact" },
              ],
              denyDomains: [],
              disabledDefaultCredentialDirs: [],
              allowLocalBinding: false,
              autoAllowSafeReadOnlyShellCommands: true,
              extraSafeReadOnlyShellCommands: [],
              auditLogEnabled: true,
            },
          }),
          loadApprovals: async () => ({
            status: "absent",
            filePath: "/home/dev/.pi/agent/pi-sentinel/approvals.json",
            projects: {},
          }),
          saveApprovals: async () => {},
        },
        sandboxRunner: linuxRunner,
      }),
    );

    await linuxHost.executeTool("bash", { command: "echo check-linux-deny" });
    const linuxPolicy = linuxRunner.calls[0]!.resolvedPolicy;
    expect(linuxPolicy.denyRead).toContain("/home/dev/.pi/agent/pi-sentinel");
    expect(linuxPolicy.denyRead).toContain("/home/dev/.ssh");
    expect(linuxPolicy.denyRead).toContain("/home/dev/FutureDir");
    expect(linuxPolicy.denyRead).toContain("/home/dev/.npmrc");
    expect(linuxPolicy.denyRead).not.toContain("/opt/pi-sentinel");
    expect(linuxPolicy.denyWrite).toContain("/home/dev/.pi/agent/pi-sentinel");
    expect(linuxPolicy.denyWrite).toContain("/opt/pi-sentinel");
    expect(linuxPolicy.denyWrite).toContain("/home/dev/.gitconfig");
    expect(linuxPolicy.denyRead.some((p) => p.endsWith("\\"))).toBe(false);

    // storage.ts validates path hints plus approval-only read-only shell config fields
    const parsedConfig = validateConfigObject(
      {
        schemaVersion: 1,
        denyRead: ["~/FutureDir/", "~/.npmrc"],
        denyWrite: [{ path: "/etc/exact-trailing/", match: "exact" }],
        autoAllowSafeReadOnlyShellCommands: false,
        extraSafeReadOnlyShellCommands: ["  npm run typecheck  ", "git status"],
      },
      "/home/dev",
      "linux",
    );
    expect(parsedConfig.denyRead).toEqual([
      { path: "/home/dev/FutureDir", match: "subtree", isDirectory: true },
      { path: "/home/dev/.npmrc", match: "subtree" },
    ]);
    expect(parsedConfig.denyWrite).toEqual([
      { path: "/etc/exact-trailing", match: "exact" },
    ]);
    expect(parsedConfig.autoAllowSafeReadOnlyShellCommands).toBe(false);
    expect(parsedConfig.extraSafeReadOnlyShellCommands).toEqual([
      "npm run typecheck",
      "git status",
    ]);

    expect(() =>
      validateConfigObject(
        { schemaVersion: 1, extraSafeReadOnlyShellCommands: ["echo ok\nrm -rf /"] },
        "/home/dev",
        "linux",
      ),
    ).toThrow(/single-line/i);
    expect(() =>
      validateConfigObject(
        { schemaVersion: 1, autoAllowSafeReadOnlyShellCommands: "yes" },
        "/home/dev",
        "linux",
      ),
    ).toThrow(/boolean/i);
    expect(env.workspaceDir).toBeTruthy();
  });
});
