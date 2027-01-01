import { access, mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  JsonlAuditLogger,
  MAX_AUDIT_COMMAND_LENGTH,
  prepareAuditCommand,
  type AuditLogEntry,
} from "../src/core/audit-log.ts";
import { validateConfigObject } from "../src/core/storage.ts";
import { createPiSentinelExtension } from "../src/index.ts";
import {
  createTempTestEnvironment,
  FakeExtensionHost,
  type TestTempEnvironment,
} from "./helpers/fake-extension-host.ts";
import { FakeSandboxRunner } from "./helpers/fake-sandbox-runner.ts";

async function readAuditEntries(sentinelHomeDir: string): Promise<AuditLogEntry[]> {
  const raw = await readFile(join(sentinelHomeDir, "audit.jsonl"), "utf-8");
  return raw
    .trim()
    .split(/\r?\n/)
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line) as AuditLogEntry);
}

describe("Audit logging (audit.jsonl)", () => {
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

  it("JsonlAuditLogger writes valid JSONL, rotates by size, truncates oversized commands, respects isEnabled, and swallows disk I/O errors", async () => {
    const env = await setupEnv();

    // 1. prepareAuditCommand preserves normal commands and truncates oversized ones
    const shortCmd = prepareAuditCommand("git status");
    expect(shortCmd).toEqual({ command: "git status" });

    const huge = "x".repeat(MAX_AUDIT_COMMAND_LENGTH + 500);
    const truncated = prepareAuditCommand(huge);
    expect(truncated.command.length).toBe(MAX_AUDIT_COMMAND_LENGTH);
    expect(truncated.command.endsWith("...")).toBe(true);
    expect(truncated.commandTruncated).toBe(true);
    expect(truncated.commandLength).toBe(huge.length);

    // 2. Size-based rotation keeps bounded archive files
    const logPath = join(env.sentinelHomeDir, "audit.jsonl");
    let enabled = true;
    const logger = new JsonlAuditLogger({
      filePath: logPath,
      maxFileBytes: 320,
      maxRotatedFiles: 2,
      isEnabled: () => enabled,
    });

    for (let i = 0; i < 6; i += 1) {
      await logger.record({
        event: "shell.command",
        outcome: "allow",
        projectKey: env.workspaceDir,
        mode: "workspace-write",
        policyVersion: i + 1,
        tool: "bash",
        command: `echo payload-${i}-${"a".repeat(90)}`,
      });
    }

    const currentEntries = await readAuditEntries(env.sentinelHomeDir);
    expect(currentEntries.length).toBeGreaterThan(0);
    expect(currentEntries.at(-1)?.policyVersion).toBe(6);

    const rotated1Raw = await readFile(join(env.sentinelHomeDir, "audit.1.jsonl"), "utf-8");
    expect(rotated1Raw.trim().length).toBeGreaterThan(0);
    const rotated2Raw = await readFile(join(env.sentinelHomeDir, "audit.2.jsonl"), "utf-8");
    expect(rotated2Raw.trim().length).toBeGreaterThan(0);
    await expect(access(join(env.sentinelHomeDir, "audit.3.jsonl"))).rejects.toThrow();

    // 3. Disabled logger performs no writes
    const countBeforeDisable = currentEntries.length;
    enabled = false;
    await logger.record({
      event: "shell.command",
      outcome: "deny",
      projectKey: env.workspaceDir,
      mode: "workspace-write",
      policyVersion: 99,
      tool: "bash",
      command: "should-not-be-logged",
    });
    expect(await readAuditEntries(env.sentinelHomeDir)).toHaveLength(countBeforeDisable);

    // 4. I/O error (target path is an existing directory) is swallowed cleanly without throwing
    const dirAsFile = join(env.sentinelHomeDir, "cannot-write-dir");
    await mkdir(dirAsFile, { recursive: true });
    const failingLogger = new JsonlAuditLogger({ filePath: dirAsFile });
    await expect(
      failingLogger.record({
        event: "session.start",
        outcome: "info",
        projectKey: env.workspaceDir,
        mode: "workspace-write",
        policyVersion: 1,
      }),
    ).resolves.toBeUndefined();
  });

  it("records session start, blocked reads, file writes, approval-only shell commands, unmanaged tools, and management commands, while keeping audit.jsonl Hard-Protected", async () => {
    const env = await setupEnv();
    const sshDir = join(env.homeDir, ".ssh");
    await mkdir(sshDir, { recursive: true });
    const sshKey = join(sshDir, "id_rsa");
    const wsFile = join(env.workspaceDir, "inside.txt");
    const outsideFile = join(env.outsideDir, "outside.txt");
    await Promise.all([
      writeFile(sshKey, "SECRET\n", "utf-8"),
      writeFile(wsFile, "init\n", "utf-8"),
      writeFile(outsideFile, "ext-init\n", "utf-8"),
    ]);

    const bashStub = {
      name: "bash",
      label: "bash",
      description: "stub bash",
      parameters: { type: "object", properties: { command: { type: "string" } }, required: ["command"] } as any,
      execute: async (_id: string, params: any) => ({
        content: [{ type: "text" as const, text: `ran:${params.command}` }],
        details: undefined,
      }),
    } as any;

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      onSelect: (_t, opts) => opts[0],
      onConfirm: () => true,
      thirdPartyTools: [
        {
          name: "mcp_fetch",
          execute: async () => ({ content: [{ type: "text", text: "fetched" }] }),
        },
      ],
      localBashOperations: {
        exec: async (_cmd, _cwd, opts) => {
          opts.onData(Buffer.from("ok\n"));
          return { exitCode: 0 };
        },
      },
    });

    await host.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        shellProtectionMode: "approval-only",
        defaultShellTools: { bash: bashStub },
      }),
    );

    // Allowed normal read does NOT create a file.read audit entry; denied .ssh read DOES
    await host.executeTool("read", { path: "inside.txt" });
    await expect(host.executeTool("read", { path: sshKey })).rejects.toThrow(/Permission denied/i);

    // audit.jsonl itself is inside Hard-Protected sentinelHomeDir -> cannot be read or modified by tools
    const auditFilePath = join(env.sentinelHomeDir, "audit.jsonl");
    await expect(host.executeTool("read", { path: auditFilePath })).rejects.toThrow(
      /Hard-Protected Path/i,
    );
    await expect(
      host.executeTool("write", { path: auditFilePath, content: "tampered\n" }),
    ).rejects.toThrow(/Hard-Protected Path/i);

    // Workspace write allowed without prompt; outside write approved permanently
    await host.executeTool("write", { path: "inside.txt", content: "v2\n" });
    host.setSelectHandler((_t, opts) => opts.find((o) => o.includes("记住此项目")));
    await host.executeTool("write", { path: outsideFile, content: "ext-v2\n" });

    // Shell approval-only: auto-readonly, user-approved session, session reuse, user-rejected, and user !
    await host.executeTool("bash", { command: "pwd" });
    host.setSelectHandler((_t, opts) => opts[2]); // session exact command
    await host.executeTool("bash", { command: "node qa.mjs" });
    await host.executeTool("bash", { command: "node qa.mjs" }); // session grant hit
    host.setSelectHandler((_t, opts) => opts[0]); // deny
    await expect(host.executeTool("bash", { command: "rm -rf build" })).rejects.toThrow(
      /rejected|denied/i,
    );
    await host.executeUserBash("echo local-user-cmd", { excludeFromContext: true });

    // Unmanaged tool: approved once, then rejected
    host.setSelectHandler((_t, opts) => opts[1]); // once
    await host.executeTool("mcp_fetch", { url: "https://example.com" });
    host.setSelectHandler((_t, opts) => opts[0]); // deny
    await expect(
      host.executeTool("mcp_fetch", { url: "https://example.com/2" }),
    ).rejects.toThrow(/rejected|denied/i);

    // Management commands: /permissions summary + mode change + /workspace + /approvals clear
    host.setSelectHandler((_t, opts) => opts[0]);
    await host.runCommand("permissions");
    const permSummary = host.uiRecord.notifications.at(-1)?.message ?? "";
    expect(permSummary).toContain("audit.jsonl");
    expect(permSummary).toContain("已开启");

    await host.runCommand("permissions", "read-only");
    const extraDir = join(env.outsideDir, "extra-ws");
    await mkdir(extraDir, { recursive: true });
    await host.runCommand("workspace", `add "${extraDir}"`);
    await host.runCommand("workspace", `remove "${extraDir}"`);
    await host.runCommand("approvals", "clear permanent");

    const entries = await readAuditEntries(env.sentinelHomeDir);
    expect(entries.every((e) => e.sessionId === "fake-session-id")).toBe(true);
    expect(entries.every((e) => typeof e.ts === "string" && typeof e.pid === "number")).toBe(true);

    // session.start
    expect(
      entries.some(
        (e) =>
          e.event === "session.start" &&
          e.outcome === "info" &&
          e.details?.shellProtectionMode === "approval-only",
      ),
    ).toBe(true);

    // file.read: only denied reads recorded (no allowed inside.txt)
    const readEntries = entries.filter((e) => e.event === "file.read");
    expect(readEntries.every((e) => e.outcome === "deny")).toBe(true);
    expect(readEntries.some((e) => e.target?.toLowerCase().includes("id_rsa"))).toBe(true);
    expect(readEntries.some((e) => e.target?.toLowerCase().includes("audit.jsonl"))).toBe(true);

    // file.write: workspace allow, permanent approval with grantId, and Hard-Protected deny (no file content leaked)
    const writeEntries = entries.filter((e) => e.event === "file.write");
    expect(
      writeEntries.some((e) => e.outcome === "allow" && e.decisionSource === "workspace"),
    ).toBe(true);
    expect(
      writeEntries.some(
        (e) =>
          e.outcome === "allow" &&
          e.decisionSource === "user-approved" &&
          e.scope === "permanent" &&
          typeof e.grantId === "string",
      ),
    ).toBe(true);
    expect(
      writeEntries.some(
        (e) => e.outcome === "deny" && e.target?.toLowerCase().includes("audit.jsonl"),
      ),
    ).toBe(true);
    expect(JSON.stringify(writeEntries)).not.toContain("ext-v2");

    // shell.command: auto-readonly, user-approved session, grant:session reuse, user-rejected, user-bash:local
    const shellEntries = entries.filter((e) => e.event === "shell.command");
    expect(
      shellEntries.some(
        (e) => e.command === "pwd" && e.outcome === "allow" && e.decisionSource === "auto-readonly",
      ),
    ).toBe(true);
    expect(
      shellEntries.some(
        (e) =>
          e.command === "node qa.mjs" &&
          e.outcome === "allow" &&
          e.decisionSource === "user-approved" &&
          e.scope === "session" &&
          typeof e.grantId === "string",
      ),
    ).toBe(true);
    expect(
      shellEntries.some(
        (e) =>
          e.command === "node qa.mjs" &&
          e.outcome === "allow" &&
          e.decisionSource === "grant:session",
      ),
    ).toBe(true);
    expect(
      shellEntries.some(
        (e) =>
          e.command === "rm -rf build" &&
          e.outcome === "deny" &&
          e.decisionSource === "user-rejected",
      ),
    ).toBe(true);
    expect(
      shellEntries.some(
        (e) =>
          e.tool === "user-bash" &&
          e.command === "echo local-user-cmd" &&
          e.outcome === "allow" &&
          e.decisionSource === "user-bash:local" &&
          e.details?.excludeFromContext === true,
      ),
    ).toBe(true);

    // unmanaged_tool
    const unmanagedEntries = entries.filter((e) => e.event === "unmanaged_tool");
    expect(
      unmanagedEntries.some(
        (e) =>
          e.tool === "mcp_fetch" &&
          e.outcome === "allow" &&
          e.decisionSource === "user-approved" &&
          e.scope === "once",
      ),
    ).toBe(true);
    expect(
      unmanagedEntries.some(
        (e) =>
          e.tool === "mcp_fetch" &&
          e.outcome === "deny" &&
          e.decisionSource === "user-rejected",
      ),
    ).toBe(true);

    // management commands
    expect(
      entries.some(
        (e) =>
          e.event === "policy.mode_change" &&
          e.outcome === "applied" &&
          e.details?.from === "workspace-write" &&
          e.details?.to === "read-only",
      ),
    ).toBe(true);
    expect(entries.some((e) => e.event === "workspace.add" && e.outcome === "applied")).toBe(true);
    expect(entries.some((e) => e.event === "workspace.remove" && e.outcome === "applied")).toBe(
      true,
    );
    expect(
      entries.some(
        (e) =>
          e.event === "approval.clear" && e.outcome === "applied" && e.scope === "permanent",
      ),
    ).toBe(true);
  });

  it("records os-sandbox shell executions, writeRoots approvals, and network access decisions", async () => {
    const env = await setupEnv();
    const extraDir = join(env.outsideDir, "sandbox-extra");
    await mkdir(extraDir, { recursive: true });

    const sandboxRunner = new FakeSandboxRunner({
      handler: async (req) => {
        // Simulate two outbound connections during the sandboxed command: one allowed once, one denied
        const allowedRes = await req.onAskNetwork?.("api.example.com", 443);
        const deniedRes = await req.onAskNetwork?.("blocked.example.com", 443);
        req.onData?.(Buffer.from(`net:${allowedRes?.allow}:${deniedRes?.allow}\n`));
        return {
          exitCode: 0,
          aborted: false,
          timedOut: false,
          isolatedTempDir: "/tmp/pi-sentinel-exec-stub",
          tempDirCleaned: true,
        };
      },
    });

    await writeFile(
      join(env.sentinelHomeDir, "config.json"),
      JSON.stringify({
        schemaVersion: 1,
        denyDomains: ["blocked.example.com"],
      }),
      "utf-8",
    );

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      onSelect: (_t, opts) => opts[1], // once
    });

    await host.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        shellProtectionMode: "os-sandbox",
        sandboxRunner,
      }),
    );

    await host.executeTool("bash", {
      command: "curl https://api.example.com",
      writeRoots: [extraDir],
    });

    const entries = await readAuditEntries(env.sentinelHomeDir);
    expect(
      entries.some(
        (e) =>
          e.event === "shell.write_roots" &&
          e.outcome === "allow" &&
          e.decisionSource === "user-approved" &&
          e.scope === "once",
      ),
    ).toBe(true);
    expect(
      entries.some(
        (e) =>
          e.event === "shell.command" &&
          e.outcome === "allow" &&
          e.decisionSource === "os-sandbox",
      ),
    ).toBe(true);
    expect(
      entries.some(
        (e) =>
          e.event === "network.access" &&
          e.target === "api.example.com:443" &&
          e.outcome === "allow" &&
          e.decisionSource === "user-approved" &&
          e.scope === "once",
      ),
    ).toBe(true);
    expect(
      entries.some(
        (e) =>
          e.event === "network.access" &&
          e.target === "blocked.example.com:443" &&
          e.outcome === "deny" &&
          e.decisionSource === "deny-rule",
      ),
    ).toBe(true);
  });

  it("supports config.json auditLogEnabled=false and keeps audit logging active when config.json is corrupted (Fail-Closed)", async () => {
    const env = await setupEnv();
    const configPath = join(env.sentinelHomeDir, "config.json");

    // 1. Validate config schema check
    expect(validateConfigObject({ schemaVersion: 1 }, env.homeDir).auditLogEnabled).toBe(true);
    expect(
      validateConfigObject({ schemaVersion: 1, auditLogEnabled: false }, env.homeDir)
        .auditLogEnabled,
    ).toBe(false);
    expect(() =>
      validateConfigObject({ schemaVersion: 1, auditLogEnabled: "no" }, env.homeDir),
    ).toThrow(/boolean/i);

    // 2. auditLogEnabled: false prevents creating audit.jsonl
    await writeFile(
      configPath,
      JSON.stringify({ schemaVersion: 1, auditLogEnabled: false }),
      "utf-8",
    );

    const host = new FakeExtensionHost({ cwd: env.workspaceDir });
    await host.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        shellProtectionMode: "approval-only",
      }),
    );

    await host.executeTool("write", { path: "silent.txt", content: "ok\n" });
    await expect(access(join(env.sentinelHomeDir, "audit.jsonl"))).rejects.toThrow();

    host.setSelectHandler((_t, opts) => opts[0]);
    await host.runCommand("permissions");
    expect(host.uiRecord.notifications.at(-1)?.message ?? "").toContain("已关闭");

    // 3. Corrupted config.json enters Fail-Closed AND forces audit logging back ON so lock denials are audited
    await writeFile(configPath, "{ broken-config", "utf-8");
    await host.emitSessionStart("reload");
    await expect(
      host.executeTool("write", { path: "blocked.txt", content: "no\n" }),
    ).rejects.toThrow(/config\.json|corrupted/i);

    const entries = await readAuditEntries(env.sentinelHomeDir);
    expect(
      entries.some(
        (e) =>
          e.event === "session.start" && e.details?.configStatus === "corrupted",
      ),
    ).toBe(true);
    expect(
      entries.some(
        (e) =>
          e.event === "file.write" &&
          e.outcome === "deny" &&
          e.decisionSource === "policy",
      ),
    ).toBe(true);
  });
});
