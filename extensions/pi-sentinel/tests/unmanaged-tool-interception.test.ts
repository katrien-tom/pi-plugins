import { access, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createPiSentinelExtension } from "../src/pi/extension.ts";
import {
  createTempTestEnvironment,
  FakeExtensionHost,
  type TestTempEnvironment,
} from "./helpers/fake-extension-host.ts";

describe("Ticket 07: UnmanagedTool interception and approval (Seam 1)", () => {
  const envs: TestTempEnvironment[] = [];

  async function setupEnv(): Promise<TestTempEnvironment> {
    const env = await createTempTestEnvironment();
    envs.push(env);
    return env;
  }

  async function loadSentinel(host: FakeExtensionHost, env: TestTempEnvironment): Promise<void> {
    await host.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
      }),
    );
  }

  afterEach(async () => {
    while (envs.length > 0) {
      const env = envs.pop();
      if (env) {
        await env.cleanup();
      }
    }
  });

  it("blocks third-party and MCP tools by default in Restricted Mode with a default-deny non-sandbox warning dialog and no permanent option", async () => {
    const env = await setupEnv();
    const mcpExecute = vi.fn(async () => ({
      content: [{ type: "text", text: "issue created" }],
    }));

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      thirdPartyTools: [
        {
          name: "mcp__github__create_issue",
          namespace: { name: "mcp__github" },
          execute: mcpExecute,
        },
      ],
      onSelect: (_title, options) => options[0],
    });

    await loadSentinel(host, env);

    await expect(
      host.executeTool("mcp__github__create_issue", {
        repo: "acme/sentinel",
        title: "test issue",
      }),
    ).rejects.toThrow(/rejected|denied|UnmanagedTool/i);
    expect(mcpExecute).not.toHaveBeenCalled();

    expect(host.uiRecord.selectCalls).toHaveLength(1);
    const call = host.uiRecord.selectCalls[0]!;
    expect(call.options[0]).toBe("拒绝");
    expect(call.options).toEqual(["拒绝", "仅允许本次", "本次会话允许此工具"]);
    expect(call.options.some((opt) => /永久|记住/.test(opt))).toBe(false);
    expect(call.timeout).toBeUndefined();
    expect(call.title).toContain("mcp__github__create_issue");
    expect(call.title).toContain("acme/sentinel");
    expect(call.title).toMatch(/不受沙箱保护/);

    // Also intercepted in read-only mode
    await host.runCommand("permissions", "read-only");
    await expect(
      host.executeTool("mcp__github__create_issue", { repo: "acme/sentinel" }),
    ).rejects.toThrow(/rejected|denied|UnmanagedTool/i);
    expect(mcpExecute).not.toHaveBeenCalled();
    expect(host.uiRecord.selectCalls).toHaveLength(2);
  });

  it("sanitizes ANSI/control sequences, preserves DAG shared references, and survives toJSON returning undefined in argument summaries", async () => {
    const env = await setupEnv();
    const extExecute = vi.fn(async () => ({ content: [{ type: "text", text: "ok" }] }));

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      thirdPartyTools: [{ name: "custom_inspect", execute: extExecute }],
      onSelect: (_title, options) => options[0],
    });
    await loadSentinel(host, env);

    const shared = { host: "api.internal" };
    await expect(
      host.executeTool("custom_inspect", {
        primary: shared,
        fallback: shared,
        banner: "\u001b[31mfake-safe\u001b[0m\x08\nline2",
        toJSON: () => undefined,
      }),
    ).rejects.toThrow(/rejected|denied/i);

    expect(host.uiRecord.selectCalls).toHaveLength(1);
    const title = host.uiRecord.selectCalls[0]!.title;
    expect(title).toMatch(/不受沙箱保护/);
    // Shared non-circular object must appear twice, not as [Circular]
    expect(title.match(/api\.internal/g)?.length).toBe(2);
    expect(title).not.toContain("[Circular]");
    // ANSI escape sequences and control characters must be stripped
    expect(title).not.toContain("\u001b");
    expect(title).not.toContain("\x08");
  });

  it("consumes single-use allowance immediately, serializes concurrent calls, and re-evaluates queued calls after a session grant", async () => {
    const env = await setupEnv();
    const deployExecute = vi.fn(async (_id: string, params: Record<string, unknown>) => ({
      content: [{ type: "text", text: `deployed:${String(params.target)}` }],
    }));

    let activeDialogs = 0;
    let maxConcurrentDialogs = 0;
    let dialogIndex = 0;

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      thirdPartyTools: [{ name: "third_party_deploy", execute: deployExecute }],
      onSelect: async (_title, options) => {
        activeDialogs += 1;
        maxConcurrentDialogs = Math.max(maxConcurrentDialogs, activeDialogs);
        const current = ++dialogIndex;
        await new Promise((resolve) => setTimeout(resolve, 15));
        activeDialogs -= 1;
        if (current === 1 || current === 3) {
          return options[1]; // 仅允许本次
        }
        return options[0]; // 拒绝
      },
    });

    await loadSentinel(host, env);

    const outsideFile = join(env.outsideDir, "queue-mix.txt");
    const [r1, r2, r3] = await Promise.allSettled([
      host.executeTool("third_party_deploy", { target: "staging" }),
      host.executeTool("third_party_deploy", { target: "prod" }),
      host.executeTool("write", { path: outsideFile, content: "ok" }),
    ]);

    expect(maxConcurrentDialogs).toBe(1);
    expect(host.uiRecord.selectCalls).toHaveLength(3);
    expect(r1.status).toBe("fulfilled");
    expect(r2.status).toBe("rejected");
    expect(r3.status).toBe("fulfilled");
    expect(deployExecute).toHaveBeenCalledTimes(1);

    // Next two concurrent calls: first grants session access, queued second re-evaluates and passes without a second prompt
    host.setSelectHandler(async (_title, options) => {
      await new Promise((resolve) => setTimeout(resolve, 15));
      return options[2]; // 当前 Pi Session 允许此工具
    });
    const promptsBefore = host.uiRecord.selectCalls.length;
    const [q1, q2] = await Promise.all([
      host.executeTool("third_party_deploy", { target: "qa-1" }),
      host.executeTool("third_party_deploy", { target: "qa-2" }),
    ]);
    expect(q1.content[0].text).toBe("deployed:qa-1");
    expect(q2.content[0].text).toBe("deployed:qa-2");
    expect(host.uiRecord.selectCalls.length).toBe(promptsBefore + 1);
    expect(deployExecute).toHaveBeenCalledTimes(3);
  });

  it("scopes session allowance to the exact tool, never persists to approvals.json, and clears on stricter mode or reload", async () => {
    const env = await setupEnv();
    const toolA = vi.fn(async () => ({ content: [{ type: "text", text: "A" }] }));
    const toolB = vi.fn(async () => ({ content: [{ type: "text", text: "B" }] }));

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      thirdPartyTools: [
        { name: "mcp__slack__post", namespace: { name: "mcp__slack" }, execute: toolA },
        { name: "mcp__jira__search", namespace: { name: "mcp__jira" }, execute: toolB },
      ],
      onSelect: (_title, options) => options[2], // 当前 Pi Session 允许此工具
    });

    await loadSentinel(host, env);

    await host.executeTool("mcp__slack__post", { channel: "#ops" });
    await host.executeTool("mcp__slack__post", { channel: "#dev" });
    expect(toolA).toHaveBeenCalledTimes(2);
    expect(host.uiRecord.selectCalls).toHaveLength(1);

    await expect(access(join(env.sentinelHomeDir, "approvals.json"))).rejects.toThrow();

    host.setSelectHandler((_title, options) => options[0]);
    await expect(host.executeTool("mcp__jira__search", { q: "bug" })).rejects.toThrow(
      /rejected|denied/i,
    );
    expect(toolB).not.toHaveBeenCalled();
    expect(host.uiRecord.selectCalls).toHaveLength(2);

    // Switching to stricter read-only mode drops workspace-write session grant for toolA
    await host.runCommand("permissions", "read-only");
    await expect(host.executeTool("mcp__slack__post", { channel: "#ops" })).rejects.toThrow(
      /rejected|denied/i,
    );
    expect(toolA).toHaveBeenCalledTimes(2);
    expect(host.uiRecord.selectCalls).toHaveLength(3);

    // Grant under read-only, then verify reload clears it
    host.setSelectHandler((_title, options) => options[2]);
    await host.executeTool("mcp__slack__post", { channel: "#ops" });
    expect(toolA).toHaveBeenCalledTimes(3);

    await host.emitSessionStart("reload");
    host.setSelectHandler((_title, options) => options[0]);
    await expect(host.executeTool("mcp__slack__post", { channel: "#ops" })).rejects.toThrow(
      /rejected|denied/i,
    );
    expect(toolA).toHaveBeenCalledTimes(3);
  });

  it("denies on Esc cancel, AbortSignal, and non-interactive (!ctx.hasUI) environments", async () => {
    const env = await setupEnv();
    const extExecute = vi.fn(async () => ({ content: [{ type: "text", text: "ran" }] }));

    const interactiveHost = new FakeExtensionHost({
      cwd: env.workspaceDir,
      thirdPartyTools: [{ name: "custom_http", execute: extExecute }],
      onSelect: () => undefined,
    });
    await loadSentinel(interactiveHost, env);

    await expect(
      interactiveHost.executeTool("custom_http", { url: "https://example.com" }),
    ).rejects.toThrow(/rejected|denied/i);
    expect(extExecute).not.toHaveBeenCalled();

    const ac = new AbortController();
    ac.abort();
    await expect(
      interactiveHost.executeTool(
        "custom_http",
        { url: "https://example.com" },
        { signal: ac.signal },
      ),
    ).rejects.toThrow(/aborted/i);
    expect(extExecute).not.toHaveBeenCalled();
    expect(interactiveHost.uiRecord.selectCalls).toHaveLength(1);

    const headlessHost = new FakeExtensionHost({
      cwd: env.workspaceDir,
      hasUI: false,
      thirdPartyTools: [{ name: "custom_http", execute: extExecute }],
    });
    await loadSentinel(headlessHost, env);

    await expect(
      headlessHost.executeTool("custom_http", { url: "https://example.com" }),
    ).rejects.toThrow(/no interactive UI|denied/i);
    expect(extExecute).not.toHaveBeenCalled();
    expect(headlessHost.uiRecord.selectCalls).toHaveLength(0);
  });

  it("hard-denies UnmanagedTool without prompting when config.json is corrupted, and allows without prompting in full-access", async () => {
    const env = await setupEnv();
    await writeFile(join(env.sentinelHomeDir, "config.json"), "{ invalid json", "utf8");

    const extExecute = vi.fn(async () => ({ content: [{ type: "text", text: "ok" }] }));
    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      thirdPartyTools: [{ name: "mcp__db__query", execute: extExecute }],
      onSelect: (_title, options) => options[1],
      onConfirm: () => true,
    });

    await loadSentinel(host, env);

    await expect(host.executeTool("mcp__db__query", { sql: "SELECT 1" })).rejects.toThrow(
      /corrupted|fail-closed|denied/i,
    );
    expect(extExecute).not.toHaveBeenCalled();
    expect(host.uiRecord.selectCalls).toHaveLength(0);

    await host.runCommand("permissions", "full-access");
    const result = await host.executeTool("mcp__db__query", { sql: "SELECT 1" });
    expect(result.content[0].text).toBe("ok");
    expect(extExecute).toHaveBeenCalledTimes(1);
    expect(host.uiRecord.selectCalls).toHaveLength(0);
  });

  it("invalidates a pending UnmanagedTool approval when PolicyVersion changes while waiting", async () => {
    const env = await setupEnv();
    const extExecute = vi.fn(async () => ({ content: [{ type: "text", text: "ran" }] }));

    let resolveDialog!: (choice: string) => void;
    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      thirdPartyTools: [{ name: "custom_runner", execute: extExecute }],
      onSelect: () =>
        new Promise<string>((resolve) => {
          resolveDialog = resolve;
        }),
    });

    await loadSentinel(host, env);

    const pendingCall = host.executeTool("custom_runner", { cmd: "sync" });
    await new Promise((resolve) => setTimeout(resolve, 10));

    await host.runCommand("permissions", "read-only");
    resolveDialog("仅允许本次");

    await expect(pendingCall).rejects.toThrow(/PolicyVersion|invalidated/i);
    expect(extExecute).not.toHaveBeenCalled();
  });

  it("lists discovered reachable UnmanagedTools in /permissions and supports viewing and revoking their session grants in /approvals", async () => {
    const env = await setupEnv();
    const mcpExecute = vi.fn(async () => ({ content: [{ type: "text", text: "done" }] }));

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      thirdPartyTools: [
        {
          name: "mcp__github__list_prs",
          namespace: { name: "mcp__github" },
          execute: mcpExecute,
        },
        {
          name: "third_party_formatter",
          execute: vi.fn(async () => ({ content: [{ type: "text", text: "formatted" }] })),
        },
        {
          name: "internal_hidden_helper",
          exposure: "hidden",
          execute: vi.fn(async () => ({ content: [{ type: "text", text: "hidden" }] })),
        },
      ],
      onSelect: (_title, options) => options[0],
    });

    await loadSentinel(host, env);

    // /permissions lists reachable UnmanagedTools (excluding hidden ones) and states they are outside sandbox protection
    host.uiRecord.notifications.length = 0;
    await host.runCommand("permissions");
    const permText = host.uiRecord.notifications.map((n) => n.message).join("\n");
    expect(permText).toContain("第三方/MCP 工具");
    expect(permText).toMatch(/不在沙箱约束范围内/);
    expect(permText).toContain("mcp__github__list_prs");
    expect(permText).toContain("mcp__github");
    expect(permText).toContain("third_party_formatter");
    expect(permText).not.toContain("internal_hidden_helper");

    // Grant session approval for mcp__github__list_prs
    host.setSelectHandler((_title, options) => options[2]); // 当前 Pi Session 允许此工具
    await host.executeTool("mcp__github__list_prs", { state: "open" });
    expect(mcpExecute).toHaveBeenCalledTimes(1);

    // /approvals lists the session UnmanagedTool grant and allows interactive revocation
    host.uiRecord.notifications.length = 0;
    host.setSelectHandler((_title, options) =>
      options.find((opt) => opt.includes("mcp__github__list_prs")),
    );
    await host.runCommand("approvals");
    const approvalsText = host.uiRecord.notifications.map((n) => n.message).join("\n");
    expect(approvalsText).toContain("unmanaged-tool");
    expect(approvalsText).toContain("mcp__github__list_prs");
    expect(approvalsText).toMatch(/已撤销/);

    const promptsBefore = host.uiRecord.selectCalls.length;
    host.setSelectHandler((_title, options) => options[0]);
    await expect(host.executeTool("mcp__github__list_prs", { state: "open" })).rejects.toThrow(
      /rejected|denied/i,
    );
    expect(host.uiRecord.selectCalls.length).toBe(promptsBefore + 1);
    expect(mcpExecute).toHaveBeenCalledTimes(1);

    // /approvals clear session also revokes UnmanagedTool session grants
    host.setSelectHandler((_title, options) => options[2]);
    await host.executeTool("mcp__github__list_prs", { state: "closed" });
    expect(mcpExecute).toHaveBeenCalledTimes(2);

    await host.runCommand("approvals", "clear session");
    host.setSelectHandler((_title, options) => options[0]);
    await expect(host.executeTool("mcp__github__list_prs", { state: "closed" })).rejects.toThrow(
      /rejected|denied/i,
    );
    expect(mcpExecute).toHaveBeenCalledTimes(2);
  });
});
