import http from "node:http";
import type { AddressInfo } from "node:net";
import { access, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { SandboxManager as SrtSandboxManager } from "@anthropic-ai/sandbox-runtime";
import { afterEach, describe, expect, it } from "vitest";
import type { ShellSandboxPolicy } from "../src/core/types.ts";
import { createPiSentinelExtension } from "../src/pi/extension.ts";
import { SandboxManager } from "../src/sandbox/sandbox-manager.ts";
import { applyPosixCommandEnvOverlay } from "../src/sandbox/srt-worker.ts";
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
import { buildBashNodeCommand } from "./helpers/test-utils.ts";

/** Programmable Seam 1 runner that triggers `request.onAskNetwork` deterministically. */
class NetworkAskStubRunner extends FakeSandboxRunner {
  readonly policies: ShellSandboxPolicy[] = [];
  readonly outcomes: Array<{ host: string; port: number | undefined; allow: boolean; reason?: string }> = [];

  constructor(asksToSimulate: Array<{ host: string; port: number | undefined }>) {
    super({
      handler: async (request, policy) => {
        this.policies.push(policy);
        for (const target of asksToSimulate) {
          const decision = request.onAskNetwork
            ? await request.onAskNetwork(target.host, target.port)
            : { allow: false, reason: "no-callback" };
          this.outcomes.push({
            host: target.host,
            port: target.port,
            allow: decision.allow,
            ...(decision.reason !== undefined ? { reason: decision.reason } : {}),
          });
        }
        return {
          exitCode: 0,
          timedOut: false,
          aborted: false,
          isolatedTempDir: "/tmp/exec-net",
          tempDirCleaned: true,
        };
      },
    });
  }
}

async function startLocalTestServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void,
  host = "127.0.0.1",
): Promise<{ readonly port: number; readonly close: () => Promise<void> }> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, host, () => resolve());
  });
  const { port } = server.address() as AddressInfo;
  return {
    port,
    close: () =>
      new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

// ADR-0006: Windows uses zero-host-pollution approval-only mode; real SRT Seam 2 runs on Linux/macOS only.
const srtSupportedPlatform =
  process.platform !== "win32" && SrtSandboxManager.isSupportedPlatform();

describe("Ticket 10: Sandbox Network & Loopback Approval (Seam 1 + Seam 2)", () => {
  const envs: TestTempEnvironment[] = [];
  const serversToClose: Array<() => Promise<void>> = [];

  async function setupEnv(): Promise<TestTempEnvironment> {
    const env = await createTempTestEnvironment();
    envs.push(env);
    return env;
  }

  afterEach(async () => {
    while (serversToClose.length > 0) {
      const close = serversToClose.pop();
      if (close) {
        await close();
      }
    }
    while (envs.length > 0) {
      const env = envs.pop();
      if (env) {
        await env.cleanup();
      }
    }
  });

  it("Seam 1: enforces denyDomains precedence (*.domain excludes bare domain), exact host:port scoping, permanent ProjectKey persistence, /approvals revoke, and allowLocalBinding config", async () => {
    const env = await setupEnv();
    // Write config.json with denyDomains + allowLocalBinding: true
    await writeFile(
      join(env.sentinelHomeDir, "config.json"),
      JSON.stringify(
        {
          schemaVersion: 1,
          denyDomains: ["blocked.exact.test", "*.blocked-sub.test"],
          allowLocalBinding: true,
        },
        null,
        2,
      ),
      "utf-8",
    );

    const runner = new NetworkAskStubRunner([
      { host: "blocked.exact.test", port: 443 },
      { host: "a.blocked-sub.test", port: 443 },
      { host: "blocked-sub.test", port: 443 }, // bare domain NOT matched by *.blocked-sub.test -> prompts!
      { host: "api.service.test", port: 443 },
      { host: "api.service.test", port: 8443 }, // different port -> must prompt separately!
      { host: "sub.api.service.test", port: 443 }, // subdomain -> must prompt separately!
      { host: "service.test", port: 443 }, // parent domain -> must prompt separately!
    ]);

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      onSelect: (title, options) => {
        // Permanently allow ONLY exact api.service.test:443; reject everything else (including sub.api.service.test:443)
        if (/目标主机\s+api\.service\.test:443(?:\s|$)/.test(title)) {
          return options[3]; // permanent
        }
        return options[0]; // 拒绝
      },
      onConfirm: () => true,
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

    // /permissions lists explicit allowLocalBinding=true
    host.uiRecord.notifications.length = 0;
    await host.runCommand("permissions");
    const permText = host.uiRecord.notifications.map((n) => n.message).join("\n");
    expect(permText).toMatch(/allowLocalBinding.*已开启|本地端口监听.*已开启/);

    host.uiRecord.selectCalls.length = 0;
    await host.executeTool("bash", { command: "curl multi" });

    // Policy passed to SandboxRunner reflects allowLocalBinding: true and deniedDomains
    expect(runner.policies[0]?.allowLocalBinding).toBe(true);
    expect(runner.policies[0]?.allowedDomains).toEqual([]);
    expect(runner.policies[0]?.deniedDomains).toContain("blocked.exact.test");

    // Verify outcomes:
    // 0: blocked.exact.test:443 -> denied without prompt
    // 1: a.blocked-sub.test:443 -> denied without prompt
    // 2: blocked-sub.test:443 -> prompted & rejected
    // 3: api.service.test:443 -> prompted & permanently allowed (2nd confirmation!)
    // 4: api.service.test:8443 -> prompted & rejected (different port)
    // 5: sub.api.service.test:443 -> prompted & rejected (subdomain)
    // 6: service.test:443 -> prompted & rejected (parent domain)
    expect(runner.outcomes.map((o) => o.allow)).toEqual([false, false, false, true, false, false, false]);
    expect(host.uiRecord.selectCalls).toHaveLength(5);
    expect(host.uiRecord.confirmCalls).toHaveLength(1);

    // Verify every network prompt defaults to Deny and declares ~60_000ms timeout
    const apiPrompt = host.uiRecord.selectCalls.find((c) => c.title.includes("api.service.test:443"))!;
    expect(apiPrompt.options[0]).toBe("拒绝");
    expect(apiPrompt.options).toHaveLength(4);
    expect(apiPrompt.timeout).toBeGreaterThan(59_000);
    expect(apiPrompt.timeout).toBeLessThanOrEqual(60_000);
    expect(apiPrompt.title).toContain("curl multi");

    // Verify approvals.json persisted the permanent network grant under current ProjectKey
    const approvalsRaw = JSON.parse(
      await readFile(join(env.sentinelHomeDir, "approvals.json"), "utf-8"),
    );
    expect(approvalsRaw.schemaVersion).toBe(1);
    const grants = Object.values(approvalsRaw.projects).flat() as Array<{
      kind: string;
      host: string;
      port: number;
    }>;
    expect(grants).toHaveLength(1);
    expect(grants[0]?.kind).toBe("network");
    expect(grants[0]?.host).toBe("api.service.test");
    expect(grants[0]?.port).toBe(443);

    // Restart in same project (headless !ctx.hasUI): permanent grant still allows api.service.test:443, unknown host denied
    const headlessRunner = new NetworkAskStubRunner([
      { host: "api.service.test", port: 443 },
      { host: "unknown.example.test", port: 443 },
    ]);
    const headlessHost = new FakeExtensionHost({ cwd: env.workspaceDir, hasUI: false });
    await headlessHost.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        sandboxRunner: headlessRunner,
      }),
    );
    await headlessHost.executeTool("bash", { command: "curl headless" });
    expect(headlessRunner.outcomes.map((o) => o.allow)).toEqual([true, false]);
    expect(headlessHost.uiRecord.selectCalls).toHaveLength(0);

    // Different ProjectKey (env.outsideDir) does NOT inherit the permanent network grant
    const otherProjRunner = new NetworkAskStubRunner([{ host: "api.service.test", port: 443 }]);
    const otherProjHost = new FakeExtensionHost({ cwd: env.outsideDir, hasUI: false });
    await otherProjHost.load(
      createPiSentinelExtension({
        startupCwd: env.outsideDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        sandboxRunner: otherProjRunner,
      }),
    );
    await otherProjHost.executeTool("bash", { command: "curl other-project" });
    expect(otherProjRunner.outcomes[0]?.allow).toBe(false);

    // Revoke via /approvals in original project -> subsequent call must prompt again
    host.uiRecord.notifications.length = 0;
    host.setSelectHandler((_title, options) =>
      options.find((o) => o.includes("api.service.test:443")),
    );
    await host.runCommand("approvals");
    const approvalsText = host.uiRecord.notifications.map((n) => n.message).join("\n");
    expect(approvalsText).toContain("network");
    expect(approvalsText).toContain("api.service.test:443");
    expect(approvalsText).toMatch(/已撤销/);

    const postRevokeRunner = new NetworkAskStubRunner([{ host: "api.service.test", port: 443 }]);
    const postRevokeHost = new FakeExtensionHost({ cwd: env.workspaceDir, hasUI: false });
    await postRevokeHost.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        sandboxRunner: postRevokeRunner,
      }),
    );
    await postRevokeHost.executeTool("bash", { command: "curl post-revoke" });
    expect(postRevokeRunner.outcomes[0]?.allow).toBe(false);
  });

  it("Seam 1: enforces denyDomains precedence over existing permanent grants and canonicalizes IPv6 / IPv4-mapped / shorthand hosts", async () => {
    const env = await setupEnv();
    // Pre-populate permanent grant for api.override.test:443 AND config.json denying api.override.test + ::1 + 127.0.0.1
    await writeFile(
      join(env.sentinelHomeDir, "config.json"),
      JSON.stringify(
        {
          schemaVersion: 1,
          denyDomains: ["api.override.test.", "::1", "127.0.0.1"],
        },
        null,
        2,
      ),
      "utf-8",
    );

    const runner = new NetworkAskStubRunner([
      { host: "api.override.test", port: 443 },
      { host: "0:0:0:0:0:0:0:1", port: 8080 }, // canonicalizes to ::1 -> denied by denyDomains
      { host: "::ffff:127.0.0.1", port: 8080 }, // unwraps to 127.0.0.1 -> denied by denyDomains
      { host: "127.1", port: 8080 }, // canonicalizes to 127.0.0.1 -> denied by denyDomains
      { host: "127.example.com", port: 443 }, // ordinary hostname -> NOT loopback, prompts normally
    ]);

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      onSelect: (_title, options) => options[0],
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

    // Manually seed a permanent grant for api.override.test:443 in approvals.json and reload
    const projectKey = (await import("node:fs/promises").then((fs) => fs.realpath(env.workspaceDir)));
    await writeFile(
      join(env.sentinelHomeDir, "approvals.json"),
      JSON.stringify(
        {
          schemaVersion: 1,
          projects: {
            [projectKey]: [
              {
                id: "perm-net-override",
                kind: "network",
                scope: "permanent",
                mode: "workspace-write",
                host: "api.override.test",
                port: 443,
                grantedAt: new Date().toISOString(),
              },
            ],
          },
        },
        null,
        2,
      ),
      "utf-8",
    );
    await host.emitSessionStart("reload");

    await host.executeTool("bash", { command: "curl canon-check" });
    // First 4 targets denied by denyDomains without prompting; 5th (127.example.com) prompts and is NOT labelled loopback
    expect(runner.outcomes.map((o) => o.allow)).toEqual([false, false, false, false, false]);
    expect(host.uiRecord.selectCalls).toHaveLength(1);
    expect(host.uiRecord.selectCalls[0]?.title).toContain("127.example.com:443");
    expect(host.uiRecord.selectCalls[0]?.title).not.toMatch(/本机回环地址/);
  });

  it("Seam 1: auto-denies interactive network prompt on timeout without blocking or persisting any grant", async () => {
    const env = await setupEnv();
    const runner = new NetworkAskStubRunner([{ host: "slow.example.test", port: 443 }]);
    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      // Simulate user never answering the dialog
      onSelect: () => new Promise<undefined>(() => {}),
    });

    await host.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        sandboxRunner: runner,
        networkApprovalTimeoutMs: 60,
      }),
    );

    await host.executeTool("bash", { command: "curl https://slow.example.test" });
    expect(runner.outcomes).toHaveLength(1);
    expect(runner.outcomes[0]?.allow).toBe(false);
    expect(runner.outcomes[0]?.reason).toMatch(/timeout/i);
    await expect(access(join(env.sentinelHomeDir, "approvals.json"))).rejects.toThrow();
  });

  it.skipIf(!srtSupportedPlatform)(
    "Seam 2 (real SRT): defaults allowLocalBinding=false, gates loopback host:port via SandboxAskCallback, blocks other ports & HTTP redirects, and denies on Esc/timeout",
    async () => {
      const env = await setupEnv();

      // Start two local HTTP servers on 127.0.0.1: serverA (200 + /redirect -> serverB) and serverB (200 secret)
      const serverB = await startLocalTestServer((_req, res) => {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("SECRET_FROM_B");
      });
      serversToClose.push(serverB.close);

      const serverA = await startLocalTestServer((req, res) => {
        if (req.url === "/redirect") {
          res.writeHead(302, { Location: `http://127.0.0.1:${serverB.port}/secret` });
          res.end();
          return;
        }
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("OK_FROM_A");
      });
      serversToClose.push(serverA.close);

      const sandboxManager = new SandboxManager();
      const host = new FakeExtensionHost({
        cwd: env.workspaceDir,
        // Esc / cancel by default
        onSelect: () => undefined,
      });

      await host.load(
        createPiSentinelExtension({
          startupCwd: env.workspaceDir,
          homeDir: env.homeDir,
          sentinelHomeDir: env.sentinelHomeDir,
          pluginRootDir: env.pluginRootDir,
          sandboxRunner: sandboxManager,
        }),
      );

      // Helper script inside sandbox using Node's native HTTP_PROXY support (NODE_USE_ENV_PROXY=1 set by SRT)
      const buildHttpFetchScript = (urls: readonly string[]) =>
        [
          'const http = require("node:http");',
          "function fetchOnce(targetUrl) {",
          "  return new Promise((resolve) => {",
          "    const req = http.get(targetUrl, (res) => {",
          '      let body = ""; res.on("data", (d) => body += d); res.on("end", () => resolve({ status: res.statusCode, location: res.headers.location, body }));',
          "    });",
          '    req.setTimeout(10000, () => { req.destroy(); resolve({ status: "TIMEOUT", body: "" }); });',
          '    req.on("error", (e) => resolve({ status: "ERR:" + e.message, body: "" }));',
          "  });",
          "}",
          "async function fetchFollow(targetUrl) {",
          "  const r1 = await fetchOnce(targetUrl);",
          "  if (r1.status === 302 && r1.location) { return { redirectedFrom: r1.status, final: await fetchOnce(r1.location) }; }",
          "  return { final: r1 };",
          "}",
          `(async () => { const out = []; for (const u of ${JSON.stringify(urls)}) { out.push(await fetchFollow(u)); } console.log("FETCHES=" + JSON.stringify(out)); })()`,
        ].join(" ");

      // 1. Default Esc cancel on unknown external host (example.com:443) AND loopback (127.0.0.1 & localhost) -> blocked (403) and NO approvals.json saved
      const deniedRes = await host.executeTool("bash", {
        command: buildBashNodeCommand(
          buildHttpFetchScript([
            "http://example.com:80/",
            `http://127.0.0.1:${serverA.port}/ok`,
            `http://localhost:${serverA.port}/ok`,
          ]),
        ),
      });
      expect(deniedRes.content[0].text).toMatch(/FETCHES=\[/);
      const deniedMatch = deniedRes.content[0].text.match(/FETCHES=(\[.*\])/);
      const deniedFetches = JSON.parse(deniedMatch![1]!);
      expect(deniedFetches[0].final.status).toBe(403);
      expect(deniedFetches[1].final.status).toBe(403);
      expect(deniedFetches[2].final.status).toBe(403);
      expect(host.uiRecord.selectCalls.some((c) => c.title.includes("example.com:80"))).toBe(true);
      expect(host.uiRecord.selectCalls.some((c) => c.title.includes(`127.0.0.1:${serverA.port}`))).toBe(
        true,
      );
      expect(host.uiRecord.selectCalls.some((c) => c.title.includes(`localhost:${serverA.port}`))).toBe(
        true,
      );
      await expect(access(join(env.sentinelHomeDir, "approvals.json"))).rejects.toThrow();

      // 2. Single-use approval on 127.0.0.1:serverA.port -> 1st request succeeds (200), 2nd request prompts again & denied (403)
      let onceCount = 0;
      host.setSelectHandler((title, options) => {
        if (title.includes(`127.0.0.1:${serverA.port}`) && onceCount === 0) {
          onceCount += 1;
          return options[1]; // 仅允许本次连接
        }
        return options[0]; // 拒绝
      });
      const onceRes = await host.executeTool("bash", {
        command: buildBashNodeCommand(
          buildHttpFetchScript([
            `http://127.0.0.1:${serverA.port}/ok`,
            `http://127.0.0.1:${serverA.port}/ok`,
          ]),
        ),
      });
      const onceFetches = JSON.parse(onceRes.content[0].text.match(/FETCHES=(\[.*\])/)![1]!);
      expect(onceFetches[0].final.status).toBe(200);
      expect(onceFetches[0].final.body).toBe("OK_FROM_A");
      expect(onceFetches[1].final.status).toBe(403);

      // 3. Approve ONLY 127.0.0.1:serverA.port for current Pi Session ->
      //    - 127.0.0.1:serverA.port/ok succeeds (200 OK_FROM_A)
      //    - 127.0.0.1:serverB.port/secret (other port!) prompts & denied (403)
      //    - 127.0.0.1:serverA.port/redirect -> 302 -> 127.0.0.1:serverB.port/secret denied (403)!
      host.setSelectHandler((title, options) => {
        if (title.includes(`127.0.0.1:${serverA.port}`)) {
          return options[2]; // current Pi Session allow
        }
        return options[0]; // 拒绝
      });

      const mixedRes = await host.executeTool("bash", {
        command: buildBashNodeCommand(
          buildHttpFetchScript([
            `http://127.0.0.1:${serverA.port}/ok`,
            `http://127.0.0.1:${serverB.port}/secret`,
            `http://127.0.0.1:${serverA.port}/redirect`,
          ]),
        ),
      });
      const mixedMatch = mixedRes.content[0].text.match(/FETCHES=(\[.*\])/);
      expect(mixedMatch?.[1]).toBeDefined();
      const mixedFetches = JSON.parse(mixedMatch![1]!);
      expect(mixedFetches[0].final.status).toBe(200);
      expect(mixedFetches[0].final.body).toBe("OK_FROM_A");
      expect(mixedFetches[1].final.status).toBe(403);
      expect(mixedFetches[2].redirectedFrom).toBe(302);
      expect(mixedFetches[2].final.status).toBe(403);
      expect(mixedFetches[2].final.body).not.toContain("SECRET_FROM_B");

      // 4. Real SRT timeout: unresponsive interactive prompt times out cleanly, returns 403 without hanging proxy, and saves no grant
      const timeoutHost = new FakeExtensionHost({
        cwd: env.workspaceDir,
        onSelect: () => new Promise<undefined>(() => {}),
      });
      await timeoutHost.load(
        createPiSentinelExtension({
          startupCwd: env.workspaceDir,
          homeDir: env.homeDir,
          sentinelHomeDir: env.sentinelHomeDir,
          pluginRootDir: env.pluginRootDir,
          sandboxRunner: sandboxManager,
          networkApprovalTimeoutMs: 150,
        }),
      );
      const timeoutRes = await timeoutHost.executeTool("bash", {
        command: buildBashNodeCommand(buildHttpFetchScript([`http://127.0.0.1:${serverB.port}/secret`])),
      });
      const timeoutFetches = JSON.parse(timeoutRes.content[0].text.match(/FETCHES=(\[.*\])/)![1]!);
      expect(timeoutFetches[0].final.status).toBe(403);
      await expect(access(join(env.sentinelHomeDir, "approvals.json"))).rejects.toThrow();

      // 5. Real SRT IPv6 loopback (::1) gating when host supports IPv6 loopback
      let ipv6Server: { readonly port: number; readonly close: () => Promise<void> } | undefined;
      try {
        ipv6Server = await startLocalTestServer((_req, res) => {
          res.writeHead(200, { "Content-Type": "text/plain" });
          res.end("OK_FROM_IPV6");
        }, "::1");
        serversToClose.push(ipv6Server.close);
      } catch {
        // Host without IPv6 loopback interface
      }
      if (ipv6Server) {
        host.uiRecord.selectCalls.length = 0;
        host.setSelectHandler(() => undefined);
        const ipv6DeniedRes = await host.executeTool("bash", {
          command: buildBashNodeCommand(
            buildHttpFetchScript([`http://[::1]:${ipv6Server.port}/ok`]),
          ),
        });
        const ipv6Fetches = JSON.parse(ipv6DeniedRes.content[0].text.match(/FETCHES=(\[.*\])/)![1]!);
        expect(ipv6Fetches[0].final.status).toBe(403);
        expect(
          host.uiRecord.selectCalls.some((c) => c.title.includes(`[::1]:${ipv6Server.port}`)),
        ).toBe(true);
      }
    },
    60_000,
  );

  it("Seam 1: network approval reserves its FIFO queue slot atomically (cannot be overtaken or stalled past timeout by non-timeout approvals) and refreshes status bar on mid-session approvals.json corruption", async () => {
    const env = await setupEnv();
    const outFile1 = join(env.outsideDir, "concurrent-1.txt");
    const outFile2 = join(env.outsideDir, "concurrent-2.txt");
    await Promise.all([
      writeFile(outFile1, "f1\n", "utf-8"),
      writeFile(outFile2, "f2\n", "utf-8"),
    ]);

    // Case A: First non-timeout file approval holds the queue longer than networkApprovalTimeoutMs;
    // a second non-timeout file approval arrives right after the network request.
    // The network request MUST time out within its budget without blocking on either file approval.
    let releaseFirstDialog!: (choice: string | undefined) => void;
    let firstDialogOpened!: () => void;
    const firstDialogReady = new Promise<void>((resolve) => {
      firstDialogOpened = resolve;
    });

    const timeoutRunner = new NetworkAskStubRunner([{ host: "slow-queue.test", port: 443 }]);
    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      onSelect: (title, options) => {
        if (title.includes("concurrent-1.txt")) {
          firstDialogOpened();
          return new Promise<string | undefined>((resolve) => {
            releaseFirstDialog = resolve;
          });
        }
        return options[0]; // 拒绝
      },
    });
    await host.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        sandboxRunner: timeoutRunner,
        networkApprovalTimeoutMs: 120,
      }),
    );

    const fileWrite1 = host
      .executeTool("write", { path: outFile1, content: "f1-new\n" })
      .catch(() => "denied");
    await firstDialogReady;

    const netStart = Date.now();
    const netCall = host.executeTool("bash", { command: "curl https://slow-queue.test" });
    // Second non-timeout file approval queued right after the network request
    const fileWrite2 = host
      .executeTool("write", { path: outFile2, content: "f2-new\n" })
      .catch(() => "denied");

    await netCall;
    const netElapsed = Date.now() - netStart;
    expect(timeoutRunner.outcomes[0]?.allow).toBe(false);
    expect(timeoutRunner.outcomes[0]?.reason).toMatch(/timeout/i);
    expect(netElapsed).toBeLessThan(1500);

    // Release first file dialog -> abandoned network slot must NOT show a dialog; second file dialog proceeds cleanly
    releaseFirstDialog("拒绝");
    await Promise.all([fileWrite1, fileWrite2]);
    expect(host.uiRecord.selectCalls.some((c) => c.title.includes("slow-queue.test"))).toBe(false);
    expect(host.uiRecord.selectCalls.some((c) => c.title.includes("concurrent-2.txt"))).toBe(true);

    // Case B: Mid-session approvals.json corruption during permanent network approval refreshes status bar immediately
    const corruptRunner = new NetworkAskStubRunner([{ host: "corrupt-net.test", port: 443 }]);
    const corruptHost = new FakeExtensionHost({
      cwd: env.workspaceDir,
      onSelect: (_title, options) => options[3], // permanent
      onConfirm: () => true,
    });
    await corruptHost.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        sandboxRunner: corruptRunner,
      }),
    );
    await writeFile(join(env.sentinelHomeDir, "approvals.json"), "NOT_VALID_JSON", "utf-8");

    await corruptHost.executeTool("bash", { command: "curl https://corrupt-net.test" });
    expect(corruptRunner.outcomes[0]?.allow).toBe(false);
    expect(corruptHost.uiRecord.statuses.get("pi-sentinel")).toContain(
      "WARN [approvals.json corrupted]",
    );
  });

  it("POSIX 内层命令前导覆写 [C-3]：在 allowLocalBinding=false 时于沙箱内 unset NO_PROXY/no_proxy 并安全导出隔离 TEMP/TMP/TMPDIR", () => {
    const wrapped = applyPosixCommandEnvOverlay(
      "set -e\ncurl http://127.0.0.1:8080",
      "/tmp/pi-sentinel'exec-1",
      false,
    );
    expect(wrapped).toBe(
      "export TEMP='/tmp/pi-sentinel'\\''exec-1' TMP='/tmp/pi-sentinel'\\''exec-1' TMPDIR='/tmp/pi-sentinel'\\''exec-1'; unset NO_PROXY no_proxy\nset -e\ncurl http://127.0.0.1:8080",
    );

    const localBindingAllowed = applyPosixCommandEnvOverlay(
      "echo ok",
      "/tmp/pi-sentinel-exec-2",
      true,
    );
    expect(localBindingAllowed).toBe(
      "export TEMP='/tmp/pi-sentinel-exec-2' TMP='/tmp/pi-sentinel-exec-2' TMPDIR='/tmp/pi-sentinel-exec-2'\necho ok",
    );
    expect(localBindingAllowed).not.toContain("unset NO_PROXY");
  });
});
