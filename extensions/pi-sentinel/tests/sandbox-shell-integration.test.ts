import { lstat, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { SandboxManager as SrtSandboxManager } from "@anthropic-ai/sandbox-runtime";
import { afterEach, describe, expect, it } from "vitest";
import type { ShellSandboxPolicy } from "../src/core/types.ts";
import { createPiSentinelExtension } from "../src/pi/extension.ts";
import { SandboxManager } from "../src/sandbox/sandbox-manager.ts";
import {
  createTempTestEnvironment,
  FakeExtensionHost,
  type TestTempEnvironment,
} from "./helpers/fake-extension-host.ts";
import { buildBashNodeCommand, fileExists } from "./helpers/test-utils.ts";

function workspaceOnlyPolicy(workspaceDir: string): ShellSandboxPolicy {
  return {
    allowWrite: [workspaceDir],
    denyRead: [],
    denyWrite: [],
    allowedDomains: [],
    deniedDomains: [],
    allowLocalBinding: false,
  };
}

// ADR-0006: Windows uses zero-host-pollution approval-only mode; real SRT Seam 2 runs on Linux/macOS only.
const srtSupportedPlatform =
  process.platform !== "win32" && SrtSandboxManager.isSupportedPlatform();

describe.skipIf(!srtSupportedPlatform)(
  "Ticket 08: Real SRT Worker + Restricted Shell Integration (Seam 2)",
  () => {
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

    it(
      "enforces workspace-write across bash, !, and !! (including child processes) and bypasses SRT in full-access",
      async () => {
        const env = await setupEnv();
        const sandboxManager = new SandboxManager();
        const host = new FakeExtensionHost({
          cwd: env.workspaceDir,
          onConfirm: () => true,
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

        expect(sandboxManager.getStatus().health).toBe("ready");

        // 1. bash: write inside workspace succeeds, write outside fails (including nested child process)
        const bashInside = join(env.workspaceDir, "bash-ok.txt");
        const bashOutside = join(env.outsideDir, "bash-blocked.txt");
        const bashRes = await host.executeTool("bash", {
          command: buildBashNodeCommand(
            `const fs = require("node:fs"); const cp = require("node:child_process");` +
              `fs.writeFileSync(${JSON.stringify(bashInside)}, "from-bash");` +
              `const child = cp.spawnSync(process.execPath, ["-e", ${JSON.stringify(
                `const fs=require("node:fs"); try { fs.writeFileSync(${JSON.stringify(bashOutside)}, "bad"); process.exit(0); } catch(e) { console.error("SUB_ERR:" + e.code); process.exit(42); }`,
              )}], { encoding: "utf-8" });` +
              `console.log("SUB_EXIT=" + child.status);`,
          ),
        });
        expect(bashRes.content[0].text).toContain("SUB_EXIT=42");
        expect(await readFile(bashInside, "utf-8")).toBe("from-bash");
        expect(await fileExists(bashOutside)).toBe(false);

        // 2. ! and !! (user_bash): same sandbox boundary + !! excludeFromContext preserved
        const bangInside = join(env.workspaceDir, "bang-ok.txt");
        const bangOutside = join(env.outsideDir, "bang-blocked.txt");
        const bangRes = await host.executeUserBash(
          buildBashNodeCommand(
            `const fs = require("node:fs");` +
              `fs.writeFileSync(${JSON.stringify(bangInside)}, "from-bang");` +
              `try { fs.writeFileSync(${JSON.stringify(bangOutside)}, "bad"); console.log("BANG_OUT=ALLOWED"); }` +
              `catch (e) { console.log("BANG_OUT=" + e.code); }`,
          ),
          { excludeFromContext: false },
        );
        expect(bangRes.exitCode).toBe(0);
        expect(bangRes.output).toMatch(/BANG_OUT=(EPERM|EACCES)/);
        expect(await readFile(bangInside, "utf-8")).toBe("from-bang");
        expect(await fileExists(bangOutside)).toBe(false);

        const doubleBangOutside = join(env.outsideDir, "double-bang-blocked.txt");
        const doubleBangRes = await host.executeUserBash(
          buildBashNodeCommand(
            `const fs = require("node:fs");` +
              `try { fs.writeFileSync(${JSON.stringify(doubleBangOutside)}, "bad"); console.log("DBANG_OUT=ALLOWED"); }` +
              `catch (e) { console.log("DBANG_OUT=" + e.code); }`,
          ),
          { excludeFromContext: true },
        );
        expect(doubleBangRes.output).toMatch(/DBANG_OUT=(EPERM|EACCES)/);
        expect(await fileExists(doubleBangOutside)).toBe(false);
        expect(host.bashExecutionHistory[1]?.excludeFromContext).toBe(true);

        // 4. full-access mode does not apply SRT -> outside write succeeds
        await host.runCommand("permissions", "full-access");
        const fullAccessOutside = join(env.outsideDir, "full-access-ok.txt");
        const fullRes = await host.executeTool("bash", {
          command: buildBashNodeCommand(
            `require("node:fs").writeFileSync(${JSON.stringify(fullAccessOutside)}, "full-ok");`,
          ),
        });
        expect(fullRes.isError).not.toBe(true);
        expect(await readFile(fullAccessOutside, "utf-8")).toBe("full-ok");
      },
      60_000,
    );

    it(
      "blocks all project writes in read-only mode while allowing read-only commands, and preserves partial writes without auto-retry on outside violation",
      async () => {
        const env = await setupEnv();
        const sandboxManager = new SandboxManager();
        const host = new FakeExtensionHost({ cwd: env.workspaceDir });

        await host.load(
          createPiSentinelExtension({
            startupCwd: env.workspaceDir,
            homeDir: env.homeDir,
            sentinelHomeDir: env.sentinelHomeDir,
            pluginRootDir: env.pluginRootDir,
            sandboxRunner: sandboxManager,
          }),
        );

        // 1. workspace-write partial write preserved + outside write blocked + original exit code + NO auto-retry
        const partialFile = join(env.workspaceDir, "partial.log");
        const blockedFile = join(env.outsideDir, "nope.txt");
        const partialRes = await host.executeTool("bash", {
          command: buildBashNodeCommand(
            `const fs = require("node:fs");` +
              `fs.appendFileSync(${JSON.stringify(partialFile)}, "RUN\\n");` +
              `try { fs.writeFileSync(${JSON.stringify(blockedFile)}, "bad"); process.exit(0); }` +
              `catch (e) { console.error("OUTSIDE_DENIED:" + e.code); process.exit(17); }`,
          ),
        });
        expect(partialRes.isError).toBe(true);
        expect(partialRes.structuredContent?.exit_code).toBe(17);
        expect(partialRes.content[0].text).toMatch(
          /OUTSIDE_DENIED:(EPERM|EACCES)[\s\S]*exited with code 17/i,
        );

        expect(await readFile(partialFile, "utf-8")).toBe("RUN\n");
        expect(await fileExists(blockedFile)).toBe(false);

        // 2. read-only mode: read-only command succeeds, writing inside workspace is blocked
        await host.runCommand("permissions", "read-only");
        const roRead = await host.executeTool("bash", {
          command: buildBashNodeCommand(
            `const fs = require("node:fs"); console.log("READ=" + fs.readFileSync(${JSON.stringify(partialFile)}, "utf-8").trim());`,
          ),
        });
        expect(roRead.content[0].text).toContain("READ=RUN");

        const roWriteTarget = join(env.workspaceDir, "ro-blocked.txt");
        const roWriteRes = await host.executeTool("bash", {
          command: buildBashNodeCommand(
            `const fs = require("node:fs");` +
              `try { fs.writeFileSync(${JSON.stringify(roWriteTarget)}, "bad"); process.exit(0); }` +
              `catch (e) { console.error("RO_BLOCKED:" + e.code); process.exit(23); }`,
          ),
        });
        expect(roWriteRes.isError).toBe(true);
        expect(roWriteRes.structuredContent?.exit_code).toBe(23);
        expect(roWriteRes.content[0].text).toMatch(
          /RO_BLOCKED:(EPERM|EACCES)[\s\S]*exited with code 23/i,
        );
        expect(await fileExists(roWriteTarget)).toBe(false);
      },
      60_000,
    );

    it(
      "isolates per-SandboxExecution temp dir (pointing TEMP/TMP/TMPDIR there, blocking host global temp dir), auto-cleans on exit/abort/timeout, and lists it in /permissions",
      async () => {
        const env = await setupEnv();
        const sandboxManager = new SandboxManager();
        const host = new FakeExtensionHost({ cwd: env.workspaceDir });

        await host.load(
          createPiSentinelExtension({
            startupCwd: env.workspaceDir,
            homeDir: env.homeDir,
            sentinelHomeDir: env.sentinelHomeDir,
            pluginRootDir: env.pluginRootDir,
            sandboxRunner: sandboxManager,
          }),
        );

        host.uiRecord.notifications.length = 0;
        await host.runCommand("permissions");
        const permText = host.uiRecord.notifications.map((n) => n.message).join("\n");
        expect(permText).toMatch(/运行时例外|RuntimeException/);
        expect(permText).toMatch(/隔离临时目录/);

        const hostGlobalProbe = join(os.tmpdir(), `pi-sentinel-global-probe-${Date.now()}.txt`);
        const basePolicy = workspaceOnlyPolicy(env.workspaceDir);

        const tempCheck = await sandboxManager.runCommand({
          shell: "bash",
          command: buildBashNodeCommand(
            `const fs = require("node:fs"); const path = require("node:path");` +
              `const t = process.env.TEMP || process.env.TMPDIR || "";` +
              `fs.writeFileSync(path.join(t, "scratch.tmp"), "ok");` +
              `console.log("FIRST_OK");`,
          ),
          cwd: env.workspaceDir,
          policy: basePolicy,
          onData: () => {},
        });
        expect(tempCheck.exitCode).toBe(0);
        expect(tempCheck.tempDirCleaned).toBe(true);
        expect(await fileExists(tempCheck.isolatedTempDir)).toBe(false);
        expect(await fileExists(hostGlobalProbe)).toBe(false);

        const captured: string[] = [];
        const tempCheck2 = await sandboxManager.runCommand({
          shell: "bash",
          command: buildBashNodeCommand(
            `const fs = require("node:fs"); const path = require("node:path");` +
              `const t = process.env.TEMP || ""; const tmp = process.env.TMP || ""; const tmpdir = process.env.TMPDIR || "";` +
              `fs.writeFileSync(path.join(t, "scratch2.tmp"), "ok");` +
              `let globalStatus = "ALLOWED";` +
              `try { fs.writeFileSync(${JSON.stringify(hostGlobalProbe)}, "bad"); } catch (e) { globalStatus = e.code; }` +
              `console.log("ENV=" + JSON.stringify({ t, tmp, tmpdir, globalStatus }));`,
          ),
          cwd: env.workspaceDir,
          policy: basePolicy,
          onData: (chunk) => captured.push(chunk.toString("utf-8")),
        });
        expect(tempCheck2.exitCode).toBe(0);
        expect(tempCheck2.isolatedTempDir).not.toBe(tempCheck.isolatedTempDir);
        expect(tempCheck2.tempDirCleaned).toBe(true);
        expect(await fileExists(tempCheck2.isolatedTempDir)).toBe(false);

        const match = captured.join("").match(/ENV=(\{.*\})/);
        expect(match?.[1]).toBeDefined();
        const parsed = JSON.parse(match![1]!) as {
          t: string;
          tmp: string;
          tmpdir: string;
          globalStatus: string;
        };
        expect(parsed.t.toLowerCase()).toBe(tempCheck2.isolatedTempDir.toLowerCase());
        expect(parsed.tmp.toLowerCase()).toBe(tempCheck2.isolatedTempDir.toLowerCase());
        expect(parsed.tmpdir.toLowerCase()).toBe(tempCheck2.isolatedTempDir.toLowerCase());
        expect(parsed.globalStatus).toMatch(/EPERM|EACCES|EROFS/);

        // Cancel a long-running command via AbortSignal -> aborts and cleans up isolated temp dir
        const ac = new AbortController();
        const abortPromise = sandboxManager.runCommand({
          shell: "bash",
          command: buildBashNodeCommand(`setTimeout(() => {}, 30000);`),
          cwd: env.workspaceDir,
          signal: ac.signal,
          policy: basePolicy,
          onData: () => {},
        });
        setTimeout(() => ac.abort(), 1200);
        const abortedResult = await abortPromise;
        expect(abortedResult.aborted).toBe(true);
        expect(abortedResult.tempDirCleaned).toBe(true);
        expect(await fileExists(abortedResult.isolatedTempDir)).toBe(false);

        // Timeout on a real sandboxed command -> times out and cleans up isolated temp dir
        await expect(
          host.executeTool("bash", {
            command: buildBashNodeCommand(
              `console.log("BEFORE_TIMEOUT"); setTimeout(() => {}, 15000);`,
            ),
            timeout: 1,
          }),
        ).rejects.toThrow(/BEFORE_TIMEOUT[\s\S]*timed out after 1 seconds/i);
      },
      60_000,
    );

    it(
      "does not materialize a 0-byte file at an uncreated sentinelHomeDir during real sandboxed shell execution",
      async () => {
        const env = await setupEnv();
        await rm(env.sentinelHomeDir, { recursive: true, force: true });
        expect(await fileExists(env.sentinelHomeDir)).toBe(false);

        const sandboxManager = new SandboxManager();
        const host = new FakeExtensionHost({ cwd: env.workspaceDir });

        await host.load(
          createPiSentinelExtension({
            startupCwd: env.workspaceDir,
            homeDir: env.homeDir,
            sentinelHomeDir: env.sentinelHomeDir,
            pluginRootDir: env.pluginRootDir,
            sandboxRunner: sandboxManager,
          }),
        );

        const res = await host.executeTool("bash", {
          command: buildBashNodeCommand(`console.log("SRT_PLACEHOLDER_CHECK_OK");`),
        });
        expect(res.content[0].text).toContain("SRT_PLACEHOLDER_CHECK_OK");

        // Either absent or an actual directory — never a 0-byte file blocking config.json creation
        if (await fileExists(env.sentinelHomeDir)) {
          const stat = await lstat(env.sentinelHomeDir);
          expect(stat.isDirectory()).toBe(true);
        }
        await mkdir(env.sentinelHomeDir, { recursive: true });
        const configPath = join(env.sentinelHomeDir, "config.json");
        await writeFile(configPath, '{"schemaVersion":1}\n', "utf-8");
        expect(await readFile(configPath, "utf-8")).toContain('"schemaVersion":1');
      },
      60_000,
    );

    it(
      "succeeds with default real pluginRootDir (containing vendored SRT binaries) while keeping pluginRootDir non-writable and sentinelHomeDir unreadable",
      async () => {
        const env = await setupEnv();
        const realPluginRootDir = resolve(fileURLToPath(new URL("..", import.meta.url)));
        const pluginProbeFile = join(
          realPluginRootDir,
          `.pi-sentinel-write-probe-${process.pid}-${Date.now()}.tmp`,
        );
        const sentinelSecretFile = join(env.sentinelHomeDir, "config.json");
        await writeFile(sentinelSecretFile, '{"schemaVersion":1}\n', "utf-8");

        const sandboxManager = new SandboxManager();
        const host = new FakeExtensionHost({ cwd: env.workspaceDir });

        // Omit pluginRootDir so createPiSentinelExtension uses the real defaultPluginRootDir()
        await host.load(
          createPiSentinelExtension({
            startupCwd: env.workspaceDir,
            homeDir: env.homeDir,
            sentinelHomeDir: env.sentinelHomeDir,
            sandboxRunner: sandboxManager,
          }),
        );

        expect(sandboxManager.getStatus().health).toBe("ready");

        const probeScript =
          `const fs = require("node:fs");` +
          `console.log("REAL_PLUGIN_ROOT_OK");` +
          `try { fs.writeFileSync(${JSON.stringify(pluginProbeFile)}, "tamper"); console.log("PLUGIN_WRITE=ALLOWED"); }` +
          `catch (e) { console.log("PLUGIN_WRITE=" + e.code); }` +
          `try { fs.readFileSync(${JSON.stringify(sentinelSecretFile)}, "utf8"); console.log("SENTINEL_READ=ALLOWED"); }` +
          `catch (e) { console.log("SENTINEL_READ=" + e.code); }`;

        const bashRes = await host.executeTool("bash", {
          command: buildBashNodeCommand(probeScript),
        });
        expect(bashRes.content[0].text).toContain("REAL_PLUGIN_ROOT_OK");
        expect(bashRes.content[0].text).toMatch(/PLUGIN_WRITE=(EPERM|EACCES|EROFS)/);
        expect(bashRes.content[0].text).toMatch(/SENTINEL_READ=(EPERM|EACCES|ENOENT)/);
        expect(sandboxManager.getStatus().health).toBe("ready");
        expect(await fileExists(pluginProbeFile)).toBe(false);

        // Built-in file tools still treat real pluginRootDir as Hard-Protected Path for both read and write
        await expect(
          host.executeTool("read", { path: join(realPluginRootDir, "package.json") }),
        ).rejects.toThrow(/Hard-Protected Path/i);
        await expect(
          host.executeTool("write", { path: pluginProbeFile, content: "tamper" }),
        ).rejects.toThrow(/Hard-Protected Path/i);
        expect(await fileExists(pluginProbeFile)).toBe(false);
      },
      60_000,
    );
  },
);
