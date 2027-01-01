import { link, mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import extensionEntryDefault from "../index.ts";
import defaultExtension from "../src/index.ts";
import type { SandboxRunner } from "../src/sandbox/types.ts";
import {
  type FakeConfirmHandler,
  type FakeExtensionHost,
  type FakeSelectHandler,
  type TestTempEnvironment,
} from "./helpers/fake-extension-host.ts";
import { FakeSandboxRunner } from "./helpers/fake-sandbox-runner.ts";
import { createTestEnvTracker, fileExists } from "./helpers/test-utils.ts";

function pickOptionMatching(options: readonly string[], pattern: RegExp): string {
  const matched = options.find((opt) => pattern.test(opt));
  if (!matched) {
    throw new Error(`Expected option matching ${pattern} in [${options.join(", ")}]`);
  }
  return matched;
}

class TimedOutSingleWriteRootStubRunner extends FakeSandboxRunner {
  readonly observedAllowWrites: Array<readonly string[]> = [];
  private callCount = 0;

  constructor() {
    super({
      handler: async (_request, policy) => {
        this.observedAllowWrites.push([...policy.allowWrite]);
        this.callCount += 1;
        if (this.callCount === 1) {
          return {
            exitCode: null,
            timedOut: true,
            aborted: false,
            isolatedTempDir: "/tmp/exec-timeout",
            tempDirCleaned: true,
          };
        }
        return {
          exitCode: 0,
          timedOut: false,
          aborted: false,
          isolatedTempDir: "/tmp/exec-after",
          tempDirCleaned: true,
        };
      },
    });
  }
}

describe("Ticket 11: End-to-End Acceptance Regression & Package Entrypoint", () => {
  const tracker = createTestEnvTracker();
  const setupEnv = () => tracker.createEnv();

  const loadSentinelHost = (
    env: TestTempEnvironment,
    opts?: {
      readonly cwd?: string;
      readonly hasUI?: boolean;
      readonly onSelect?: FakeSelectHandler;
      readonly onConfirm?: FakeConfirmHandler;
      readonly sandboxRunner?: SandboxRunner;
    },
  ): Promise<FakeExtensionHost> =>
    tracker.loadHost(env, {
      host: {
        ...(opts?.cwd !== undefined ? { cwd: opts.cwd } : {}),
        ...(opts?.hasUI !== undefined ? { hasUI: opts.hasUI } : {}),
        ...(opts?.onSelect ? { onSelect: opts.onSelect } : {}),
        ...(opts?.onConfirm ? { onConfirm: opts.onConfirm } : {}),
      },
      ...(opts?.sandboxRunner ? { sentinel: { sandboxRunner: opts.sandboxRunner } } : {}),
    });

  afterEach(() => tracker.cleanupAll());

  it("exports a valid default Pi extension factory via conventional extensions/pi-sentinel/index.ts entrypoint", async () => {
    expect(typeof defaultExtension).toBe("function");
    expect(extensionEntryDefault).toBe(defaultExtension);
    const pkg = JSON.parse(
      await readFile(new URL("../../../package.json", import.meta.url), "utf-8"),
    ) as {
      readonly name: string;
      readonly type: string;
    };
    expect(pkg.name).toBe("pi-plugins");
    expect(pkg.type).toBe("module");
  });

  it("enforces workspace write, traversal/prefix/link/hardlink guards, and single-use non-reuse without widening to siblings", async () => {
    const env = await setupEnv();
    const similarPrefixDir = `${env.workspaceDir}-backup`;
    await mkdir(similarPrefixDir, { recursive: true });
    const similarPrefixFile = join(similarPrefixDir, "sibling.txt");
    await writeFile(similarPrefixFile, "untouched-prefix", "utf-8");

    const hardlinkSrc = join(env.outsideDir, "hl-outside.txt");
    const hardlinkInWs = join(env.workspaceDir, "hl-inside.txt");
    await writeFile(hardlinkSrc, "hl-orig", "utf-8");
    await link(hardlinkSrc, hardlinkInWs);

    const linkInWs = join(env.workspaceDir, "escape-link");
    await symlink(
      env.outsideDir,
      linkInWs,
      process.platform === "win32" ? "junction" : "dir",
    );

    const host = await loadSentinelHost(env, {
      onSelect: (_title, options) => pickOptionMatching(options, /^拒绝$/),
    });

    // 1. Ordinary file inside Workspace writes directly without prompting
    const wsFile = join(env.workspaceDir, "app.ts");
    await host.executeTool("write", { path: "app.ts", content: "export const ok = true;\n" });
    expect(await readFile(wsFile, "utf-8")).toBe("export const ok = true;\n");
    expect(host.uiRecord.selectCalls).toHaveLength(0);

    // 2. Traversal (..), similar prefix, and junction/symlink escaping outside prompt & keep external files untouched on deny
    const traversalOutside = join(env.outsideDir, "trav.txt");
    await expect(
      host.executeTool("write", { path: "../outside/trav.txt", content: "bad" }),
    ).rejects.toThrow(/rejected|denied/i);
    expect(await fileExists(traversalOutside)).toBe(false);

    await expect(
      host.executeTool("write", { path: similarPrefixFile, content: "bad" }),
    ).rejects.toThrow(/rejected|denied/i);
    expect(await readFile(similarPrefixFile, "utf-8")).toBe("untouched-prefix");

    const escapedViaLink = join(env.outsideDir, "via-link.txt");
    await expect(
      host.executeTool("write", { path: "escape-link/via-link.txt", content: "bad" }),
    ).rejects.toThrow(/rejected|denied/i);
    expect(await fileExists(escapedViaLink)).toBe(false);

    // 3. Multi-hardlink (nlink > 1) write is hard-denied without prompting
    const promptsBeforeHardlink = host.uiRecord.selectCalls.length;
    await expect(
      host.executeTool("write", { path: "hl-inside.txt", content: "bad-hl" }),
    ).rejects.toThrow(/hardlink|nlink|denied/i);
    expect(host.uiRecord.selectCalls.length).toBe(promptsBeforeHardlink);
    expect(await readFile(hardlinkSrc, "utf-8")).toBe("hl-orig");

    // 4. Single-use approval is not reused on second write and does not widen to sibling file
    const outsideA = join(env.outsideDir, "a.txt");
    const outsideB = join(env.outsideDir, "b.txt");
    host.setSelectHandler((_title, options) => pickOptionMatching(options, /^仅允许本次$/));
    await host.executeTool("write", { path: outsideA, content: "once-a" });
    expect(await readFile(outsideA, "utf-8")).toBe("once-a");

    host.setSelectHandler((_title, options) => pickOptionMatching(options, /^拒绝$/));
    await expect(host.executeTool("write", { path: outsideA, content: "twice-a" })).rejects.toThrow(
      /rejected|denied/i,
    );
    await expect(host.executeTool("write", { path: outsideB, content: "sibling-b" })).rejects.toThrow(
      /rejected|denied/i,
    );
    expect(await readFile(outsideA, "utf-8")).toBe("once-a");
    expect(await fileExists(outsideB)).toBe(false);
  });

  it("enforces workspace add/remove, cross-project ProjectKey permanent-grant isolation across restarts, and full-access reset on restart", async () => {
    const env = await setupEnv();
    const extraRoot = join(env.outsideDir, "extra-root");
    const secondProject = join(env.rootDir, "project-two");
    await Promise.all([
      mkdir(extraRoot, { recursive: true }),
      mkdir(secondProject, { recursive: true }),
    ]);
    const extraRootFile = join(extraRoot, "added.txt");
    const sharedPermanentFile = join(env.outsideDir, "perm-target.txt");
    await writeFile(extraRootFile, "initial", "utf-8");

    const hostA = await loadSentinelHost(env, {
      onSelect: (_title, options) => pickOptionMatching(options, /记住此项目/),
      onConfirm: () => true,
    });

    // 1. /workspace add -> direct write -> /workspace remove -> write requires approval again
    await hostA.runCommand("workspace", `add "${extraRoot}"`);
    await hostA.executeTool("write", { path: extraRootFile, content: "added-root-ok" });
    expect(await readFile(extraRootFile, "utf-8")).toBe("added-root-ok");

    await hostA.runCommand("workspace", `remove "${extraRoot}"`);
    hostA.setSelectHandler((_title, options) => pickOptionMatching(options, /^拒绝$/));
    await expect(
      hostA.executeTool("write", { path: extraRootFile, content: "removed-root-blocked" }),
    ).rejects.toThrow(/rejected|denied/i);
    expect(await readFile(extraRootFile, "utf-8")).toBe("added-root-ok");

    // 2. Save permanent approval in Project A, then verify Project A restart reuses it while Project B does NOT
    hostA.setSelectHandler((_title, options) => pickOptionMatching(options, /记住此项目/));
    await hostA.executeTool("write", { path: sharedPermanentFile, content: "perm-from-A" });
    expect(await readFile(sharedPermanentFile, "utf-8")).toBe("perm-from-A");

    const restartedA = await loadSentinelHost(env, { cwd: env.workspaceDir, hasUI: false });
    await restartedA.executeTool("write", { path: sharedPermanentFile, content: "reused-in-A" });
    expect(await readFile(sharedPermanentFile, "utf-8")).toBe("reused-in-A");

    const restartedB = await loadSentinelHost(env, { cwd: secondProject, hasUI: false });
    await expect(
      restartedB.executeTool("write", { path: sharedPermanentFile, content: "blocked-in-B" }),
    ).rejects.toThrow(/no interactive UI|denied/i);
    expect(await readFile(sharedPermanentFile, "utf-8")).toBe("reused-in-A");

    // 3. full-access requires confirmation and automatically resets to workspace-write after restart
    const confirmCountBefore = hostA.uiRecord.confirmCalls.length;
    await hostA.runCommand("permissions", "full-access");
    expect(hostA.uiRecord.confirmCalls.length).toBe(confirmCountBefore + 1);
    const fullAccessFile = join(env.outsideDir, "full-access.txt");
    await hostA.executeTool("write", { path: fullAccessFile, content: "full-access-ok" });
    expect(await readFile(fullAccessFile, "utf-8")).toBe("full-access-ok");

    const afterRestart = await loadSentinelHost(env, {
      cwd: env.workspaceDir,
      onSelect: (_title, options) => pickOptionMatching(options, /^拒绝$/),
    });
    expect(afterRestart.uiRecord.statuses.get("pi-sentinel")).toMatch(/workspace-write/);
    await expect(
      afterRestart.executeTool("write", { path: fullAccessFile, content: "after-restart-blocked" }),
    ).rejects.toThrow(/rejected|denied/i);
    expect(await readFile(fullAccessFile, "utf-8")).toBe("full-access-ok");
  });

  it("never leaves a reusable single-command TemporaryWriteRoot grant when a Shell command times out", async () => {
    const env = await setupEnv();
    const extraDir = join(env.outsideDir, "timed-out-root");
    await mkdir(extraDir, { recursive: true });
    const runner = new TimedOutSingleWriteRootStubRunner();

    const host = await loadSentinelHost(env, {
      sandboxRunner: runner,
      onSelect: (_title, options) => pickOptionMatching(options, /仅允许本次命令/),
    });

    // Command 1 approved for single-command TemporaryWriteRoot, then times out
    await expect(
      host.executeTool("bash", {
        command: "sleep 10",
        timeout: 1,
        writeRoots: [extraDir],
        reason: "build step",
      }),
    ).rejects.toThrow(/timed out after 1 seconds/i);
    expect(runner.observedAllowWrites[0]?.some((p) => p.includes("timed-out-root"))).toBe(true);

    // Command 2 requesting the same writeRoot must prompt again (no reusable grant left behind)
    host.setSelectHandler((_title, options) => pickOptionMatching(options, /^拒绝$/));
    const promptsBeforeRetry = host.uiRecord.selectCalls.length;
    await expect(
      host.executeTool("bash", {
        command: "echo retry",
        writeRoots: [extraDir],
      }),
    ).rejects.toThrow(/rejected|denied/i);
    expect(host.uiRecord.selectCalls.length).toBe(promptsBeforeRetry + 1);

    // Command 3 without writeRoots does NOT receive timed-out-root in allowWrite
    await host.executeTool("bash", { command: "echo plain" });
    expect(runner.observedAllowWrites[1]?.some((p) => p.includes("timed-out-root"))).toBe(false);
  });
});
