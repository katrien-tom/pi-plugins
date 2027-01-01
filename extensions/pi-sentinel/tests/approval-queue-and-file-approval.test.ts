import { mkdir, readFile, rename, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { NodeFileSystemPort } from "../src/core/node-fs-port.ts";
import type { FileSystemPort } from "../src/core/types.ts";
import { createPiSentinelExtension } from "../src/index.ts";
import {
  FakeExtensionHost,
  type FakeSelectHandler,
} from "./helpers/fake-extension-host.ts";
import { createTestEnvTracker } from "./helpers/test-utils.ts";

describe("Pi Sentinel v1 — 串行 Approval Queue、文件审批流与 TOCTOU 复核", () => {
  const tracker = createTestEnvTracker();

  afterEach(() => tracker.cleanupAll());

  async function setupHost(options?: {
    hasUI?: boolean;
    onSelect?: FakeSelectHandler;
    fsPort?: FileSystemPort;
  }) {
    const env = await tracker.createEnv();
    const host = await tracker.loadHost(env, {
      host: {
        ...(options?.hasUI !== undefined ? { hasUI: options.hasUI } : {}),
        ...(options?.onSelect ? { onSelect: options.onSelect } : {}),
      },
      ...(options?.fsPort ? { sentinel: { fsPort: options.fsPort } } : {}),
    });
    return { env, host };
  }

  it("工作区外 write/edit 弹窗默认第一项为拒绝，展示请求路径、真实目标与单文件影响且不自动超时；拒绝或 Esc 取消不改动文件", async () => {
    const { env, host } = await setupHost();

    const outsideFile = join(env.outsideDir, "types.ts");
    await writeFile(outsideFile, "export type A = 1;\n", "utf-8");

    const linkDir = join(env.workspaceDir, "shared-link");
    await symlink(env.outsideDir, linkDir, process.platform === "win32" ? "junction" : "dir");

    // 1. 选择第一项（默认拒绝）
    host.setSelectHandler((_title, options) => options[0]);
    await expect(
      host.executeTool("edit", {
        path: "shared-link/types.ts",
        edits: [{ oldText: "A = 1", newText: "A = 2" }],
      }),
    ).rejects.toThrow(/Permission denied/i);

    expect(host.uiRecord.selectCalls).toHaveLength(1);
    const prompt = host.uiRecord.selectCalls[0]!;
    expect(prompt.options[0]).toBe("拒绝");
    expect(prompt.timeout).toBeUndefined();
    expect(prompt.title).toContain("edit");
    expect(prompt.title).toContain("shared-link/types.ts");
    expect(prompt.title.toLowerCase()).toContain(outsideFile.toLowerCase());
    expect(prompt.title).toContain("这一个文件");
    expect(await readFile(outsideFile, "utf-8")).toBe("export type A = 1;\n");

    // 2. Esc 取消（select 返回 undefined）；当直接传入真实路径时折叠为单行「目标文件」避免重复
    host.setSelectHandler(() => undefined);
    await expect(
      host.executeTool("write", { path: outsideFile, content: "export type A = 3;\n" }),
    ).rejects.toThrow(/Permission denied/i);
    const directPrompt = host.uiRecord.selectCalls[1]!;
    expect(directPrompt.title).toContain("目标文件");
    expect(directPrompt.title).not.toContain("请求路径");
    expect(await readFile(outsideFile, "utf-8")).toBe("export type A = 1;\n");
  });

  it("单次放行仅本次有效：再次写入同文件或相邻文件须重审，且失败的单次执行也不复用授权", async () => {
    const { env, host } = await setupHost();

    const fileA = join(env.outsideDir, "a.ts");
    const fileB = join(env.outsideDir, "b.ts");
    await writeFile(fileA, "export const a = 1;\n", "utf-8");
    await writeFile(fileB, "export const b = 1;\n", "utf-8");

    // 批准一次 write fileA
    host.setSelectHandler((_title, options) => options.find((o) => o.includes("仅允许本次")));
    await host.executeTool("write", { path: fileA, content: "export const a = 2;\n" });
    expect(await readFile(fileA, "utf-8")).toBe("export const a = 2;\n");
    expect(host.uiRecord.selectCalls).toHaveLength(1);

    // 再次写入同文件 A：拒绝 -> 必须重新弹窗并被拦截
    host.setSelectHandler((_title, options) => options[0]);
    await expect(
      host.executeTool("write", { path: fileA, content: "export const a = 3;\n" }),
    ).rejects.toThrow(/Permission denied/i);
    expect(host.uiRecord.selectCalls).toHaveLength(2);
    expect(await readFile(fileA, "utf-8")).toBe("export const a = 2;\n");

    // 同目录相邻文件 B 同样必须重新审批
    await expect(
      host.executeTool("write", { path: fileB, content: "export const b = 2;\n" }),
    ).rejects.toThrow(/Permission denied/i);
    expect(host.uiRecord.selectCalls).toHaveLength(3);
    expect(await readFile(fileB, "utf-8")).toBe("export const b = 1;\n");

    // 单次放行 edit 但因 oldText 不匹配而失败 -> 单次授权已消耗，后续再次调用仍须重新审批
    host.setSelectHandler((_title, options) => options.find((o) => o.includes("仅允许本次")));
    await expect(
      host.executeTool("edit", {
        path: fileA,
        edits: [{ oldText: "DOES_NOT_EXIST", newText: "X" }],
      }),
    ).rejects.toThrow();
    expect(host.uiRecord.selectCalls).toHaveLength(4);

    host.setSelectHandler((_title, options) => options[0]);
    await expect(
      host.executeTool("edit", {
        path: fileA,
        edits: [{ oldText: "a = 2", newText: "a = 99" }],
      }),
    ).rejects.toThrow(/Permission denied/i);
    expect(host.uiRecord.selectCalls).toHaveLength(5);
    expect(await readFile(fileA, "utf-8")).toBe("export const a = 2;\n");
  });

  it("会话级放行仅对当前 Pi Session 的单个文件生效，不扩大到同目录相邻文件，且重载后失效", async () => {
    const { env, host } = await setupHost();

    const fileA = join(env.outsideDir, "session-a.ts");
    const fileB = join(env.outsideDir, "session-b.ts");
    await writeFile(fileA, "v1\n", "utf-8");
    await writeFile(fileB, "b1\n", "utf-8");

    host.setSelectHandler((_title, options) => options.find((o) => o.includes("本次会话")));

    // 首次写入触发审批并选择会话级放行
    await host.executeTool("write", { path: fileA, content: "v2\n" });
    expect(host.uiRecord.selectCalls).toHaveLength(1);
    expect(await readFile(fileA, "utf-8")).toBe("v2\n");

    // 同一 Pi Session 内再次 write 与 edit 同一文件，不再弹窗
    await host.executeTool("write", { path: fileA, content: "v3\n" });
    await host.executeTool("edit", {
      path: fileA,
      edits: [{ oldText: "v3", newText: "v4" }],
    });
    expect(host.uiRecord.selectCalls).toHaveLength(1);
    expect(await readFile(fileA, "utf-8")).toBe("v4\n");

    // 相邻文件仍须单独审批
    host.setSelectHandler((_title, options) => options[0]);
    await expect(
      host.executeTool("write", { path: fileB, content: "b2\n" }),
    ).rejects.toThrow(/Permission denied/i);
    expect(host.uiRecord.selectCalls).toHaveLength(2);
    expect(await readFile(fileB, "utf-8")).toBe("b1\n");

    // session_start (reload) 后会话级授权失效
    await host.emitSessionStart("reload");
    await expect(
      host.executeTool("write", { path: fileA, content: "v5\n" }),
    ).rejects.toThrow(/Permission denied/i);
    expect(host.uiRecord.selectCalls).toHaveLength(3);
    expect(await readFile(fileA, "utf-8")).toBe("v4\n");
  });

  it("并发写入请求进入串行 Approval Queue 逐个弹窗不共用批准；前者变更 PolicyVersion 会促使后者重新评估", async () => {
    const { env, host } = await setupHost();

    const fileA = join(env.outsideDir, "concurrent-a.ts");
    const fileB = join(env.outsideDir, "concurrent-b.ts");
    await writeFile(fileA, "a0\n", "utf-8");
    await writeFile(fileB, "b0\n", "utf-8");

    let activePrompts = 0;
    let maxConcurrentPrompts = 0;

    // 场景 1：两个并发不同文件请求 -> 严格串行弹窗（maxConcurrentPrompts === 1），互不共用批准
    host.setSelectHandler(async (title, options) => {
      activePrompts += 1;
      maxConcurrentPrompts = Math.max(maxConcurrentPrompts, activePrompts);
      await new Promise((r) => setTimeout(r, 20));
      activePrompts -= 1;
      // 只批准 fileA（单次），拒绝 fileB
      if (title.toLowerCase().includes("concurrent-a.ts")) {
        return options.find((o) => o.includes("仅允许本次"));
      }
      return options[0];
    });

    const [resA, resB] = await Promise.allSettled([
      host.executeTool("write", { path: fileA, content: "a1\n" }),
      host.executeTool("write", { path: fileB, content: "b1\n" }),
    ]);

    expect(maxConcurrentPrompts).toBe(1);
    expect(resA.status).toBe("fulfilled");
    expect(resB.status).toBe("rejected");
    expect(host.uiRecord.selectCalls).toHaveLength(2);
    expect(await readFile(fileA, "utf-8")).toBe("a1\n");
    expect(await readFile(fileB, "utf-8")).toBe("b0\n");

    // 场景 2：同一文件两个并发请求，第一个选会话放行（递增 PolicyVersion），第二个出队前重新评估直接命中授权不再弹窗
    const fileC = join(env.outsideDir, "concurrent-c.ts");
    await writeFile(fileC, "c0\n", "utf-8");
    const selectCountBefore = host.uiRecord.selectCalls.length;

    host.setSelectHandler(async (_title, options) => {
      await new Promise((r) => setTimeout(r, 15));
      return options.find((o) => o.includes("本次会话"));
    });

    const [resC1, resC2] = await Promise.allSettled([
      host.executeTool("write", { path: fileC, content: "c1\n" }),
      host.executeTool("write", { path: fileC, content: "c2\n" }),
    ]);
    expect(resC1.status).toBe("fulfilled");
    expect(resC2.status).toBe("fulfilled");
    // 仅弹出 1 次审批，第二个请求在重新评估时直接复用新的会话级授权
    expect(host.uiRecord.selectCalls.length - selectCountBefore).toBe(1);
  });

  it("等待审批期间目标文件被替换（TOCTOU）或 PolicyVersion 变化时，旧批准自动作废取消写入", async () => {
    const { env, host } = await setupHost();

    // 1. 等待审批期间目标文件被替换为新文件（不同 inode）
    const targetFile = join(env.outsideDir, "toctou-target.ts");
    await writeFile(targetFile, "original-v1\n", "utf-8");

    host.setSelectHandler(async (_title, options) => {
      const replacement = join(env.outsideDir, "toctou-replacement.ts");
      await writeFile(replacement, "replaced-during-prompt\n", "utf-8");
      await rename(replacement, targetFile);
      return options.find((o) => o.includes("本次会话"));
    });

    await expect(
      host.executeTool("write", { path: targetFile, content: "stale-write\n" }),
    ).rejects.toThrow(/changed|invalidated|identity|Permission denied/i);

    // 替换后的文件未被覆盖，且作废的会话级授权也未被保存
    expect(await readFile(targetFile, "utf-8")).toBe("replaced-during-prompt\n");
    host.setSelectHandler((_title, options) => options[0]);
    await expect(
      host.executeTool("write", { path: targetFile, content: "second-try\n" }),
    ).rejects.toThrow(/Permission denied/i);
    expect(host.uiRecord.selectCalls).toHaveLength(2);

    // 2. 等待审批期间 PolicyVersion 因 session_start(reload) 变更 -> 旧批准作废
    const target2 = join(env.outsideDir, "policy-drift.ts");
    await writeFile(target2, "before-drift\n", "utf-8");

    host.setSelectHandler(async (_title, options) => {
      await host.emitSessionStart("reload");
      return options.find((o) => o.includes("仅允许本次"));
    });

    await expect(
      host.executeTool("write", { path: target2, content: "after-drift\n" }),
    ).rejects.toThrow(/Policy|changed|invalidated|Permission denied/i);
    expect(await readFile(target2, "utf-8")).toBe("before-drift\n");
  });

  it("无交互界面（!ctx.hasUI）下放行工作区内写入，直接拒绝所有需要询问的工作区外写入且不弹窗", async () => {
    const { env, host } = await setupHost({ hasUI: false });

    // 工作区内普通写入照常放行
    await host.executeTool("write", { path: "headless-ok.ts", content: "ok\n" });
    expect(await readFile(join(env.workspaceDir, "headless-ok.ts"), "utf-8")).toBe("ok\n");

    // 工作区外写入直接拒绝，不触发 select 弹窗
    const outsideFile = join(env.outsideDir, "headless-denied.ts");
    await writeFile(outsideFile, "untouched\n", "utf-8");

    await expect(
      host.executeTool("write", { path: outsideFile, content: "nope\n" }),
    ).rejects.toThrow(/interactive|UI|Permission denied/i);
    expect(host.uiRecord.selectCalls).toHaveLength(0);
    expect(await readFile(outsideFile, "utf-8")).toBe("untouched\n");
  });

  it("覆盖审查发现的边界：新文件审批期间变为目录时拒绝且不落盘授权、edit 不存在文件不弹窗泄漏授权、并发会话授权不误杀工作区内写入、排队期间 abort 短路及跨目录文件符号链接获批写入", async () => {
    const env = await tracker.createEnv();

    // 1. 新文件审批期间被创建为同名目录 -> 审批作废且不保存会话授权
    const host = await tracker.loadHost(env);

    const raceDirPath = join(env.outsideDir, "became-dir");
    host.setSelectHandler(async (_title, options) => {
      await mkdir(raceDirPath, { recursive: true });
      return options.find((o) => o.includes("本次会话"));
    });
    await expect(
      host.executeTool("write", { path: raceDirPath, content: "x\n" }),
    ).rejects.toThrow(/directory|Permission denied/i);

    // 2. edit 针对不存在的工作区外文件直接报 ENOENT，不触发弹窗也不泄漏会话授权
    const selectCountBeforeMissingEdit = host.uiRecord.selectCalls.length;
    host.setSelectHandler((_title, options) => options.find((o) => o.includes("本次会话")));
    await expect(
      host.executeTool("edit", {
        path: join(env.outsideDir, "does-not-exist.ts"),
        edits: [{ oldText: "a", newText: "b" }],
      }),
    ).rejects.toThrow(/not found|ENOENT/i);
    expect(host.uiRecord.selectCalls.length).toBe(selectCountBeforeMissingEdit);

    // 3. 并发场景：工作区外获取会话级授权（递增 PolicyVersion）不会误杀同时进行的工作区内合法写入
    const outsideOk = join(env.outsideDir, "concurrent-grant.ts");
    await writeFile(outsideOk, "o0\n", "utf-8");
    host.setSelectHandler(async (_title, options) => {
      await new Promise((r) => setTimeout(r, 10));
      return options.find((o) => o.includes("本次会话"));
    });
    const [wsRes, outRes] = await Promise.all([
      host.executeTool("write", { path: "concurrent-inside.ts", content: "in1\n" }),
      host.executeTool("write", { path: outsideOk, content: "o1\n" }),
    ]);
    expect(wsRes.content[0]).toBeDefined();
    expect(outRes.content[0]).toBeDefined();
    expect(await readFile(join(env.workspaceDir, "concurrent-inside.ts"), "utf-8")).toBe("in1\n");
    expect(await readFile(outsideOk, "utf-8")).toBe("o1\n");

    // 4. 排队等待期间 AbortSignal 已取消 -> 出队即短路中止，不再弹窗
    const slowFile = join(env.outsideDir, "slow-a.ts");
    const abortedFile = join(env.outsideDir, "aborted-b.ts");
    await writeFile(slowFile, "s0\n", "utf-8");
    await writeFile(abortedFile, "b0\n", "utf-8");
    const abortController = new AbortController();
    const countBeforeAbortTest = host.uiRecord.selectCalls.length;
    let signalFirstDialogOpened!: () => void;
    const firstDialogOpened = new Promise<void>((resolve) => {
      signalFirstDialogOpened = resolve;
    });
    let releaseFirstDialog!: () => void;
    const firstDialogReleased = new Promise<void>((resolve) => {
      releaseFirstDialog = resolve;
    });
    host.setSelectHandler(async (_title, options) => {
      signalFirstDialogOpened();
      await firstDialogReleased;
      return options.find((o) => o.includes("仅允许本次"));
    });
    const slowPromise = host.executeTool("write", { path: slowFile, content: "s1\n" });
    await firstDialogOpened;
    const abortedPromise = host.executeTool(
      "write",
      { path: abortedFile, content: "b1\n" },
      { signal: abortController.signal },
    );
    await new Promise((r) => setTimeout(r, 15));
    abortController.abort();
    releaseFirstDialog();
    const [slowRes, abortedRes] = await Promise.allSettled([slowPromise, abortedPromise]);
    expect(slowRes.status).toBe("fulfilled");
    expect(abortedRes.status).toBe("rejected");
    expect(host.uiRecord.selectCalls.length - countBeforeAbortTest).toBe(1);
    expect(await readFile(abortedFile, "utf-8")).toBe("b0\n");

    // 5. 跨目录文件符号链接获批后，ops.mkdir 不会因链接父目录与真实目标父目录不同而误拒
    const realFs = new NodeFileSystemPort();
    const realOutsideTarget = join(env.outsideDir, "linked-file-target.ts");
    await writeFile(realOutsideTarget, "before-link-write\n", "utf-8");
    const virtualFileLink = join(env.workspaceDir, "file-link.ts");

    const fileLinkFs: FileSystemPort = {
      realpath: async (p) => {
        if (p.toLowerCase() === virtualFileLink.toLowerCase()) {
          return realFs.realpath(realOutsideTarget);
        }
        return realFs.realpath(p);
      },
      lstat: (p) => realFs.lstat(p),
      access: (p, m) => realFs.access(p, m),
      readFile: (p) => realFs.readFile(p),
      writeFile: (p, c) => realFs.writeFile(p, c),
      readFileSafe: (p, id) => realFs.readFileSafe(p, id),
      writeFileSafe: (p, c, id) => realFs.writeFileSafe(p, c, id),
      mkdir: (d) => realFs.mkdir(d),
      readdirWithTypes: (d) => realFs.readdirWithTypes(d),
    };

    const linkHost = new FakeExtensionHost({
      cwd: env.workspaceDir,
      onSelect: (_title, options) => options.find((o) => o.includes("仅允许本次")),
    });
    await linkHost.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        fsPort: fileLinkFs,
      }),
    );

    await linkHost.executeTool("write", { path: "file-link.ts", content: "after-link-write\n" });
    expect(await readFile(realOutsideTarget, "utf-8")).toBe("after-link-write\n");
  });

  it("TOCTOU 防护 [C-4]：授权后、ops.mkdir 前父目录被替换为指向工作区外的符号链接/联接时拒绝创建外部目录", async () => {
    const env = await tracker.createEnv();
    const baseFs = new NodeFileSystemPort();

    const wsSubDir = join(env.workspaceDir, "swap-parent");
    await mkdir(wsSubDir, { recursive: true });
    const evilTargetDir = join(env.outsideDir, "evil-redirect");
    await mkdir(evilTargetDir, { recursive: true });

    let swapped = false;
    const swapParentOnMkdirProbeFs: FileSystemPort = {
      realpath: async (p) => {
        // Swap wsSubDir right when ensureAuthorizedParentDir resolves the directory to mkdir
        if (!swapped && p.endsWith("nested")) {
          swapped = true;
          const backupPath = join(env.rootDir, "swap-parent-old");
          await rename(wsSubDir, backupPath);
          await symlink(evilTargetDir, wsSubDir, process.platform === "win32" ? "junction" : "dir");
        }
        return baseFs.realpath(p);
      },
      lstat: (p) => baseFs.lstat(p),
      access: (p, m) => baseFs.access(p, m),
      readFile: (p) => baseFs.readFile(p),
      writeFile: (p, c) => baseFs.writeFile(p, c),
      readFileSafe: (p, id) => baseFs.readFileSafe(p, id),
      writeFileSafe: (p, c, id) => baseFs.writeFileSafe(p, c, id),
      mkdir: (d) => baseFs.mkdir(d),
      readdirWithTypes: (d) => baseFs.readdirWithTypes(d),
    };

    const host = await tracker.loadHost(env, {
      sentinel: { fsPort: swapParentOnMkdirProbeFs },
    });

    await expect(
      host.executeTool("write", {
        path: "swap-parent/nested/escaped.txt",
        content: "should-never-escape\n",
      }),
    ).rejects.toThrow(/does not match approved file parent|Permission denied/i);

    // Crucial: nested directory must NOT have been created inside outsideDir/evil-redirect
    const { access: fsAccess } = await import("node:fs/promises");
    await expect(fsAccess(join(evilTargetDir, "nested"))).rejects.toThrow();
  });
});
