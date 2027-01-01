import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  type FakeConfirmHandler,
  type FakeSelectHandler,
} from "./helpers/fake-extension-host.ts";
import { FakeSandboxRunner } from "./helpers/fake-sandbox-runner.ts";
import { createTestEnvTracker } from "./helpers/test-utils.ts";

describe("Pi Sentinel v1 — 三档 PermissionMode、Workspace 管理、斜杠命令与状态栏", () => {
  const tracker = createTestEnvTracker();

  afterEach(() => tracker.cleanupAll());

  async function setupHost(options?: {
    hasUI?: boolean;
    onSelect?: FakeSelectHandler;
    onConfirm?: FakeConfirmHandler;
  }) {
    const env = await tracker.createEnv();
    const host = await tracker.loadHost(env, {
      host: {
        ...(options?.hasUI !== undefined ? { hasUI: options.hasUI } : {}),
        ...(options?.onSelect ? { onSelect: options.onSelect } : {}),
        ...(options?.onConfirm ? { onConfirm: options.onConfirm } : {}),
      },
    });
    return { env, host };
  }

  it("状态栏按平台 Shell 防护模式持续显示状态（Windows 显示 shell:approval，POSIX 显示 sandbox:ready），并在 /permissions 展示完整策略摘要", async () => {
    // 1. Windows 默认：零宿主机/ACL 污染 approval-only 模式
    const winEnv = await tracker.createEnv();
    const winHost = await tracker.loadHost(winEnv, {
      sentinel: { platform: "win32" },
    });

    expect(winHost.uiRecord.statuses.get("pi-sentinel")).toMatch(
      /^sentinel:workspace-write · shell:approval$/,
    );

    winHost.setSelectHandler((_t, opts) => opts[0]); // 保持当前模式
    await winHost.runCommand("permissions");
    const winNote = winHost.uiRecord.notifications.at(-1)?.message ?? "";
    expect(winNote).toContain("workspace-write");
    expect(winNote.toLowerCase()).toContain(winEnv.workspaceDir.toLowerCase());
    expect(winNote).toMatch(/approval-only/i);
    expect(winNote).toContain("config.json");
    expect(winNote).toContain("未创建");
    expect(winNote).not.toMatch(/SandboxHealth|沙箱状态/i);
    // 正常状态下隐藏空的异常/排查区块，降低信息噪音
    expect(winNote).not.toMatch(/未受控入口/);
    expect(winNote).not.toMatch(/运行时例外|RuntimeException/);
    expect(winNote).not.toMatch(/第三方\/MCP 工具|UnmanagedTool/);

    // 交互菜单为各模式提供中文说明，且选中带说明的选项可正确切换模式
    const permMenuOptions = winHost.uiRecord.selectCalls.at(-1)?.options ?? [];
    expect(permMenuOptions.some((o) => o.startsWith("read-only — ") && o.includes("只读"))).toBe(
      true,
    );
    expect(
      permMenuOptions.some((o) => o.startsWith("full-access — ") && o.includes("无限制")),
    ).toBe(true);
    winHost.setSelectHandler((_t, opts) => opts.find((o) => o.startsWith("read-only")));
    await winHost.runCommand("permissions");
    expect(winHost.uiRecord.statuses.get("pi-sentinel")).toMatch(/^sentinel:read-only · shell:approval$/);

    // 2. POSIX (Linux/macOS) os-sandbox 模式：显示沙箱状态、运行时例外与配置路径
    const posixEnv = await tracker.createEnv();
    const posixHost = await tracker.loadHost(posixEnv, {
      sentinel: { platform: "linux", sandboxRunner: new FakeSandboxRunner() },
    });

    expect(posixHost.uiRecord.statuses.get("pi-sentinel")).toMatch(
      /^sentinel:workspace-write · sandbox:ready$/i,
    );

    posixHost.setSelectHandler((_t, opts) => opts[0]);
    await posixHost.runCommand("permissions");
    const posixNote = posixHost.uiRecord.notifications.at(-1)?.message ?? "";
    expect(posixNote).toContain("workspace-write");
    expect(posixNote.toLowerCase()).toContain(posixEnv.workspaceDir.toLowerCase());
    expect(posixNote).toContain("config.json");
    expect(posixNote).toMatch(/沙箱状态\s*:\s*ready/);
    expect(posixNote).toMatch(/运行时例外/);
    expect(posixNote).not.toMatch(/未受控入口/);
  });

  it("支持切换到 read-only（不继承冲突授权且工作区内写入需审批）与经二次确认进入 full-access（重载后恢复 workspace-write）", async () => {
    const { env, host } = await setupHost();

    const insideFile = join(env.workspaceDir, "app.ts");
    const outsideFile = join(env.outsideDir, "ext.ts");
    await writeFile(insideFile, "in-v1\n", "utf-8");
    await writeFile(outsideFile, "ext-v1\n", "utf-8");

    // 在 workspace-write 下先为 outsideFile 获得会话级授权
    host.setSelectHandler((_t, opts) => opts.find((o) => o.includes("本次会话")));
    await host.executeTool("write", { path: outsideFile, content: "ext-v2\n" });
    expect(await readFile(outsideFile, "utf-8")).toBe("ext-v2\n");

    // 切换到更严格的 read-only 模式
    await host.runCommand("permissions", "read-only");
    expect(host.uiRecord.statuses.get("pi-sentinel")).toMatch(/read-only/i);

    // read-only 下工作区内写入必须审批，且之前 workspace-write 的会话授权不继承
    host.setSelectHandler((_t, opts) => opts[0]); // 拒绝
    const selectsBefore = host.uiRecord.selectCalls.length;
    await expect(
      host.executeTool("write", { path: "app.ts", content: "in-v2\n" }),
    ).rejects.toThrow(/Permission denied/i);
    await expect(
      host.executeTool("write", { path: outsideFile, content: "ext-v3\n" }),
    ).rejects.toThrow(/Permission denied/i);
    expect(host.uiRecord.selectCalls.length - selectsBefore).toBe(2);
    expect(await readFile(insideFile, "utf-8")).toBe("in-v1\n");
    expect(await readFile(outsideFile, "utf-8")).toBe("ext-v2\n");

    // 尝试切 full-access 但取消二次确认 -> 停留在 read-only
    host.setConfirmHandler(() => false);
    await host.runCommand("permissions", "full-access");
    expect(host.uiRecord.confirmCalls).toHaveLength(1);
    expect(host.uiRecord.statuses.get("pi-sentinel")).toMatch(/read-only/i);

    // 确认二次确认 -> 进入 full-access，可直接写工作区外文件且不弹窗
    host.setConfirmHandler(() => true);
    await host.runCommand("permissions", "full-access");
    expect(host.uiRecord.confirmCalls).toHaveLength(2);
    expect(host.uiRecord.statuses.get("pi-sentinel")).toMatch(/full-access/i);

    const selectsInFull = host.uiRecord.selectCalls.length;
    await host.executeTool("write", { path: outsideFile, content: "ext-full\n" });
    expect(host.uiRecord.selectCalls.length).toBe(selectsInFull);
    expect(await readFile(outsideFile, "utf-8")).toBe("ext-full\n");

    // 重载 / 切换 Pi Session 后自动恢复默认 workspace-write
    await host.emitSessionStart("reload");
    expect(host.uiRecord.statuses.get("pi-sentinel")).toMatch(/workspace-write/i);
    await expect(
      host.executeTool("write", { path: outsideFile, content: "ext-after-reload\n" }),
    ).rejects.toThrow(/Permission denied/i);
  });

  it("无交互界面下禁止切换到 full-access", async () => {
    const { host } = await setupHost({ hasUI: false });
    await host.runCommand("permissions", "full-access");
    expect(host.uiRecord.statuses.get("pi-sentinel")).toMatch(/workspace-write/i);
    expect(
      host.uiRecord.notifications.some((n) => n.type === "error" && /交互|full-access/i.test(n.message)),
    ).toBe(true);
  });

  it("/workspace 支持列出、添加额外目录（拒绝不存在或覆盖 Hard-Protected Path）与移除额外目录（禁止移除启动根目录并提示残留独立授权）", async () => {
    const { env, host } = await setupHost();

    const extraDir = join(env.outsideDir, "shared-pkg");
    await mkdir(extraDir, { recursive: true });
    const extraFile = join(extraDir, "index.ts");
    await writeFile(extraFile, "v1\n", "utf-8");

    // 1. 拒绝添加不存在的目录与覆盖 Hard-Protected Path 的父目录（env.rootDir 覆盖 pluginRootDir 与 sentinelHomeDir）
    await host.runCommand("workspace", `add "${join(env.outsideDir, "missing-dir")}"`);
    expect(host.uiRecord.statuses.get("pi-sentinel")).not.toMatch(/\bws:/i);
    await host.runCommand("workspace", `add "${env.rootDir}"`);
    expect(host.uiRecord.statuses.get("pi-sentinel")).not.toMatch(/\bws:/i);
    expect(
      host.uiRecord.notifications.some((n) => n.type === "error" && /Hard-Protected|硬保护/i.test(n.message)),
    ).toBe(true);

    // 2. 先给 extraFile 一条独立会话授权，然后把 extraDir 加入工作区
    host.setSelectHandler((_t, opts) => opts.find((o) => o.includes("本次会话")));
    await host.executeTool("write", { path: extraFile, content: "v2\n" });

    await host.runCommand("workspace", `add "${extraDir}"`);
    expect(host.uiRecord.statuses.get("pi-sentinel")).toMatch(/ws:2/i);

    // 手动添加的 Workspace Root 内的新文件无需审批即可写入
    const extraFile2 = join(extraDir, "other.ts");
    host.setSelectHandler((_t, opts) => opts[0]);
    const selectsBefore = host.uiRecord.selectCalls.length;
    await host.executeTool("write", { path: extraFile2, content: "other-v1\n" });
    expect(host.uiRecord.selectCalls.length).toBe(selectsBefore);
    expect(await readFile(extraFile2, "utf-8")).toBe("other-v1\n");

    // /workspace 列出启动目录与额外目录及来源
    await host.runCommand("workspace");
    const listMsg = host.uiRecord.notifications.at(-1)?.message ?? "";
    expect(listMsg).toMatch(/startup|启动/i);
    expect(listMsg).toMatch(/manual|手动/i);

    // 3. 禁止移除启动根目录
    await host.runCommand("workspace", `remove "${env.workspaceDir}"`);
    expect(host.uiRecord.statuses.get("pi-sentinel")).toMatch(/ws:2/i);

    // 4. 移除额外目录 -> 实时收回写权限，并提示仍生效的独立 ApprovalGrant (extraFile)
    await host.runCommand("workspace", `remove "${extraDir}"`);
    expect(host.uiRecord.statuses.get("pi-sentinel")).not.toMatch(/\bws:/i);
    const removeMsg = host.uiRecord.notifications.at(-1)?.message ?? "";
    expect(removeMsg.toLowerCase()).toContain("index.ts");

    await expect(
      host.executeTool("write", { path: extraFile2, content: "other-v2\n" }),
    ).rejects.toThrow(/Permission denied/i);

    // 5. 再次添加后，通过 /workspace 交互菜单直接选择移除额外目录（无需手敲路径）
    await host.runCommand("workspace", `add "${extraDir}"`);
    expect(host.uiRecord.statuses.get("pi-sentinel")).toMatch(/ws:2/i);
    host.setSelectHandler((_t, opts) => opts.find((o) => o.includes("shared-pkg")));
    await host.runCommand("workspace");
    expect(host.uiRecord.statuses.get("pi-sentinel")).not.toMatch(/\bws:/i);
  });

  it("/approvals 支持查看、单条撤销与 clear（清除永久授权须二次确认，且提示不回滚已发生改动）", async () => {
    const { env, host } = await setupHost();

    const fileA = join(env.outsideDir, "a.ts");
    const fileB = join(env.outsideDir, "b.ts");
    await writeFile(fileA, "a0\n", "utf-8");
    await writeFile(fileB, "b0\n", "utf-8");

    // A 授会话级，B 授项目永久级
    host.setSelectHandler((_t, opts) => opts.find((o) => o.includes("本次会话")));
    await host.executeTool("write", { path: fileA, content: "a1\n" });

    host.setSelectHandler((_t, opts) => opts.find((o) => o.includes("记住此项目")));
    host.setConfirmHandler(() => true);
    await host.executeTool("write", { path: fileB, content: "b1\n" });

    // /approvals 交互撤销单条（撤销 fileA 的会话授权）
    host.setSelectHandler((_t, opts) => opts.find((o) => o.toLowerCase().includes("a.ts")));
    await host.runCommand("approvals");
    const revokeNote = host.uiRecord.notifications.at(-1)?.message ?? "";
    expect(revokeNote).toMatch(/不回滚|不会回滚/);

    // fileA 已被撤销需重审，且已写入内容 a1 保留未回滚
    host.setSelectHandler((_t, opts) => opts[0]);
    await expect(
      host.executeTool("write", { path: fileA, content: "a2\n" }),
    ).rejects.toThrow(/Permission denied/i);
    expect(await readFile(fileA, "utf-8")).toBe("a1\n");

    // /approvals clear permanent 取消二次确认 -> fileB 永久授权仍在
    host.setConfirmHandler(() => false);
    await host.runCommand("approvals", "clear permanent");
    await host.executeTool("write", { path: fileB, content: "b2\n" });
    expect(await readFile(fileB, "utf-8")).toBe("b2\n");

    // /approvals clear permanent 确认二次确认 -> 永久授权清除，重启也不再生效
    host.setConfirmHandler(() => true);
    await host.runCommand("approvals", "clear permanent");
    const clearNote = host.uiRecord.notifications.at(-1)?.message ?? "";
    expect(clearNote).toMatch(/不回滚|不会回滚/);

    host.setSelectHandler((_t, opts) => opts[0]);
    await expect(
      host.executeTool("write", { path: fileB, content: "b3\n" }),
    ).rejects.toThrow(/Permission denied/i);
    expect(await readFile(fileB, "utf-8")).toBe("b2\n");

    // /approvals 交互菜单内置一键清除会话与永久授权入口
    host.setSelectHandler((_t, opts) => opts.find((o) => o.includes("本次会话")));
    await host.executeTool("write", { path: fileA, content: "a3\n" });
    host.setSelectHandler((_t, opts) => opts.find((o) => o.includes("记住此项目")));
    host.setConfirmHandler(() => true);
    await host.executeTool("write", { path: fileB, content: "b3\n" });

    // 从 /approvals 交互菜单直接清除本次会话全部授权
    host.setSelectHandler((_t, opts) => opts.find((o) => o.includes("清除本次会话的全部授权")));
    await host.runCommand("approvals");
    host.setSelectHandler((_t, opts) => opts[0]);
    await expect(
      host.executeTool("write", { path: fileA, content: "a4\n" }),
    ).rejects.toThrow(/Permission denied/i);

    // 从 /approvals 交互菜单直接清除当前项目全部永久授权（经二次确认）
    host.setSelectHandler((_t, opts) => opts.find((o) => o.includes("清除当前项目的全部永久授权")));
    host.setConfirmHandler(() => true);
    await host.runCommand("approvals");
    host.setSelectHandler((_t, opts) => opts[0]);
    await expect(
      host.executeTool("write", { path: fileB, content: "b4\n" }),
    ).rejects.toThrow(/Permission denied/i);
  });

  it("在途审批弹窗等待期间，通过 /workspace 或 /permissions 变更策略会递增 PolicyVersion 并使旧决定作废", async () => {
    const { env, host } = await setupHost();

    const outsideFile = join(env.outsideDir, "in-flight.ts");
    await writeFile(outsideFile, "v0\n", "utf-8");

    host.setSelectHandler(async (_t, opts) => {
      // 等待审批期间用户切换模式 -> 递增 PolicyVersion
      await host.runCommand("permissions", "read-only");
      return opts.find((o) => o.includes("仅允许本次"));
    });

    await expect(
      host.executeTool("write", { path: outsideFile, content: "v1\n" }),
    ).rejects.toThrow(/PolicyVersion|invalidated|Permission denied/i);
    expect(await readFile(outsideFile, "utf-8")).toBe("v0\n");
  });

  it("修复损坏的 config.json 后执行 reload 可解除锁定并标红清除；切入 full-access 时不误显 LOCKED；/workspace add 链接目录需确认真实路径", async () => {
    const env = await tracker.createEnv();

    const configPath = join(env.sentinelHomeDir, "config.json");
    await writeFile(configPath, "{ broken", "utf-8");

    const host = await tracker.loadHost(env);

    // 1. config.json 损坏时状态栏以 error 主题标红显示 LOCKED
    expect(host.uiRecord.statuses.get("pi-sentinel")).toMatch(/^\[error\]LOCKED \[config\.json corrupted\]/);

    // 2. 用户手动二次确认切入 full-access 后，状态栏不再误显 LOCKED
    host.setConfirmHandler(() => true);
    await host.runCommand("permissions", "full-access");
    expect(host.uiRecord.statuses.get("pi-sentinel")).toMatch(/^\[error\]WARN \[config\.json corrupted\] · full-access/);

    // 3. 修复 config.json 后执行 reload -> 自动重载配置、恢复 workspace-write 并解除锁定
    await writeFile(configPath, JSON.stringify({ schemaVersion: 1 }), "utf-8");
    await host.emitSessionStart("reload");
    expect(host.uiRecord.statuses.get("pi-sentinel")).toMatch(/^sentinel:workspace-write/);
    await host.executeTool("write", { path: "unlocked-after-reload.ts", content: "ok\n" });

    // 4. /workspace add 通过符号链接/目录联接指向外部目录时，须展示真实路径经用户确认后才加入
    const linkInWs = join(env.workspaceDir, "ext-link");
    await symlink(env.outsideDir, linkInWs, process.platform === "win32" ? "junction" : "dir");

    host.setConfirmHandler(() => false);
    await host.runCommand("workspace", `add "${linkInWs}"`);
    expect(host.uiRecord.statuses.get("pi-sentinel")).not.toMatch(/\bws:/);

    host.setConfirmHandler(() => true);
    await host.runCommand("workspace", `add "${linkInWs}"`);
    expect(host.uiRecord.statuses.get("pi-sentinel")).toMatch(/ws:2/);
  });
});
