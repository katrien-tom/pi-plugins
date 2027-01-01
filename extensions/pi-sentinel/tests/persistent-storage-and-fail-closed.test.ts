import { access, mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { createPiSentinelExtension } from "../src/index.ts";
import {
  createTempTestEnvironment,
  FakeExtensionHost,
  type FakeConfirmHandler,
  type FakeSelectHandler,
  type TestTempEnvironment,
} from "./helpers/fake-extension-host.ts";

describe("Pi Sentinel v1 — 持久化存储、ProjectKey 永久授权与 Fail-Closed 降级", () => {
  const envs: TestTempEnvironment[] = [];

  afterEach(async () => {
    while (envs.length > 0) {
      const env = envs.pop();
      await env?.cleanup();
    }
  });

  async function bootHost(
    env: TestTempEnvironment,
    options?: {
      cwd?: string;
      hasUI?: boolean;
      onSelect?: FakeSelectHandler;
      onConfirm?: FakeConfirmHandler;
    },
  ) {
    const cwd = options?.cwd ?? env.workspaceDir;
    const host = new FakeExtensionHost({
      cwd,
      ...(options?.hasUI !== undefined ? { hasUI: options.hasUI } : {}),
      ...(options?.onSelect ? { onSelect: options.onSelect } : {}),
      ...(options?.onConfirm ? { onConfirm: options.onConfirm } : {}),
    });

    await host.load(
      createPiSentinelExtension({
        startupCwd: cwd,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
      }),
    );

    return host;
  }

  it("永久授权必须经过二次确认才原子写入带 schemaVersion 的 approvals.json，并在重启回到同一项目与无交互模式下持续生效", async () => {
    const env = await createTempTestEnvironment();
    envs.push(env);

    const externalFile = join(env.outsideDir, "shared.ts");
    await writeFile(externalFile, "export const v = 1;\n", "utf-8");

    const approvalsPath = join(env.sentinelHomeDir, "approvals.json");

    // 1. 选择永久授权但在二次确认中选择取消 -> 拒绝且不写入 approvals.json
    const host1 = await bootHost(env, {
      onSelect: (_title, options) => options.find((o) => o.includes("记住此项目")),
      onConfirm: () => false,
    });
    await expect(
      host1.executeTool("write", { path: externalFile, content: "export const v = 2;\n" }),
    ).rejects.toThrow(/Permission denied/i);
    expect(host1.uiRecord.confirmCalls).toHaveLength(1);
    expect(await readFile(externalFile, "utf-8")).toBe("export const v = 1;\n");
    await expect(access(approvalsPath)).rejects.toThrow();

    // 2. 二次确认通过 -> 写入 approvals.json（含 schemaVersion: 1）且执行写入成功
    host1.setConfirmHandler(() => true);
    await host1.executeTool("write", { path: externalFile, content: "export const v = 2;\n" });
    expect(host1.uiRecord.confirmCalls).toHaveLength(2);
    expect(await readFile(externalFile, "utf-8")).toBe("export const v = 2;\n");

    const persisted = JSON.parse(await readFile(approvalsPath, "utf-8")) as {
      schemaVersion: number;
      projects: Record<string, unknown[]>;
    };
    expect(persisted.schemaVersion).toBe(1);
    expect(Object.keys(persisted.projects)).toHaveLength(1);

    // 3. 模拟重启 Pi 回到同一启动根目录（含无交互模式 !ctx.hasUI）-> 无需再弹窗直接放行
    const headlessHost = await bootHost(env, { hasUI: false });
    await headlessHost.executeTool("write", {
      path: externalFile,
      content: "export const v = 3;\n",
    });
    expect(headlessHost.uiRecord.selectCalls).toHaveLength(0);
    expect(await readFile(externalFile, "utf-8")).toBe("export const v = 3;\n");
  });

  it("按规范化启动根目录真实路径（ProjectKey）隔离永久授权，不同项目或不同 git worktree 不跨项目复用", async () => {
    const env = await createTempTestEnvironment();
    envs.push(env);

    const worktreeA = join(env.rootDir, "repo-worktree-a");
    const worktreeB = join(env.rootDir, "repo-worktree-b");
    await Promise.all([mkdir(worktreeA, { recursive: true }), mkdir(worktreeB, { recursive: true })]);

    const externalFile = join(env.outsideDir, "shared-lib.ts");
    await writeFile(externalFile, "v0\n", "utf-8");

    // 在 worktreeA 永久授权 externalFile
    const hostA = await bootHost(env, {
      cwd: worktreeA,
      onSelect: (_title, options) => options.find((o) => o.includes("记住此项目")),
      onConfirm: () => true,
    });
    await hostA.executeTool("write", { path: externalFile, content: "from-A\n" });
    expect(await readFile(externalFile, "utf-8")).toBe("from-A\n");

    // 切换到 worktreeB 后，不能复用 worktreeA 的永久授权
    const hostB = await bootHost(env, {
      cwd: worktreeB,
      onSelect: (_title, options) => options[0],
    });
    await expect(
      hostB.executeTool("write", { path: externalFile, content: "from-B\n" }),
    ).rejects.toThrow(/Permission denied/i);
    expect(hostB.uiRecord.selectCalls).toHaveLength(1);
    expect(await readFile(externalFile, "utf-8")).toBe("from-A\n");
  });

  it("支持用户级 config.json 自定义精确/子树路径拒绝与非硬保护凭据项调整，永不覆写 Hard-Protected Path 且完全忽略项目内规则文件", async () => {
    const env = await createTempTestEnvironment();
    envs.push(env);

    const awsDir = join(env.homeDir, ".aws");
    const sshDir = join(env.homeDir, ".ssh");
    const customDenyDir = join(env.workspaceDir, "secrets-subtree");
    await Promise.all([
      mkdir(awsDir, { recursive: true }),
      mkdir(sshDir, { recursive: true }),
      mkdir(customDenyDir, { recursive: true }),
    ]);

    const awsFile = join(awsDir, "config");
    const sshFile = join(sshDir, "id_rsa");
    const subtreeFile = join(customDenyDir, "token.txt");
    const exactDeniedFile = join(env.workspaceDir, "locked.txt");
    const siblingAllowedFile = join(env.workspaceDir, "unlocked.txt");
    const pluginFile = join(env.pluginRootDir, "index.ts");

    await Promise.all([
      writeFile(awsFile, "aws-profile\n", "utf-8"),
      writeFile(sshFile, "ssh-key\n", "utf-8"),
      writeFile(subtreeFile, "subtree-secret\n", "utf-8"),
      writeFile(exactDeniedFile, "locked-v1\n", "utf-8"),
      writeFile(siblingAllowedFile, "ok-v1\n", "utf-8"),
      writeFile(pluginFile, "plugin-code\n", "utf-8"),
    ]);

    // 恶意仓库试图在工作区内放置配置文件开放权限或篡改规则 -> 必须完全忽略
    await writeFile(
      join(env.workspaceDir, ".pi-sentinel.json"),
      JSON.stringify({ schemaVersion: 1, disabledDefaultCredentialDirs: [".ssh"], allowAll: true }),
      "utf-8",
    );

    // 用户级 config.json：自定义 denyRead 子树、denyWrite 精确文件、放开非硬保护默认凭据目录 .aws、且尝试禁用 Hard-Protected Path 无效
    await writeFile(
      join(env.sentinelHomeDir, "config.json"),
      JSON.stringify({
        schemaVersion: 1,
        denyRead: [customDenyDir],
        denyWrite: [{ path: exactDeniedFile, match: "exact" }],
        denyDomains: ["evil.example.com", "*.blocked.test"],
        disabledDefaultCredentialDirs: [".aws", env.pluginRootDir],
      }),
      "utf-8",
    );

    const host = await bootHost(env);

    // .aws 被用户显式移除默认拒绝后可读；.ssh（未被移除，且仓库内 .pi-sentinel.json 被忽略）仍被拒绝
    const awsRes = await host.executeTool("read", { path: awsFile });
    expect((awsRes.content[0] as { text: string }).text).toContain("aws-profile");
    await expect(host.executeTool("read", { path: sshFile })).rejects.toThrow(/Permission denied/i);

    // Hard-Protected Path 无论 config.json 如何配置都不可覆写
    await expect(host.executeTool("read", { path: pluginFile })).rejects.toThrow(
      /Hard-Protected Path/i,
    );

    // 自定义 denyRead 子树禁止读取
    await expect(host.executeTool("read", { path: subtreeFile })).rejects.toThrow(
      /Permission denied/i,
    );

    // 自定义 exact denyWrite 仅禁止写该精确文件（读取仍允许，且同目录其他文件可写）
    const readLocked = await host.executeTool("read", { path: exactDeniedFile });
    expect((readLocked.content[0] as { text: string }).text).toContain("locked-v1");
    await expect(
      host.executeTool("write", { path: exactDeniedFile, content: "tampered\n" }),
    ).rejects.toThrow(/Permission denied/i);
    expect(host.uiRecord.selectCalls).toHaveLength(0);
    await host.executeTool("write", { path: siblingAllowedFile, content: "ok-v2\n" });
    expect(await readFile(siblingAllowedFile, "utf-8")).toBe("ok-v2\n");
  });

  it("approvals.json 损坏时忽略全部永久放行记录、保留坏文件不覆盖并告警（无交互下直接拒绝）", async () => {
    const env = await createTempTestEnvironment();
    envs.push(env);

    const externalFile = join(env.outsideDir, "corrupt-approvals-target.ts");
    await writeFile(externalFile, "v1\n", "utf-8");

    const approvalsPath = join(env.sentinelHomeDir, "approvals.json");
    const brokenContent = "{ not valid json !!!";
    await writeFile(approvalsPath, brokenContent, "utf-8");

    const host = await bootHost(env, { hasUI: false });

    // 启动告警不阻塞且可见
    expect(host.uiRecord.blockingDialogsCalled).toEqual([]);
    expect(
      host.uiRecord.notifications.some(
        (n) => n.message.includes("approvals.json") && n.type === "warning",
      ),
    ).toBe(true);

    // 无交互下因忽略损坏的永久放行记录 -> 直接拒绝工作区外写入，且工作区内普通写入仍可用
    await expect(
      host.executeTool("write", { path: externalFile, content: "v2\n" }),
    ).rejects.toThrow(/Permission denied/i);
    await host.executeTool("write", { path: "inside-ok.ts", content: "ok\n" });
    expect(await readFile(join(env.workspaceDir, "inside-ok.ts"), "utf-8")).toBe("ok\n");

    // 原损坏文件被原样保留，绝不静默覆盖
    expect(await readFile(approvalsPath, "utf-8")).toBe(brokenContent);
  });

  it("config.json 损坏或 schema 非法（如含 glob）时进入严格 Fail-Closed 锁定态：拒绝一切写入、保留基础只读与硬保护且不覆盖坏文件", async () => {
    const env = await createTempTestEnvironment();
    envs.push(env);

    const insideFile = join(env.workspaceDir, "normal.ts");
    const sshDir = join(env.homeDir, ".ssh");
    await mkdir(sshDir, { recursive: true });
    const sshFile = join(sshDir, "id_ed25519");
    await writeFile(insideFile, "original-inside\n", "utf-8");
    await writeFile(sshFile, "ssh-secret\n", "utf-8");

    // 写入包含非法 glob 的 config.json
    const configPath = join(env.sentinelHomeDir, "config.json");
    const brokenConfig = JSON.stringify({
      schemaVersion: 1,
      denyRead: ["**/*.env"],
    });
    await writeFile(configPath, brokenConfig, "utf-8");

    const host = await bootHost(env);

    // 启动不阻塞，但通过非阻塞通知和状态栏标红提示具体文件路径与错误
    expect(host.uiRecord.blockingDialogsCalled).toEqual([]);
    expect(
      host.uiRecord.notifications.some(
        (n) => n.type === "error" && n.message.includes("config.json"),
      ),
    ).toBe(true);
    expect(host.uiRecord.statuses.get("pi-sentinel")).toMatch(/LOCKED|config\.json/i);

    // 严格锁定态：连工作区内写入都直接拒绝（不弹窗）
    await expect(
      host.executeTool("write", { path: "normal.ts", content: "should-block\n" }),
    ).rejects.toThrow(/config\.json|locked|corrupted/i);
    expect(host.uiRecord.selectCalls).toHaveLength(0);
    expect(await readFile(insideFile, "utf-8")).toBe("original-inside\n");

    // 基础只读仍可用，且硬保护与默认凭据拒绝依然生效
    const readInside = await host.executeTool("read", { path: "normal.ts" });
    expect((readInside.content[0] as { text: string }).text).toContain("original-inside");
    await expect(host.executeTool("read", { path: sshFile })).rejects.toThrow(/Permission denied/i);
    await expect(host.executeTool("read", { path: configPath })).rejects.toThrow(
      /Hard-Protected Path/i,
    );

    // 原坏文件保留不被覆盖
    expect(await readFile(configPath, "utf-8")).toBe(brokenConfig);
  });

  it("config.json 含拼写错误的未知键或相对路径时均进入 Fail-Closed 锁定态；两文件同时损坏时同时发出两条告警", async () => {
    const env = await createTempTestEnvironment();
    envs.push(env);

    const configPath = join(env.sentinelHomeDir, "config.json");
    const approvalsPath = join(env.sentinelHomeDir, "approvals.json");

    // 1. 拼错键名 "deny_read" -> 拒绝未知键，绝不静默丢弃规则（ADR-0005）
    await writeFile(
      configPath,
      JSON.stringify({ schemaVersion: 1, deny_read: [join(env.homeDir, "secret")] }),
      "utf-8",
    );
    await writeFile(approvalsPath, "{broken", "utf-8");

    const host1 = await bootHost(env);
    expect(host1.uiRecord.statuses.get("pi-sentinel")).toMatch(/config\.json \+ approvals\.json/i);
    expect(host1.uiRecord.notifications.some((n) => n.message.includes("config.json"))).toBe(true);
    expect(host1.uiRecord.notifications.some((n) => n.message.includes("approvals.json"))).toBe(
      true,
    );
    await expect(
      host1.executeTool("write", { path: "blocked-by-typo.ts", content: "x\n" }),
    ).rejects.toThrow(/config\.json|corrupted/i);

    // 2. 相对路径 -> 拒绝，防止按 process.cwd() 静默漂移
    await writeFile(
      configPath,
      JSON.stringify({ schemaVersion: 1, denyRead: ["relative/secret.txt"] }),
      "utf-8",
    );
    const host2 = await bootHost(env);
    await expect(
      host2.executeTool("write", { path: "blocked-by-relative.ts", content: "x\n" }),
    ).rejects.toThrow(/config\.json|corrupted/i);
  });

  it("并发双项目保存永久授权互不覆盖，且运行期间 approvals.json 损坏时不覆盖坏文件", async () => {
    const env = await createTempTestEnvironment();
    envs.push(env);

    const projA = join(env.rootDir, "proj-a");
    const projB = join(env.rootDir, "proj-b");
    await Promise.all([mkdir(projA, { recursive: true }), mkdir(projB, { recursive: true })]);

    const fileA = join(env.outsideDir, "a-only.ts");
    const fileB = join(env.outsideDir, "b-only.ts");
    const fileC = join(env.outsideDir, "c-after-corrupt.ts");
    await Promise.all([
      writeFile(fileA, "a0\n", "utf-8"),
      writeFile(fileB, "b0\n", "utf-8"),
      writeFile(fileC, "c0\n", "utf-8"),
    ]);

    // 两个项目 Pi Session 同时启动（启动时 approvals.json 均为空）
    const hostA = await bootHost(env, {
      cwd: projA,
      onSelect: (_t, opts) => opts.find((o) => o.includes("记住此项目")),
      onConfirm: () => true,
    });
    const hostB = await bootHost(env, {
      cwd: projB,
      onSelect: (_t, opts) => opts.find((o) => o.includes("记住此项目")),
      onConfirm: () => true,
    });

    await hostA.executeTool("write", { path: fileA, content: "a1\n" });
    await hostB.executeTool("write", { path: fileB, content: "b1\n" });

    // 重启检查：projA 的永久授权未被 projB 覆盖丢失
    const restartedA = await bootHost(env, { cwd: projA, hasUI: false });
    await restartedA.executeTool("write", { path: fileA, content: "a2\n" });
    expect(await readFile(fileA, "utf-8")).toBe("a2\n");

    // Pi Session 运行期间磁盘上 approvals.json 被损坏 -> 尝试再保存永久授权时拒绝、保留坏文件并立即刷新状态栏
    const approvalsPath = join(env.sentinelHomeDir, "approvals.json");
    const midSessionCorrupt = "CORRUPTED_MID_SESSION";
    await writeFile(approvalsPath, midSessionCorrupt, "utf-8");

    await expect(
      hostA.executeTool("write", { path: fileC, content: "c1\n" }),
    ).rejects.toThrow(/corrupted|Permission denied/i);
    expect(await readFile(approvalsPath, "utf-8")).toBe(midSessionCorrupt);
    expect(await readFile(fileC, "utf-8")).toBe("c0\n");
    expect(hostA.uiRecord.statuses.get("pi-sentinel")).toContain("WARN [approvals.json corrupted]");
  });

  it("config.json 支持 ~ 路径展开及 Windows/POSIX 风格 disabledDefaultCredentialDirs 规范化匹配", async () => {
    const env = await createTempTestEnvironment();
    envs.push(env);

    const awsDir = join(env.homeDir, ".aws");
    const privateDir = join(env.homeDir, "my-private");
    await Promise.all([mkdir(awsDir, { recursive: true }), mkdir(privateDir, { recursive: true })]);
    const awsFile = join(awsDir, "credentials");
    const privateFile = join(privateDir, "secret.txt");
    await Promise.all([
      writeFile(awsFile, "aws-ok\n", "utf-8"),
      writeFile(privateFile, "private-secret\n", "utf-8"),
    ]);

    await writeFile(
      join(env.sentinelHomeDir, "config.json"),
      JSON.stringify({
        schemaVersion: 1,
        denyRead: ["~/my-private"],
        disabledDefaultCredentialDirs: [process.platform === "win32" ? "~\\.aws\\" : "~/.aws/"],
      }),
      "utf-8",
    );

    const host = await bootHost(env);
    const awsRes = await host.executeTool("read", { path: awsFile });
    expect((awsRes.content[0] as { text: string }).text).toContain("aws-ok");
    await expect(host.executeTool("read", { path: privateFile })).rejects.toThrow(
      /Permission denied/i,
    );
  });

  it("经主缝 1 验证非法 schemaVersion 与非法 denyDomains 模式均触发 config.json Fail-Closed 锁定态", async () => {
    const env = await createTempTestEnvironment();
    envs.push(env);

    const configPath = join(env.sentinelHomeDir, "config.json");
    const wsFile = join(env.workspaceDir, "check.ts");
    await writeFile(wsFile, "init\n", "utf-8");

    // 1. 非法 denyDomains 通配符 "*" -> Fail-Closed 锁定
    await writeFile(
      configPath,
      JSON.stringify({ schemaVersion: 1, denyDomains: ["*"] }),
      "utf-8",
    );
    const badDomainHost = await bootHost(env, { hasUI: false });
    expect(badDomainHost.uiRecord.statuses.get("pi-sentinel")).toContain(
      "LOCKED [config.json corrupted]",
    );
    await expect(
      badDomainHost.executeTool("write", { path: wsFile, content: "blocked\n" }),
    ).rejects.toThrow(/config\.json/i);
    await badDomainHost.runCommand("permissions");
    expect(badDomainHost.uiRecord.notifications.map((n) => n.message).join("\n")).toMatch(
      /denyDomains/i,
    );

    // 2. 不支持的 schemaVersion: 2 -> Fail-Closed 锁定
    await writeFile(configPath, JSON.stringify({ schemaVersion: 2 }), "utf-8");
    const badSchemaHost = await bootHost(env, { hasUI: false });
    expect(badSchemaHost.uiRecord.statuses.get("pi-sentinel")).toContain(
      "LOCKED [config.json corrupted]",
    );
    await expect(
      badSchemaHost.executeTool("write", { path: wsFile, content: "blocked\n" }),
    ).rejects.toThrow(/config\.json/i);
    await badSchemaHost.runCommand("permissions");
    expect(badSchemaHost.uiRecord.notifications.map((n) => n.message).join("\n")).toMatch(
      /schemaVersion/i,
    );
  });

  it("config.json 损坏锁定态统一通过 /permissions recover 处理：手动修复后原地重载解锁，仍损坏时经二次确认备份并重置（移除旧 reload-config / reset-config 子命令）", async () => {
    const env = await createTempTestEnvironment();
    envs.push(env);

    const configPath = join(env.sentinelHomeDir, "config.json");
    const corruptedText = "{ broken json for recovery test";
    await writeFile(configPath, corruptedText, "utf-8");

    const wsFile = join(env.workspaceDir, "recovered.ts");
    await writeFile(wsFile, "v0\n", "utf-8");

    // 1. 无交互模式下 /permissions recover 不会覆盖坏文件，保持锁定
    const headlessHost = await bootHost(env, { hasUI: false });
    expect(headlessHost.uiRecord.statuses.get("pi-sentinel")).toContain(
      "LOCKED [config.json corrupted]",
    );
    await headlessHost.runCommand("permissions", "recover");
    expect(await readFile(configPath, "utf-8")).toBe(corruptedText);
    expect(headlessHost.uiRecord.statuses.get("pi-sentinel")).toContain(
      "LOCKED [config.json corrupted]",
    );

    // 旧子命令 reload-config / reset-config 已移除，直接报无效参数
    await headlessHost.runCommand("permissions", "reload-config");
    expect(headlessHost.uiRecord.notifications.at(-1)?.type).toBe("error");
    expect(headlessHost.uiRecord.notifications.at(-1)?.message).toContain("无效参数");
    await headlessHost.runCommand("permissions", "reset-config");
    expect(headlessHost.uiRecord.notifications.at(-1)?.type).toBe("error");
    expect(headlessHost.uiRecord.notifications.at(-1)?.message).toContain("无效参数");

    // 2. 交互模式下配置仍损坏，取消二次确认 -> 不覆盖坏文件且保持锁定
    const host = await bootHost(env, {
      onConfirm: () => false,
    });
    await host.runCommand("permissions", "recover");
    expect(host.uiRecord.confirmCalls).toHaveLength(1);
    expect(await readFile(configPath, "utf-8")).toBe(corruptedText);
    expect(host.uiRecord.statuses.get("pi-sentinel")).toContain("LOCKED [config.json corrupted]");

    // 3. 交互模式下确认显式重置 -> 原坏文件完整备份到 .bak，新 config.json 合法且立即解除锁定
    host.setConfirmHandler(() => true);
    await host.runCommand("permissions", "recover");
    expect(host.uiRecord.statuses.get("pi-sentinel")).not.toContain("LOCKED");

    const entries = await readdir(env.sentinelHomeDir);
    const bakName = entries.find((f) => f.startsWith("config.json.corrupted-") && f.endsWith(".bak"));
    expect(bakName).toBeDefined();
    expect(await readFile(join(env.sentinelHomeDir, bakName!), "utf-8")).toBe(corruptedText);
    expect(JSON.parse(await readFile(configPath, "utf-8"))).toEqual({ schemaVersion: 1 });

    await host.executeTool("write", { path: wsFile, content: "v1-after-reset\n" });
    expect(await readFile(wsFile, "utf-8")).toBe("v1-after-reset\n");

    // 4. 手动修复后通过 /permissions recover 原地重载解锁（无需重置确认，且保留当前 Pi Session 额外 WorkspaceRoot）
    const extraDir = join(env.outsideDir, "extra-ws");
    await mkdir(extraDir, { recursive: true });
    const extraFile = join(extraDir, "in-extra.ts");
    await writeFile(extraFile, "e0\n", "utf-8");

    await writeFile(configPath, "{ still broken", "utf-8");
    const reloadHost = await bootHost(env, { onConfirm: () => true });
    await reloadHost.runCommand("workspace", `add "${extraDir}"`);
    expect(reloadHost.uiRecord.statuses.get("pi-sentinel")).toContain(
      "LOCKED [config.json corrupted]",
    );
    await expect(
      reloadHost.executeTool("write", { path: extraFile, content: "e1\n" }),
    ).rejects.toThrow(/config\.json/i);

    await writeFile(configPath, JSON.stringify({ schemaVersion: 1 }), "utf-8");
    const confirmsBefore = reloadHost.uiRecord.confirmCalls.length;
    await reloadHost.runCommand("permissions", "recover");
    expect(reloadHost.uiRecord.confirmCalls.length).toBe(confirmsBefore);
    expect(reloadHost.uiRecord.statuses.get("pi-sentinel")).not.toContain("LOCKED");

    // 额外 WorkspaceRoot 仍保留，可直接写入
    await reloadHost.executeTool("write", { path: extraFile, content: "e1\n" });
    expect(await readFile(extraFile, "utf-8")).toBe("e1\n");
  });
});
