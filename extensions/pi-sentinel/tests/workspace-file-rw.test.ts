import { access, mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { NodeFileSystemPort } from "../src/core/node-fs-port.ts";
import type { FileSystemPort } from "../src/core/types.ts";
import { createPiSentinelExtension } from "../src/index.ts";
import { FakeExtensionHost, type TestTempEnvironment } from "./helpers/fake-extension-host.ts";
import { createTestEnvTracker } from "./helpers/test-utils.ts";

describe("Pi Sentinel v1 — Workspace 文件读写与基础保护", () => {
  const tracker = createTestEnvTracker();

  afterEach(() => tracker.cleanupAll());

  async function setupHost(options?: {
    initialActiveTools?: string[];
    omitStartupCwd?: boolean;
    useRootAsWorkspace?: boolean;
    useEnvSentinelHome?: boolean;
    sentinelHomeDirOverride?: (env: TestTempEnvironment) => string;
    fsPort?: FileSystemPort;
  }) {
    const env = await tracker.createEnv();
    const effectiveWorkspace = options?.useRootAsWorkspace ? env.rootDir : env.workspaceDir;
    const sentinelHomeDir = options?.useEnvSentinelHome
      ? undefined
      : options?.sentinelHomeDirOverride
        ? options.sentinelHomeDirOverride(env)
        : env.sentinelHomeDir;

    const host = await tracker.loadHost(env, {
      host: {
        cwd: effectiveWorkspace,
        ...(options?.initialActiveTools ? { initialActiveTools: options.initialActiveTools } : {}),
      },
      sentinel: {
        ...(sentinelHomeDir !== undefined ? { sentinelHomeDir } : {}),
        ...(options?.fsPort ? { fsPort: options.fsPort } : {}),
      },
      ...(options?.omitStartupCwd ? { omitStartupCwd: true } : {}),
      ...(options?.useEnvSentinelHome ? { omitSentinelHomeDir: true } : {}),
    });

    return { env, host };
  }

  it("在默认 workspace-write 模式下允许直接 write 与 edit 工作区内普通文件、无需审批且真实落盘，并保留原活跃工具集", async () => {
    const { env, host } = await setupHost({ initialActiveTools: ["read", "write", "edit"] });

    expect(host.getActiveTools()).toEqual(["read", "write", "edit"]);

    await host.executeTool("write", {
      path: "src/main.ts",
      content: "export const value = 1;\n",
    });

    const targetPath = join(env.workspaceDir, "src", "main.ts");
    expect(await readFile(targetPath, "utf-8")).toBe("export const value = 1;\n");

    await host.executeTool("edit", {
      path: "src/main.ts",
      edits: [{ oldText: "value = 1", newText: "value = 2" }],
    });

    expect(await readFile(targetPath, "utf-8")).toBe("export const value = 2;\n");
    expect(host.uiRecord.blockingDialogsCalled).toEqual([]);
  });

  it("覆写内置工具时不意外激活用户未启用的工具", async () => {
    const { host } = await setupHost({ initialActiveTools: ["read"] });

    expect(host.getActiveTools()).toEqual(["read"]);
    expect(host.getRegisteredTool("read")).toBeDefined();
    expect(host.getRegisteredTool("write")).toBeDefined();
    expect(host.getRegisteredTool("edit")).toBeDefined();
  });

  it("在默认 workspace-write 模式下允许读取工作区外普通文件，但拒绝写入与编辑且不创建外部父目录", async () => {
    const { env, host } = await setupHost({ omitStartupCwd: true });

    const externalFile = join(env.outsideDir, "shared-types.ts");
    await writeFile(externalFile, "export type ID = string;\n", "utf-8");

    const readResult = await host.executeTool("read", { path: externalFile });
    expect(readResult.content[0]).toMatchObject({
      type: "text",
      text: expect.stringContaining("export type ID = string;"),
    });

    await expect(
      host.executeTool("write", {
        path: externalFile,
        content: "export type ID = number;\n",
      }),
    ).rejects.toThrow(/Permission denied/i);
    expect(await readFile(externalFile, "utf-8")).toBe("export type ID = string;\n");

    const nestedOutsideDir = join(env.outsideDir, "should-not-exist");
    const nestedOutsideFile = join(nestedOutsideDir, "out.ts");
    await expect(
      host.executeTool("write", {
        path: nestedOutsideFile,
        content: "oops\n",
      }),
    ).rejects.toThrow(/Permission denied/i);
    await expect(access(nestedOutsideDir)).rejects.toThrow();

    await expect(
      host.executeTool("edit", {
        path: externalFile,
        edits: [{ oldText: "string", newText: "number" }],
      }),
    ).rejects.toThrow(/Permission denied/i);
    expect(await readFile(externalFile, "utf-8")).toBe("export type ID = string;\n");
  });

  it("Hard-Protected Path（插件自身目录与用户级配置目录）及默认敏感凭据目录一律禁止读取与写入", async () => {
    const { env, host } = await setupHost();

    const pluginFile = join(env.pluginRootDir, "index.ts");
    const configFile = join(env.sentinelHomeDir, "config.json");
    const sshDir = join(env.homeDir, ".ssh");
    const gnupgDir = join(env.homeDir, ".gnupg");
    const awsDir = join(env.homeDir, ".aws");
    const kubeDir = join(env.homeDir, ".kube");

    await Promise.all([
      mkdir(sshDir, { recursive: true }),
      mkdir(gnupgDir, { recursive: true }),
      mkdir(awsDir, { recursive: true }),
      mkdir(kubeDir, { recursive: true }),
    ]);

    const protectedTargets = [
      pluginFile,
      configFile,
      join(sshDir, "id_ed25519"),
      join(gnupgDir, "secring.gpg"),
      join(awsDir, "credentials"),
      join(kubeDir, "config"),
    ];

    for (const target of protectedTargets) {
      await writeFile(target, "SECRET_CONTENT\n", "utf-8");

      await expect(host.executeTool("read", { path: target })).rejects.toThrow(/Permission denied/i);
      await expect(
        host.executeTool("write", { path: target, content: "TAMPERED\n" }),
      ).rejects.toThrow(/Permission denied/i);
      await expect(
        host.executeTool("edit", {
          path: target,
          edits: [{ oldText: "SECRET_CONTENT", newText: "TAMPERED" }],
        }),
      ).rejects.toThrow(/Permission denied/i);

      expect(await readFile(target, "utf-8")).toBe("SECRET_CONTENT\n");
    }
  });

  it("即使工作区根目录包含硬保护目录，写入硬保护目标依然被拒绝且不预先创建其父目录", async () => {
    const { env, host } = await setupHost({
      useRootAsWorkspace: true,
      sentinelHomeDirOverride: (e) => join(e.rootDir, "uncreated-parent", "sentinel-home"),
    });

    const pluginFile = join(env.pluginRootDir, "secret.ts");
    await writeFile(pluginFile, "original\n", "utf-8");

    await expect(host.executeTool("read", { path: pluginFile })).rejects.toThrow(/Hard-Protected Path/i);
    await expect(
      host.executeTool("write", { path: pluginFile, content: "modified\n" }),
    ).rejects.toThrow(/Hard-Protected Path/i);
    expect(await readFile(pluginFile, "utf-8")).toBe("original\n");

    // 即使 audit.jsonl 已自动创建 sentinelHomeDir，本身仍受硬保护且写入不存在子目录时绝不预创建父目录
    const nestedSentinelSubdir = join(env.rootDir, "uncreated-parent", "sentinel-home", "nested-dir");
    await expect(
      host.executeTool("write", { path: join(nestedSentinelSubdir, "config.json"), content: "{}\n" }),
    ).rejects.toThrow(/Hard-Protected Path/i);
    await expect(access(nestedSentinelSubdir)).rejects.toThrow();

    const nestedPluginSubdir = join(env.pluginRootDir, "nested-dir");
    await expect(
      host.executeTool("write", { path: join(nestedPluginSubdir, "secret.ts"), content: "x\n" }),
    ).rejects.toThrow(/Hard-Protected Path/i);
    await expect(access(nestedPluginSubdir)).rejects.toThrow();

    // 当 sentinelHomeDir 本身尚未落盘（例如未启用本地落盘审计日志）时，写入同样被拒绝且绝不创建其父目录
    const env2 = await tracker.createEnv();
    const uncreatedParent2 = join(env2.rootDir, "never-created-parent");
    const uncreatedSentinelHome2 = join(uncreatedParent2, "sentinel-home");
    const host2 = await tracker.loadHost(env2, {
      host: { cwd: env2.rootDir },
      sentinel: {
        sentinelHomeDir: uncreatedSentinelHome2,
        auditLogger: {
          filePath: join(uncreatedSentinelHome2, "audit.jsonl"),
          record: async () => {},
        },
      },
    });
    await expect(
      host2.executeTool("write", {
        path: join(uncreatedSentinelHome2, "config.json"),
        content: "{}\n",
      }),
    ).rejects.toThrow(/Hard-Protected Path/i);
    await expect(access(uncreatedParent2)).rejects.toThrow();
  });

  it("支持通过 PI_SENTINEL_HOME（含 ~ 展开）定位用户级配置目录并自动纳入硬保护", async () => {
    const prevEnv = process.env.PI_SENTINEL_HOME;
    const prevAgentEnv = process.env.PI_CODING_AGENT_DIR;
    process.env.PI_SENTINEL_HOME = "~/.custom-sentinel-home";
    process.env.PI_CODING_AGENT_DIR = "~/.ignored-agent-dir";
    try {
      const { env, host } = await setupHost({ useEnvSentinelHome: true });

      const customSentinelHome = join(env.homeDir, ".custom-sentinel-home");
      await mkdir(customSentinelHome, { recursive: true });
      const approvalsFile = join(customSentinelHome, "approvals.json");
      await writeFile(approvalsFile, "{}\n", "utf-8");

      await expect(host.executeTool("read", { path: approvalsFile })).rejects.toThrow(
        /Hard-Protected Path/i,
      );
      await expect(
        host.executeTool("write", { path: approvalsFile, content: '{"tampered":true}\n' }),
      ).rejects.toThrow(/Hard-Protected Path/i);
    } finally {
      if (prevEnv === undefined) {
        delete process.env.PI_SENTINEL_HOME;
      } else {
        process.env.PI_SENTINEL_HOME = prevEnv;
      }
      if (prevAgentEnv === undefined) {
        delete process.env.PI_CODING_AGENT_DIR;
      } else {
        process.env.PI_CODING_AGENT_DIR = prevAgentEnv;
      }
    }
  });

  it("默认定位到 Pi agent 目录下的 ~/.pi/agent/pi-sentinel，并跟随 PI_CODING_AGENT_DIR", async () => {
    const prevEnv = process.env.PI_SENTINEL_HOME;
    const prevAgentEnv = process.env.PI_CODING_AGENT_DIR;
    delete process.env.PI_SENTINEL_HOME;
    delete process.env.PI_CODING_AGENT_DIR;
    try {
      // 1. 默认位于 <homeDir>/.pi/agent/pi-sentinel
      const { env: envDefault, host: defaultHost } = await setupHost({ useEnvSentinelHome: true });
      const defaultSentinelFile = join(
        envDefault.homeDir,
        ".pi",
        "agent",
        "pi-sentinel",
        "config.json",
      );
      await writeFile(defaultSentinelFile, '{"schemaVersion":1}\n', "utf-8");
      await expect(defaultHost.executeTool("read", { path: defaultSentinelFile })).rejects.toThrow(
        /Hard-Protected Path/i,
      );

      // 2. 设置 PI_CODING_AGENT_DIR 后跟随 <agentDir>/pi-sentinel
      process.env.PI_CODING_AGENT_DIR = "~/.custom-pi-agent";
      const { env: envCustom, host: customHost } = await setupHost({ useEnvSentinelHome: true });
      const customAgentSentinelDir = join(envCustom.homeDir, ".custom-pi-agent", "pi-sentinel");
      await mkdir(customAgentSentinelDir, { recursive: true });
      const customAgentFile = join(customAgentSentinelDir, "approvals.json");
      await writeFile(customAgentFile, "{}\n", "utf-8");

      await expect(customHost.executeTool("read", { path: customAgentFile })).rejects.toThrow(
        /Hard-Protected Path/i,
      );
      await expect(
        customHost.executeTool("write", { path: customAgentFile, content: "{}\n" }),
      ).rejects.toThrow(/Hard-Protected Path/i);
    } finally {
      if (prevEnv === undefined) {
        delete process.env.PI_SENTINEL_HOME;
      } else {
        process.env.PI_SENTINEL_HOME = prevEnv;
      }
      if (prevAgentEnv === undefined) {
        delete process.env.PI_CODING_AGENT_DIR;
      } else {
        process.env.PI_CODING_AGENT_DIR = prevAgentEnv;
      }
    }
  });

  it("工作区内悬空符号链接无法绕过路径解析执行写入", async () => {
    const realFs = new NodeFileSystemPort();
    const danglingLinkName = "dangling-link.ts";
    let danglingLinkFullPath = "";

    const faultFs: FileSystemPort = {
      realpath: (p) => realFs.realpath(p),
      lstat: async (p) => {
        if (danglingLinkFullPath && p.toLowerCase() === danglingLinkFullPath.toLowerCase()) {
          return {
            isSymbolicLink: true,
            isDirectory: false,
            isFile: false,
            isSpecialDevice: false,
            nlink: 1n,
            dev: 1n,
            ino: 1n,
          };
        }
        return realFs.lstat(p);
      },
      access: (p, m) => realFs.access(p, m),
      readFile: (p) => realFs.readFile(p),
      writeFile: (p, c) => realFs.writeFile(p, c),
      readFileSafe: (p, id) => realFs.readFileSafe(p, id),
      writeFileSafe: (p, c, id) => realFs.writeFileSafe(p, c, id),
      mkdir: (d) => realFs.mkdir(d),
      readdirWithTypes: (d) => realFs.readdirWithTypes(d),
    };

    const { env, host } = await setupHost({ fsPort: faultFs });
    danglingLinkFullPath = join(env.workspaceDir, danglingLinkName);

    await expect(
      host.executeTool("write", {
        path: danglingLinkName,
        content: "should-fail\n",
      }),
    ).rejects.toThrow(/dangling symbolic link/i);
  });

  it("Windows 扩展长度 UNC 前缀（含小写 \\\\?\\unc\\）在权限判定中按统一规范路径匹配", async () => {
    const fakeWinFs: FileSystemPort = {
      realpath: async (p) => p.replace(/^\\\\server\\share/i, "\\\\?\\unc\\Server\\Share"),
      lstat: async () => ({
        isSymbolicLink: false,
        isDirectory: false,
        isFile: true,
        isSpecialDevice: false,
        nlink: 1n,
        dev: 1n,
        ino: 1n,
      }),
      access: async () => {},
      readFile: async () => Buffer.from("export const ok = true;\n", "utf-8"),
      writeFile: async () => {},
      readFileSafe: async () => Buffer.from("export const ok = true;\n", "utf-8"),
      writeFileSafe: async () => {},
      mkdir: async () => {},
      readdirWithTypes: async () => [],
    };

    const host = new FakeExtensionHost({ cwd: "\\\\Server\\Share\\workspace" });
    await host.load(
      createPiSentinelExtension({
        startupCwd: "\\\\?\\UNC\\Server\\Share\\workspace",
        homeDir: "C:\\Users\\dev",
        sentinelHomeDir: "\\\\?\\UNC\\Server\\Share\\protected-sentinel",
        pluginRootDir: "C:\\plugins\\pi-sentinel",
        fsPort: fakeWinFs,
        storage: {
          configFilePath: "\\\\Server\\Share\\protected-sentinel\\config.json",
          approvalsFilePath: "\\\\Server\\Share\\protected-sentinel\\approvals.json",
          loadConfig: async () => ({
            status: "absent",
            filePath: "\\\\Server\\Share\\protected-sentinel\\config.json",
          }),
          loadApprovals: async () => ({
            status: "absent",
            filePath: "\\\\Server\\Share\\protected-sentinel\\approvals.json",
            projects: {},
          }),
          saveApprovals: async () => {},
        },
        platform: "win32",
      }),
    );

    // 同一 UNC 硬保护目录，无论请求形态为 \\Server\Share 还是小写 \\?\unc\Server\Share 均被命中拒绝
    await expect(
      host.executeTool("read", {
        path: "\\\\Server\\Share\\protected-sentinel\\config.json",
      }),
    ).rejects.toThrow(/Hard-Protected Path/i);

    await expect(
      host.executeTool("write", {
        path: "\\\\?\\unc\\Server\\Share\\outside\\app.ts",
        content: "nope\n",
      }),
    ).rejects.toThrow(/Permission denied/i);

    // 工作区普通文件（即使 realpath 返回小写 \\?\unc\ 前缀）可正常读取
    const readRes = await host.executeTool("read", {
      path: "\\\\Server\\Share\\workspace\\app.ts",
    });
    expect(readRes.content[0]).toMatchObject({
      type: "text",
      text: expect.stringContaining("export const ok = true;"),
    });
  });

  it("扩展初始化与 session_start 期间不调用任何阻塞式交互弹窗", async () => {
    const { host } = await setupHost();
    expect(host.uiRecord.blockingDialogsCalled).toEqual([]);
  });
});
