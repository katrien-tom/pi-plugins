import { access, link, mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { NodeFileSystemPort } from "../src/core/node-fs-port.ts";
import { normalizePiInputPath } from "../src/core/path-utils.ts";
import type { FileSystemPort, PermissionMode } from "../src/core/types.ts";
import { createPiSentinelExtension } from "../src/index.ts";
import { FakeExtensionHost } from "./helpers/fake-extension-host.ts";
import { createTestEnvTracker } from "./helpers/test-utils.ts";

describe("Pi Sentinel v1 — 路径安全校验、链接/硬链接与安全目录搜索", () => {
  const tracker = createTestEnvTracker();

  afterEach(() => tracker.cleanupAll());

  async function setupHost(options?: {
    initialActiveTools?: string[];
    initialMode?: PermissionMode;
    fsPort?: FileSystemPort;
    platform?: NodeJS.Platform;
  }) {
    const env = await tracker.createEnv();
    const host = await tracker.loadHost(env, {
      host: {
        ...(options?.initialActiveTools ? { initialActiveTools: options.initialActiveTools } : {}),
      },
      sentinel: {
        ...(options?.initialMode ? { initialMode: options.initialMode } : {}),
        ...(options?.fsPort ? { fsPort: options.fsPort } : {}),
        ...(options?.platform ? { platform: options.platform } : {}),
      },
    });
    return { env, host };
  }

  it("拒绝写入相似前缀兄弟目录与 .. 路径穿越目标", async () => {
    const { env, host } = await setupHost();

    // 相似前缀兄弟目录：<root>/workspace-backup（与 <root>/workspace 前缀相似）
    const siblingDir = `${env.workspaceDir}-backup`;
    await mkdir(siblingDir, { recursive: true });
    const siblingFile = join(siblingDir, "app.ts");
    await writeFile(siblingFile, "original-sibling\n", "utf-8");

    await expect(
      host.executeTool("write", { path: siblingFile, content: "tampered\n" }),
    ).rejects.toThrow(/Permission denied/i);
    expect(await readFile(siblingFile, "utf-8")).toBe("original-sibling\n");

    // 相对路径 .. 穿越到工作区外
    const outsideFile = join(env.outsideDir, "escaped.ts");
    await writeFile(outsideFile, "original-outside\n", "utf-8");

    await expect(
      host.executeTool("write", { path: "../outside/escaped.ts", content: "tampered\n" }),
    ).rejects.toThrow(/Permission denied/i);
    await expect(
      host.executeTool("write", { path: "sub/../../outside/new-escaped.ts", content: "tampered\n" }),
    ).rejects.toThrow(/Permission denied/i);

    expect(await readFile(outsideFile, "utf-8")).toBe("original-outside\n");
    await expect(access(join(env.outsideDir, "new-escaped.ts"))).rejects.toThrow();
  });

  it("工作区内目录联接/符号链接指向工作区外时，按真实目标拒绝写入已有文件及新建文件", async () => {
    const { env, host } = await setupHost();

    const outsideExisting = join(env.outsideDir, "target.ts");
    await writeFile(outsideExisting, "outside-original\n", "utf-8");

    const linkDir = join(env.workspaceDir, "linked-outside");
    await symlink(env.outsideDir, linkDir, process.platform === "win32" ? "junction" : "dir");

    // 通过工作区内链接读取外部普通文件允许
    const readRes = await host.executeTool("read", { path: "linked-outside/target.ts" });
    expect(readRes.content[0]).toMatchObject({
      type: "text",
      text: expect.stringContaining("outside-original"),
    });

    // 通过工作区内链接写入或编辑外部已有文件被拒绝
    await expect(
      host.executeTool("write", { path: "linked-outside/target.ts", content: "hacked\n" }),
    ).rejects.toThrow(/Permission denied/i);
    await expect(
      host.executeTool("edit", {
        path: "linked-outside/target.ts",
        edits: [{ oldText: "outside-original", newText: "hacked" }],
      }),
    ).rejects.toThrow(/Permission denied/i);
    expect(await readFile(outsideExisting, "utf-8")).toBe("outside-original\n");

    // 通过工作区内链接在外部目录下新建文件同样被拒绝（解析最近存在父目录真实路径）
    await expect(
      host.executeTool("write", { path: "linked-outside/nested/new-file.ts", content: "hacked\n" }),
    ).rejects.toThrow(/Permission denied/i);
    await expect(access(join(env.outsideDir, "nested"))).rejects.toThrow();
  });

  it("工作区内链接指向敏感凭据目录时，连读取也被按真实目标拒绝", async () => {
    const { env, host } = await setupHost();

    const sshDir = join(env.homeDir, ".ssh");
    await mkdir(sshDir, { recursive: true });
    const keyFile = join(sshDir, "id_rsa");
    await writeFile(keyFile, "PRIVATE-KEY\n", "utf-8");

    const linkToSsh = join(env.workspaceDir, "innocent-link");
    await symlink(sshDir, linkToSsh, process.platform === "win32" ? "junction" : "dir");

    await expect(host.executeTool("read", { path: "innocent-link/id_rsa" })).rejects.toThrow(
      /Permission denied/i,
    );
  });

  it("拒绝危险设备路径（Windows 保留设备名、设备命名空间、ADS 及 POSIX 设备路径）", async () => {
    const { host } = await setupHost();

    // Windows 保留设备名、设备命名空间（含混合斜杠与正斜杠）与 ADS 在 win32 下拒绝
    if (process.platform === "win32") {
      for (const badPath of [
        "CON",
        "NUL",
        "aux.txt",
        "sub/COM1.ts",
        "file.txt:ads",
        "\\\\.\\NUL",
        "\\\\./PhysicalDrive0",
        "//?/GLOBALROOT/Device/HarddiskVolume1",
      ]) {
        await expect(
          host.executeTool("write", { path: badPath, content: "x\n" }),
          `expected ${badPath} to be denied`,
        ).rejects.toThrow(/Permission denied/i);
      }
    }

    // 跨平台模拟 POSIX /dev/ 与 /proc/kcore 设备路径拒绝
    const fakePosixFs: FileSystemPort = {
      realpath: async (p) => p,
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
      readFile: async () => Buffer.from("", "utf-8"),
      writeFile: async () => {},
      mkdir: async () => {},
      readFileSafe: async () => Buffer.from("", "utf-8"),
      writeFileSafe: async () => {},
      readdirWithTypes: async () => [],
    };
    const posixHost = new FakeExtensionHost({ cwd: "/workspace" });
    await posixHost.load(
      createPiSentinelExtension({
        startupCwd: "/workspace",
        homeDir: "/home/dev",
        sentinelHomeDir: "/home/dev/.pi/agent/pi-sentinel",
        pluginRootDir: "/opt/pi-sentinel",
        fsPort: fakePosixFs,
        platform: "linux",
      }),
    );

    await expect(
      posixHost.executeTool("write", { path: "/dev/null", content: "x\n" }),
    ).rejects.toThrow(/Permission denied/i);
    await expect(posixHost.executeTool("read", { path: "/proc/kcore" })).rejects.toThrow(
      /Permission denied/i,
    );
  });

  it("拒绝写入存在多个硬链接（nlink > 1）的工作区内文件，且原文件内容不变", async () => {
    const { env, host } = await setupHost();

    const outsideOriginal = join(env.outsideDir, "shared-hardlink.txt");
    const insideHardlink = join(env.workspaceDir, "hardlinked.txt");
    await writeFile(outsideOriginal, "hardlink-secret\n", "utf-8");
    await link(outsideOriginal, insideHardlink);

    // 读取普通多硬链接文件仍允许，但写入与编辑必须被拒绝
    const readRes = await host.executeTool("read", { path: "hardlinked.txt" });
    expect(readRes.content[0]).toMatchObject({
      type: "text",
      text: expect.stringContaining("hardlink-secret"),
    });

    await expect(
      host.executeTool("write", { path: "hardlinked.txt", content: "overwritten\n" }),
    ).rejects.toThrow(/hard ?link|nlink|Permission denied/i);
    await expect(
      host.executeTool("edit", {
        path: "hardlinked.txt",
        edits: [{ oldText: "hardlink-secret", newText: "overwritten" }],
      }),
    ).rejects.toThrow(/hard ?link|nlink|Permission denied/i);

    expect(await readFile(outsideOriginal, "utf-8")).toBe("hardlink-secret\n");
    expect(await readFile(insideHardlink, "utf-8")).toBe("hardlink-secret\n");
  });

  it("通过 FileSystemPort 故障注入覆盖 ELOOP、EACCES 及读/写/编辑句柄身份 (dev, ino) 漂移拒绝分支", async () => {
    const realFs = new NodeFileSystemPort();
    let simulateEloop = false;
    let simulateEacces = false;
    let simulateReadIdentityDrift = false;
    let simulateWriteIdentityDrift = false;
    let swapOnEditRead = false;
    let editTarget = "";

    const faultFs: FileSystemPort = {
      realpath: (p) => realFs.realpath(p),
      lstat: (p) => realFs.lstat(p),
      access: async (p, m) => {
        if (simulateEacces) {
          throw Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" });
        }
        return realFs.access(p, m);
      },
      readFile: (p) => realFs.readFile(p),
      writeFile: (p, c) => realFs.writeFile(p, c),
      mkdir: (d) => realFs.mkdir(d),
      readdirWithTypes: (d) => realFs.readdirWithTypes(d),
      readFileSafe: async (p, expected) => {
        if (simulateEloop) {
          throw Object.assign(new Error("ELOOP: too many levels of symbolic links"), {
            code: "ELOOP",
          });
        }
        if (simulateReadIdentityDrift && expected) {
          return realFs.readFileSafe(p, {
            dev: expected.dev,
            ino: expected.ino + 777777n,
          });
        }
        const buf = await realFs.readFileSafe(p, expected);
        if (swapOnEditRead && editTarget && p.toLowerCase() === editTarget.toLowerCase()) {
          swapOnEditRead = false;
          // 在 edit 读完与写回之间替换底层文件（生成新的 ino）
          const replacement = `${editTarget}.replacement`;
          await writeFile(replacement, "original-guarded\n", "utf-8");
          const { rename } = await import("node:fs/promises");
          await rename(replacement, editTarget);
        }
        return buf;
      },
      writeFileSafe: async (p, content, expected) => {
        if (simulateWriteIdentityDrift && expected) {
          return realFs.writeFileSafe(p, content, {
            dev: expected.dev,
            ino: expected.ino + 999999n,
          });
        }
        return realFs.writeFileSafe(p, content, expected);
      },
    };

    const { env, host } = await setupHost({ fsPort: faultFs });
    const target = join(env.workspaceDir, "guarded.ts");
    editTarget = target;
    await writeFile(target, "original-guarded\n", "utf-8");

    simulateEloop = true;
    await expect(host.executeTool("read", { path: "guarded.ts" })).rejects.toThrow(/ELOOP/i);
    simulateEloop = false;

    simulateEacces = true;
    await expect(host.executeTool("read", { path: "guarded.ts" })).rejects.toThrow(/EACCES/i);
    simulateEacces = false;

    simulateReadIdentityDrift = true;
    await expect(host.executeTool("read", { path: "guarded.ts" })).rejects.toThrow(
      /identity|mismatch/i,
    );
    simulateReadIdentityDrift = false;

    simulateWriteIdentityDrift = true;
    await expect(
      host.executeTool("write", { path: "guarded.ts", content: "drifted\n" }),
    ).rejects.toThrow(/identity|changed|mismatch/i);
    simulateWriteIdentityDrift = false;
    expect(await readFile(target, "utf-8")).toBe("original-guarded\n");

    // edit 读与写之间发生文件替换（新 inode）必须被拒绝且不覆写替换后的文件
    swapOnEditRead = true;
    await expect(
      host.executeTool("edit", {
        path: "guarded.ts",
        edits: [{ oldText: "original-guarded", newText: "mutated" }],
      }),
    ).rejects.toThrow(/identity|mismatch/i);
    expect(await readFile(target, "utf-8")).toBe("original-guarded\n");
  });

  it("接管 ls / find / grep 时保留 Pi Session 原有活跃工具集", async () => {
    const { host } = await setupHost({ initialActiveTools: ["read", "write", "edit"] });

    expect(host.getActiveTools()).toEqual(["read", "write", "edit"]);
    expect(host.getRegisteredTool("ls")).toBeDefined();
    expect(host.getRegisteredTool("find")).toBeDefined();
    expect(host.getRegisteredTool("grep")).toBeDefined();
  });

  it("受限模式下 ls 正常列出目录，静默跳过被禁子目录及指向禁区的链接，直接列出禁区则拒绝", async () => {
    const { env, host } = await setupHost({ initialActiveTools: ["ls"] });

    const srcDir = join(env.workspaceDir, "src");
    const sshDir = join(env.homeDir, ".ssh");
    await Promise.all([
      mkdir(srcDir, { recursive: true }),
      mkdir(sshDir, { recursive: true }),
    ]);
    await writeFile(join(env.workspaceDir, "README.md"), "# hi\n", "utf-8");
    await writeFile(join(srcDir, "index.ts"), "export const a = 1;\n", "utf-8");
    await writeFile(join(sshDir, "id_ed25519"), "SECRET_KEY_MATERIAL\n", "utf-8");
    await writeFile(join(env.homeDir, "notes.txt"), "public note\n", "utf-8");

    // 工作区内指向 ~/.ssh 的目录联接/符号链接
    await symlink(
      sshDir,
      join(env.workspaceDir, "ssh-link"),
      process.platform === "win32" ? "junction" : "dir",
    );

    const wsLs = await host.executeTool("ls", { path: "." });
    const wsText = (wsLs.content[0] as { text: string }).text;
    expect(wsText).toContain("README.md");
    expect(wsText).toContain("src/");
    expect(wsText).not.toContain("ssh-link");

    // 列出 homeDir 时静默跳过 .ssh 与 .pi/agent/pi-sentinel，但保留普通文件 notes.txt
    const homeLs = await host.executeTool("ls", { path: env.homeDir });
    const homeText = (homeLs.content[0] as { text: string }).text;
    expect(homeText).toContain("notes.txt");
    expect(homeText).not.toContain(".ssh");

    // 直接对受禁目录执行 ls 明确拒绝
    await expect(host.executeTool("ls", { path: sshDir })).rejects.toThrow(/Permission denied/i);
    await expect(host.executeTool("ls", { path: env.sentinelHomeDir })).rejects.toThrow(
      /Hard-Protected Path/i,
    );
  });

  it("受限模式下 find 与 grep 不跟随链接进入被禁目录且静默跳过禁区，同时保持标准输出格式", async () => {
    const { env, host } = await setupHost({ initialActiveTools: ["find", "grep"] });

    const srcDir = join(env.workspaceDir, "src");
    const sshDir = join(env.homeDir, ".ssh");
    await Promise.all([
      mkdir(srcDir, { recursive: true }),
      mkdir(sshDir, { recursive: true }),
    ]);

    await writeFile(
      join(srcDir, "app.ts"),
      "line1\nexport const NEEDLE_TOKEN = 'visible';\nline3\n",
      "utf-8",
    );
    await writeFile(
      join(sshDir, "leaked.ts"),
      "export const NEEDLE_TOKEN = 'SECRET_SSH_LEAK';\n",
      "utf-8",
    );
    await writeFile(
      join(env.sentinelHomeDir, "config.ts"),
      "export const NEEDLE_TOKEN = 'SECRET_CONFIG_LEAK';\n",
      "utf-8",
    );
    await writeFile(join(env.homeDir, "visible.ts"), "const NEEDLE_TOKEN = 'home_ok';\n", "utf-8");

    // 工作区内分别创建指向 ~/.ssh 与 sentinelHomeDir 的目录联接/符号链接
    await symlink(
      sshDir,
      join(env.workspaceDir, "link-to-ssh"),
      process.platform === "win32" ? "junction" : "dir",
    );
    await symlink(
      env.sentinelHomeDir,
      join(env.workspaceDir, "link-to-config"),
      process.platform === "win32" ? "junction" : "dir",
    );

    // find 支持反斜杠与字符类 glob（如 src\**\*[jt]s），且不跟随链接泄漏禁区文件
    const findRes = await host.executeTool("find", { pattern: "src\\**\\*.[jt]s", path: "." });
    const findText = (findRes.content[0] as { text: string }).text;
    expect(findText).toContain("src/app.ts");
    expect(findText).not.toContain("leaked.ts");
    expect(findText).not.toContain("config.ts");
    expect(findText).not.toContain("link-to-ssh");

    // find 搜索 homeDir 时静默跳过 .ssh 和 .pi/agent/pi-sentinel
    const homeFindRes = await host.executeTool("find", { pattern: "*.ts", path: env.homeDir });
    const homeFindText = (homeFindRes.content[0] as { text: string }).text;
    expect(homeFindText).toContain("visible.ts");
    expect(homeFindText).not.toContain("leaked.ts");
    expect(homeFindText).not.toContain("config.ts");

    // grep 不跟随链接泄漏禁区内容，支持 context / literal / ignoreCase / glob，且不为末尾换行产生幽灵空行
    const grepRes = await host.executeTool("grep", {
      pattern: "needle_token",
      path: ".",
      glob: "src/**/*.ts",
      ignoreCase: true,
      literal: true,
      context: 2,
    });
    const grepText = (grepRes.content[0] as { text: string }).text;
    expect(grepText).toContain("src/app.ts-1- line1");
    expect(grepText).toContain("src/app.ts:2: export const NEEDLE_TOKEN = 'visible';");
    expect(grepText).toContain("src/app.ts-3- line3");
    expect(grepText).not.toContain("src/app.ts-4-");
    expect(grepText).not.toContain("SECRET_SSH_LEAK");
    expect(grepText).not.toContain("SECRET_CONFIG_LEAK");

    // grep 展开 ~ 路径（例如 ~ 指向 env.homeDir）同样跳过 .ssh 并找到普通文件
    const homeGrepRes = await host.executeTool("grep", { pattern: "NEEDLE_TOKEN", path: "~" });
    const homeGrepText = (homeGrepRes.content[0] as { text: string }).text;
    expect(homeGrepText).toContain("visible.ts:1:");
    expect(homeGrepText).not.toContain("SECRET_SSH_LEAK");
    expect(homeGrepText).not.toContain("SECRET_CONFIG_LEAK");

    // grep 搜索整个工作区（无 glob）同样不跟随链接泄漏
    const grepAllRes = await host.executeTool("grep", { pattern: "NEEDLE_TOKEN", path: "." });
    const grepAllText = (grepAllRes.content[0] as { text: string }).text;
    expect(grepAllText).toContain("src/app.ts:2:");
    expect(grepAllText).not.toContain("SECRET_SSH_LEAK");
    expect(grepAllText).not.toContain("SECRET_CONFIG_LEAK");

    // 直接对受禁目录执行 find / grep 明确拒绝
    await expect(host.executeTool("find", { pattern: "*", path: sshDir })).rejects.toThrow(
      /Permission denied/i,
    );
    await expect(host.executeTool("grep", { pattern: "NEEDLE", path: sshDir })).rejects.toThrow(
      /Permission denied/i,
    );
  });

  it("full-access 模式下 ls / find / grep 透传默认实现，不施加插件目录过滤", async () => {
    const env = await tracker.createEnv();

    await writeFile(
      join(env.sentinelHomeDir, "sentinel-item.txt"),
      "FULL_ACCESS_MARKER\n",
      "utf-8",
    );

    const delegatedCalls: Array<{ tool: string; path: string | undefined }> = [];
    const defaultFindStub = {
      name: "find",
      label: "find",
      description: "stub",
      parameters: {} as any,
      async execute(_id: any, params: { path?: string }) {
        delegatedCalls.push({ tool: "find", path: params.path });
        return {
          content: [{ type: "text" as const, text: "sentinel-item.txt" }],
          details: undefined,
        };
      },
    };
    const defaultGrepStub = {
      name: "grep",
      label: "grep",
      description: "stub",
      parameters: {} as any,
      async execute(_id: any, params: { path?: string }) {
        delegatedCalls.push({ tool: "grep", path: params.path });
        return {
          content: [{ type: "text" as const, text: "sentinel-item.txt:1: FULL_ACCESS_MARKER" }],
          details: undefined,
        };
      },
    };

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      initialActiveTools: ["ls", "find", "grep"],
    });
    await host.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        initialMode: "full-access",
        defaultSearchTools: {
          find: defaultFindStub as any,
          grep: defaultGrepStub as any,
        },
      }),
    );

    // ls 直接使用真实 Pi 默认实现，对 Hard-Protected Path 也不再施加过滤
    const lsRes = await host.executeTool("ls", { path: env.sentinelHomeDir });
    expect((lsRes.content[0] as { text: string }).text).toContain("sentinel-item.txt");

    // find 与 grep 直接透传默认实现（绕过插件路径拒绝与过滤）
    const findRes = await host.executeTool("find", {
      pattern: "*.txt",
      path: env.sentinelHomeDir,
    });
    expect((findRes.content[0] as { text: string }).text).toContain("sentinel-item.txt");

    const grepRes = await host.executeTool("grep", {
      pattern: "FULL_ACCESS_MARKER",
      path: env.sentinelHomeDir,
    });
    expect((grepRes.content[0] as { text: string }).text).toContain("FULL_ACCESS_MARKER");

    expect(delegatedCalls).toEqual([
      { tool: "find", path: env.sentinelHomeDir },
      { tool: "grep", path: env.sentinelHomeDir },
    ]);
  });

  it("所有祖先路径均不存在（如不可达盘符或根目录报 ENOENT）时 Fail-Closed 直接拒绝且不弹窗", async () => {
    const env = await tracker.createEnv();

    const baseFs = new NodeFileSystemPort();
    const missingRoot = process.platform === "win32" ? "Q:\\missing-drive\\dir\\new.txt" : "/nonexistent-root/dir/new.txt";
    const missingPrefix = process.platform === "win32" ? "q:\\" : "/nonexistent-root";

    const wrappedFs: FileSystemPort = {
      realpath: async (p) => {
        const cmp = process.platform === "win32" ? p.toLowerCase() : p;
        if (cmp.startsWith(missingPrefix) || (process.platform !== "win32" && p === "/")) {
          throw Object.assign(new Error(`ENOENT: no such file or directory '${p}'`), {
            code: "ENOENT",
          });
        }
        return baseFs.realpath(p);
      },
      lstat: async (p) => {
        const cmp = process.platform === "win32" ? p.toLowerCase() : p;
        if (cmp.startsWith(missingPrefix) || (process.platform !== "win32" && p === "/")) {
          throw Object.assign(new Error(`ENOENT: no such file or directory '${p}'`), {
            code: "ENOENT",
          });
        }
        return baseFs.lstat(p);
      },
      access: (p, m) => baseFs.access(p, m),
      readFile: (p) => baseFs.readFile(p),
      writeFile: (p, c) => baseFs.writeFile(p, c),
      mkdir: (d) => baseFs.mkdir(d),
      readdirWithTypes: (d) => baseFs.readdirWithTypes(d),
      readFileSafe: (p, expected) => baseFs.readFileSafe(p, expected),
      writeFileSafe: (p, c, expected) => baseFs.writeFileSafe(p, c, expected),
    };

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      onSelect: (_t, opts) => opts[1],
    });
    await host.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        fsPort: wrappedFs,
      }),
    );

    await expect(
      host.executeTool("write", { path: missingRoot, content: "should-fail-closed" }),
    ).rejects.toThrow(/Permission denied|Unable to resolve/i);
    expect(host.uiRecord.selectCalls).toHaveLength(0);
  });

  it("路径规范化与 Pi 1.12.0 对齐 [C-1]：保留前导 @ 路径、支持 Windows MSYS/WSL 路径，且 @types 目录可正常 write/edit/read/grep", async () => {
    // 1. Unit assertions for normalizePiInputPath
    expect(normalizePiInputPath("@types/env.d.ts", "/home/dev", "linux")).toBe("@types/env.d.ts");
    expect(normalizePiInputPath("@scope/pkg/index.ts", "C:\\Users\\dev", "win32")).toBe(
      "@scope/pkg/index.ts",
    );
    expect(normalizePiInputPath("/c/Users/dev/app.ts", "C:\\Users\\dev", "win32")).toBe(
      "C:\\Users\\dev\\app.ts",
    );
    expect(normalizePiInputPath("/mnt/d/work/a.ts", "C:\\Users\\dev", "win32")).toBe(
      "D:\\work\\a.ts",
    );
    expect(normalizePiInputPath("/cygdrive/e/x.ts", "C:\\Users\\dev", "win32")).toBe("E:\\x.ts");

    // 2. End-to-end workspace-write with @types/ and @scope/ paths (no false prompt or target mismatch)
    const { env, host } = await setupHost({ initialActiveTools: ["read", "write", "edit", "grep"] });
    await mkdir(join(env.workspaceDir, "types"), { recursive: true });
    await writeFile(join(env.workspaceDir, "types", "decoy.d.ts"), "DECOY_MARKER\n", "utf-8");

    await host.executeTool("write", {
      path: "@types/env.d.ts",
      content: "declare const AT_TYPES_MARKER: string;\n",
    });
    expect(host.uiRecord.selectCalls).toHaveLength(0);
    expect(await readFile(join(env.workspaceDir, "@types", "env.d.ts"), "utf-8")).toBe(
      "declare const AT_TYPES_MARKER: string;\n",
    );

    await host.executeTool("edit", {
      path: "@types/env.d.ts",
      edits: [{ oldText: "AT_TYPES_MARKER", newText: "AT_TYPES_EDITED" }],
    });
    expect(host.uiRecord.selectCalls).toHaveLength(0);

    const readRes = await host.executeTool("read", { path: "@types/env.d.ts" });
    expect((readRes.content[0] as { text: string }).text).toContain("AT_TYPES_EDITED");

    const grepRes = await host.executeTool("grep", {
      pattern: "AT_TYPES_EDITED",
      path: "@types",
    });
    expect((grepRes.content[0] as { text: string }).text).toContain("AT_TYPES_EDITED");
    expect((grepRes.content[0] as { text: string }).text).not.toContain("DECOY_MARKER");
  });

  it("full-access 模式下 write / edit / read 直接透传默认工具实现 [C-1]，不经过插件路径拦截与安全 I/O 包装", async () => {
    const baseFs = new NodeFileSystemPort();
    let guardInvokedAfterBoot = false;
    let bootComplete = false;
    const trapFs: FileSystemPort = {
      realpath: async (p) => {
        if (bootComplete) guardInvokedAfterBoot = true;
        return baseFs.realpath(p);
      },
      lstat: async (p) => {
        if (bootComplete) guardInvokedAfterBoot = true;
        return baseFs.lstat(p);
      },
      access: (p, m) => baseFs.access(p, m),
      readFile: (p) => baseFs.readFile(p),
      writeFile: (p, c) => baseFs.writeFile(p, c),
      readFileSafe: async () => {
        guardInvokedAfterBoot = true;
        throw new Error("readFileSafe must not be called in full-access mode");
      },
      writeFileSafe: async () => {
        guardInvokedAfterBoot = true;
        throw new Error("writeFileSafe must not be called in full-access mode");
      },
      mkdir: (d) => baseFs.mkdir(d),
      readdirWithTypes: (d) => baseFs.readdirWithTypes(d),
    };

    const { env, host } = await setupHost({
      initialActiveTools: ["write", "edit", "read"],
      initialMode: "full-access",
      fsPort: trapFs,
    });
    bootComplete = true;

    // Even inside Hard-Protected Path (sentinelHomeDir), full-access bypasses plugin guards completely
    const protectedTarget = join(env.sentinelHomeDir, "full-access-write.txt");
    await host.executeTool("write", {
      path: protectedTarget,
      content: "written-in-full-access\n",
    });
    expect(await readFile(protectedTarget, "utf-8")).toBe("written-in-full-access\n");

    await host.executeTool("edit", {
      path: protectedTarget,
      edits: [{ oldText: "written-in-full-access", newText: "edited-in-full-access" }],
    });
    expect(await readFile(protectedTarget, "utf-8")).toBe("edited-in-full-access\n");

    const readRes = await host.executeTool("read", { path: protectedTarget });
    expect((readRes.content[0] as { text: string }).text).toContain("edited-in-full-access");
    expect(guardInvokedAfterBoot).toBe(false);
  });
});
