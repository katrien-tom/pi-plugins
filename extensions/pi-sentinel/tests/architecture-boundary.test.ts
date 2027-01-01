import { access, readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DefaultPackageManager, SettingsManager } from "@earendil-works/pi-coding-agent";
import { describe, expect, it } from "vitest";

const pluginRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = path.resolve(pluginRoot, "..", "..");

async function collectTsFiles(dir: string): Promise<string[]> {
  const entries = await readdir(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await collectTsFiles(fullPath)));
    } else if (entry.isFile() && entry.name.endsWith(".ts")) {
      files.push(fullPath);
    }
  }
  return files;
}

describe("ADR-0001 三层单向解耦与 Pi Package 结构契约", () => {
  it("根 package.json 声明标准 ESM、Node >= 22、Vitest 与 Pi 约定目录自动发现契约", async () => {
    const pkgRaw = await readFile(path.join(repoRoot, "package.json"), "utf-8");
    const pkg = JSON.parse(pkgRaw) as {
      type?: string;
      engines?: { node?: string };
      scripts?: { test?: string };
      dependencies?: Record<string, string>;
      peerDependencies?: Record<string, string>;
    };

    expect(pkg.type).toBe("module");
    expect(pkg.engines?.node).toMatch(/^>=22\./);
    expect(pkg.scripts?.test).toContain("vitest");
    expect(pkg.peerDependencies?.["@earendil-works/pi-coding-agent"]).toBeTruthy();
    expect(pkg.dependencies?.["@earendil-works/pi-coding-agent"]).toBeUndefined();

    const extensionEntry = path.join(pluginRoot, "index.ts");
    await expect(access(extensionEntry)).resolves.toBeUndefined();

    const settingsManager = SettingsManager.inMemory({
      packages: [repoRoot],
    });
    const packageManager = new DefaultPackageManager({
      cwd: repoRoot,
      agentDir: repoRoot,
      settingsManager,
    });
    const resolved = await packageManager.resolve();
    const discoveredPaths = resolved.extensions
      .filter((entry) => entry.enabled)
      .map((entry) => path.resolve(entry.path));
    expect(discoveredPaths).toContain(path.resolve(extensionEntry));
  });

  it("src/core/ 不依赖外部运行时（Pi / SRT）且不反向依赖 src/sandbox/ 或 src/pi/", async () => {
    const coreDir = path.join(pluginRoot, "src", "core");
    const files = await collectTsFiles(coreDir);
    expect(files.length).toBeGreaterThan(0);

    const forbidden = [
      "@earendil-works/pi-coding-agent",
      "@anthropic-ai/sandbox-runtime",
      "/sandbox/",
      "/pi/",
    ];
    for (const file of files) {
      const content = await readFile(file, "utf-8");
      for (const dep of forbidden) {
        expect(
          content,
          `${path.relative(pluginRoot, file)} must not reference ${dep}`,
        ).not.toContain(dep);
      }
    }
  });

  it("src/sandbox/ 不反向依赖 src/pi/ 或 @earendil-works/pi-coding-agent", async () => {
    const sandboxDir = path.join(pluginRoot, "src", "sandbox");
    const files = await collectTsFiles(sandboxDir);
    expect(files.length).toBeGreaterThan(0);

    const forbidden = ["@earendil-works/pi-coding-agent", "/pi/"];
    for (const file of files) {
      const content = await readFile(file, "utf-8");
      for (const dep of forbidden) {
        expect(
          content,
          `${path.relative(pluginRoot, file)} must not reference ${dep}`,
        ).not.toContain(dep);
      }
    }
  });

  it("ADR-0001/ADR-0002 扩展契约：srt-worker 不依赖未公开内部变量 CLAUDE_CODE_TMPDIR，commands 不直接导入 sandbox-manager，工具执行层不直接比较 full-access", async () => {
    const workerContent = await readFile(
      path.join(pluginRoot, "src", "sandbox", "srt-worker.ts"),
      "utf-8",
    );
    expect(workerContent).not.toContain("CLAUDE_CODE_TMPDIR");

    const commandsContent = await readFile(
      path.join(pluginRoot, "src", "pi", "commands.ts"),
      "utf-8",
    );
    expect(commandsContent).not.toContain("sandbox-manager");

    for (const relPath of [
      path.join("src", "pi", "extension.ts"),
      path.join("src", "pi", "file-tools.ts"),
      path.join("src", "pi", "shell-tools.ts"),
      path.join("src", "core", "approval-manager.ts"),
      path.join("src", "core", "guarded-file-io.ts"),
    ]) {
      const content = await readFile(path.join(pluginRoot, relPath), "utf-8");
      expect(content, `${relPath} must delegate mode decisions to PermissionManager`).not.toMatch(
        /getMode\(\)\s*===\s*["']full-access["']/,
      );
    }
  });
});
