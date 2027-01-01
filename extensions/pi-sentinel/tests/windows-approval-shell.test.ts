import { access, mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  classifySafeReadOnlyShellCommand,
  extractCandidatePathsFromArgs,
  tokenizeSimpleShellCommand,
} from "../src/core/safe-shell-command.ts";
import { createPiSentinelExtension } from "../src/pi/extension.ts";
import {
  createTempTestEnvironment,
  FakeExtensionHost,
  type TestTempEnvironment,
} from "./helpers/fake-extension-host.ts";

describe("ADR-0006: Windows Zero-Host/ACL-Pollution Approval-Only Shell Mode", () => {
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

  it("classifySafeReadOnlyShellCommand accepts conservative single read-only commands and rejects compound/mutating/substituting syntax", () => {
    const safeCommands = [
      "pwd",
      "ls",
      "ls -la src",
      "dir src",
      "Get-ChildItem src",
      "cat package.json",
      "head -n 20 README.md",
      "rg foo src",
      "git status",
      "git status --short",
      "git diff",
      "git diff --stat HEAD~1",
      "git log -n 5 --oneline",
      "git show HEAD",
      "git branch --list",
      "git branch --show-current",
      "git tag -l",
      "git remote -v",
      "git -C ./subdir status",
      "node --version",
      "npm -v",
      "echo 'hello world'",
      'echo "hello world"',
      "Write-Output ok",
    ];

    for (const cmd of safeCommands) {
      expect(classifySafeReadOnlyShellCommand(cmd).safe, `expected safe: ${cmd}`).toBe(true);
    }

    const unsafeCommands = [
      "",
      "   ",
      "pwd && rm -rf .",
      "pwd; echo hi",
      "pwd || echo hi",
      "ls | head",
      "echo secret > out.txt",
      "cat < in.txt",
      "echo $(whoami)",
      "echo `whoami`",
      "echo $HOME",
      'echo "$HOME"',
      "echo ${USER}",
      "pwd\nwhoami",
      'echo "unclosed',
      "git -c core.pager=sh status",
      "git -ccore.pager=sh status",
      "git --exec-path=/tmp status",
      "git diff --output=out.patch",
      "git branch -D main",
      "git branch new-branch",
      "git tag v1.0.0",
      "git checkout main",
      "git commit -m test",
      "git remote add origin https://example.com/repo.git",
      "rm -rf dist",
      "curl https://www.baidu.com/",
      'node -e "console.log(1)"',
      "npm install lodash",
      "rg --pre=sh secret src",
      "cat *.ts",
      "Invoke-WebRequest https://example.com",
    ];

    for (const cmd of unsafeCommands) {
      expect(classifySafeReadOnlyShellCommand(cmd).safe, `expected unsafe: ${cmd}`).toBe(false);
    }

    expect(tokenizeSimpleShellCommand('git log --format="%h %s"')).toEqual([
      "git",
      "log",
      "--format=%h %s",
    ]);

    const paths = extractCandidatePathsFromArgs(
      ["-n", "10", "--file=~/.ssh/id_rsa", "bare-file.txt"],
      "/workspace",
      "/home/dev",
      "linux",
      { includeBareArgs: true },
    );
    expect(paths).toContain("/home/dev/.ssh/id_rsa");
    expect(paths).toContain("/workspace/bare-file.txt");
  });

  it("defaults to approval-only on win32 with shell:approval status bar, omits writeRoots from schemas, and keeps /permissions recover clean", async () => {
    const env = await setupEnv();
    const bashSpy = vi.fn(async () => ({
      content: [{ type: "text" as const, text: "local-bash-ok" }],
      details: undefined,
    }));
    const psSpy = vi.fn(async () => ({
      content: [{ type: "text" as const, text: "local-ps-ok" }],
      details: undefined,
    }));

    const host = new FakeExtensionHost({ cwd: env.workspaceDir });
    await host.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        platform: "win32",
        defaultShellTools: {
          bash: {
            name: "bash",
            label: "bash",
            description: "local bash",
            parameters: { type: "object", properties: { command: { type: "string" } }, required: ["command"] } as any,
            execute: bashSpy,
          } as any,
          powershell: {
            name: "powershell",
            label: "powershell",
            description: "local powershell",
            parameters: { type: "object", properties: { command: { type: "string" } }, required: ["command"] } as any,
            execute: psSpy,
          } as any,
        },
      }),
    );

    // Status bar shows clean normal shell:approval without warning/error prefixes
    expect(host.uiRecord.statuses.get("pi-sentinel")).toBe(
      "sentinel:workspace-write · shell:approval",
    );

    // Tool schemas omit writeRoots (and have no sandbox-disable flag) while keeping optional reason
    for (const toolName of ["bash", "powershell"] as const) {
      const props = (host.getRegisteredTool(toolName)?.parameters as any)?.properties ?? {};
      expect(props.writeRoots).toBeUndefined();
      expect(props.dangerouslyDisableSandbox).toBeUndefined();
      expect(props.reason).toBeDefined();
    }

    // /permissions shows approval-only summary and hides SandboxHealth / isolated temp dir
    host.setSelectHandler((_t, opts) => opts[0]);
    await host.runCommand("permissions");
    const summary = host.uiRecord.notifications.at(-1)?.message ?? "";
    expect(summary).toMatch(/approval-only/i);
    expect(summary).not.toMatch(/SandboxHealth/i);
    expect(summary).not.toMatch(/隔离临时目录/);

    // /permissions recover returns clean informational notice
    await host.runCommand("permissions", "recover");
    const recoverNote = host.uiRecord.notifications.at(-1);
    expect(recoverNote?.type).toBe("info");
    expect(recoverNote?.message).toMatch(/approval-only|无需/);
  });

  it("auto-allows safe read-only commands unless they touch protected paths/cwd/symlinks, and respects config overrides", async () => {
    const env = await setupEnv();
    const sshDir = join(env.homeDir, ".ssh");
    await mkdir(sshDir, { recursive: true });
    const sshKey = join(sshDir, "id_rsa");
    await writeFile(sshKey, "SECRET_KEY\n", "utf-8");
    const configPath = join(env.sentinelHomeDir, "config.json");
    await writeFile(configPath, JSON.stringify({ schemaVersion: 1 }), "utf-8");

    // Create a symlink inside workspace pointing to ~/.ssh/id_rsa (or ~/.ssh on win32 junction)
    const sshLinkInWs = join(env.workspaceDir, "ssh-link");
    await symlink(sshDir, sshLinkInWs, process.platform === "win32" ? "junction" : "dir");

    const executed: string[] = [];
    const bashTool = {
      name: "bash",
      label: "bash",
      description: "local bash",
      parameters: { type: "object", properties: { command: { type: "string" } }, required: ["command"] } as any,
      execute: async (_id: string, params: any) => {
        executed.push(String(params.command));
        return { content: [{ type: "text" as const, text: `ran:${params.command}` }], details: undefined };
      },
    } as any;

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      onSelect: (_title, options) => options[0], // Reject anything that prompts
    });

    await host.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        shellProtectionMode: "approval-only",
        defaultShellTools: { bash: bashTool },
      }),
    );

    // 1. Safe read-only commands in workspace auto-allow with zero prompts
    await host.executeTool("bash", { command: "pwd" });
    await host.executeTool("bash", { command: "git status" });
    await host.executeTool("bash", { command: "rg hello src" });
    expect(host.uiRecord.selectCalls).toHaveLength(0);
    expect(executed).toEqual(["pwd", "git status", "rg hello src"]);

    // 2. Safe read-only commands targeting HardProtectedPath, denyRead, symlink into .ssh, recursive home scan, or protected cwd MUST prompt
    const protectedCmds: Array<{ command: string; cwdOverride?: string }> = [
      { command: `cat "${configPath}"` },
      { command: `cat "${join(env.pluginRootDir, "package.json")}"` },
      { command: `cat "${sshKey}"` },
      { command: "cat ssh-link/id_rsa" },
      { command: "ls ssh-link" },
      { command: `rg SECRET "${env.homeDir}"` },
      { command: `git -C "${sshDir}" status` },
      { command: "ls", cwdOverride: sshDir },
      { command: "cat id_rsa", cwdOverride: sshDir },
    ];

    for (const entry of protectedCmds) {
      const beforePrompts = host.uiRecord.selectCalls.length;
      await expect(
        host.executeTool(
          "bash",
          { command: entry.command },
          entry.cwdOverride ? { cwdOverride: entry.cwdOverride } : undefined,
        ),
      ).rejects.toThrow(/rejected|denied/i);
      expect(
        host.uiRecord.selectCalls.length,
        `expected approval prompt for: ${entry.command}`,
      ).toBe(beforePrompts + 1);
    }

    // 3. Config: autoAllowSafeReadOnlyShellCommands=false + extraSafeReadOnlyShellCommands
    await writeFile(
      configPath,
      JSON.stringify({
        schemaVersion: 1,
        autoAllowSafeReadOnlyShellCommands: false,
        extraSafeReadOnlyShellCommands: ["npm run check"],
      }),
      "utf-8",
    );
    await host.runCommand("permissions", "recover");

    // `pwd` now prompts because built-in read-only auto-allow is disabled
    const promptsBeforePwd = host.uiRecord.selectCalls.length;
    await expect(host.executeTool("bash", { command: "pwd" })).rejects.toThrow(/rejected|denied/i);
    expect(host.uiRecord.selectCalls.length).toBe(promptsBeforePwd + 1);

    // Exact match in extraSafeReadOnlyShellCommands auto-allows (with whitespace trim)
    const promptsBeforeExtra = host.uiRecord.selectCalls.length;
    await host.executeTool("bash", { command: "  npm run check  " });
    expect(host.uiRecord.selectCalls.length).toBe(promptsBeforeExtra);

    // Extra argument does NOT match extraSafeReadOnlyShellCommands -> prompts
    await expect(
      host.executeTool("bash", { command: "npm run check -- --fix" }),
    ).rejects.toThrow(/rejected|denied/i);
    expect(host.uiRecord.selectCalls.length).toBe(promptsBeforeExtra + 1);
  });

  it("enforces default-deny, single-use, exact-command session grant, /approvals revocation, mode downgrade, PolicyVersion invalidation, and headless deny", async () => {
    const env = await setupEnv();
    const executed: Array<{ shell: string; command: string }> = [];
    const makeStubTool = (shell: "bash" | "powershell") =>
      ({
        name: shell,
        label: shell,
        description: `local ${shell}`,
        parameters: { type: "object", properties: { command: { type: "string" } }, required: ["command"] } as any,
        execute: async (_id: string, params: any) => {
          executed.push({ shell, command: String(params.command) });
          return { content: [{ type: "text" as const, text: `ok:${shell}:${params.command}` }], details: undefined };
        },
      }) as any;

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      onSelect: (_title, options) => options[0], // Default: 拒绝
    });

    await host.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        shellProtectionMode: "approval-only",
        defaultShellTools: {
          bash: makeStubTool("bash"),
          powershell: makeStubTool("powershell"),
        },
      }),
    );

    // 1. Default deny displays warning, full command, cwd, reference-only reason, 3 options (no permanent)
    await expect(
      host.executeTool("bash", {
        command: "curl -I https://www.baidu.com/",
        reason: "check homepage",
      }),
    ).rejects.toThrow(/rejected|denied/i);
    expect(executed).toHaveLength(0);
    const dialog = host.uiRecord.selectCalls[0]!;
    expect(dialog.options).toHaveLength(3);
    expect(dialog.options[0]).toBe("拒绝");
    expect(dialog.options.some((o) => /永久|记住/.test(o))).toBe(false);
    expect(dialog.title).toContain("curl -I https://www.baidu.com/");
    expect(dialog.title).toContain("check homepage");
    expect(dialog.title).toMatch(/无沙箱隔离/);
    expect(dialog.title).toMatch(/仅供参考/);

    // 2. Single-use runs once and re-prompts on second identical invocation
    let calls = 0;
    host.setSelectHandler((_title, options) => {
      calls += 1;
      return calls === 1 ? options[1] : options[0]; // 1st: once, 2nd: deny
    });
    await host.executeTool("bash", { command: "curl -I https://www.baidu.com/" });
    expect(executed).toHaveLength(1);
    await expect(
      host.executeTool("bash", { command: "curl -I https://www.baidu.com/" }),
    ).rejects.toThrow(/rejected|denied/i);
    expect(executed).toHaveLength(1);

    // 3. Session exact-command grant reuses on exact match only, NOT on different args or other shell, never writes approvals.json
    host.setSelectHandler((_title, options) => options[2]); // session exact command
    await host.executeTool("bash", { command: "npm test" });
    const promptsAfterGrant = host.uiRecord.selectCalls.length;
    await host.executeTool("bash", { command: "npm test" });
    expect(host.uiRecord.selectCalls.length).toBe(promptsAfterGrant);
    expect(executed.filter((e) => e.command === "npm test")).toHaveLength(2);
    await expect(access(join(env.sentinelHomeDir, "approvals.json"))).rejects.toThrow();

    // Different args or powershell with same command string still prompt
    host.setSelectHandler((_title, options) => options[0]);
    await expect(host.executeTool("bash", { command: "npm test -- --watch" })).rejects.toThrow(
      /rejected|denied/i,
    );
    await expect(host.executeTool("powershell", { command: "npm test" })).rejects.toThrow(
      /rejected|denied/i,
    );

    // 4. Revoke exact-command grant via /approvals -> next `npm test` prompts again
    host.setSelectHandler((_title, options) =>
      options.find((opt) => opt.includes("bash: npm test")),
    );
    await host.runCommand("approvals");
    const revokeText = host.uiRecord.notifications.map((n) => n.message).join("\n");
    expect(revokeText).toContain("shell-command");
    expect(revokeText).toContain("bash: npm test");

    host.setSelectHandler((_title, options) => options[0]);
    await expect(host.executeTool("bash", { command: "npm test" })).rejects.toThrow(
      /rejected|denied/i,
    );

    // 5. Downgrading workspace-write -> read-only drops workspace-write session command grant
    host.setSelectHandler((_title, options) => options[2]);
    await host.executeTool("bash", { command: "npm run lint" });
    await host.runCommand("permissions", "read-only");
    host.setSelectHandler((_title, options) => options[0]);
    await expect(host.executeTool("bash", { command: "npm run lint" })).rejects.toThrow(
      /rejected|denied/i,
    );

    // 6. PolicyVersion change while waiting in prompt invalidates approval
    host.setSelectHandler(async (_title, options) => {
      await host.runCommand("permissions", "workspace-write");
      return options[1]; // once
    });
    await expect(host.executeTool("bash", { command: "npm run build" })).rejects.toThrow(
      /PolicyVersion|invalidated/i,
    );

    // 7. Headless mode (!hasUI) blocks non-read-only commands cleanly
    const headlessHost = new FakeExtensionHost({ cwd: env.workspaceDir, hasUI: false });
    await headlessHost.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        shellProtectionMode: "approval-only",
        defaultShellTools: { bash: makeStubTool("bash") },
      }),
    );
    await expect(
      headlessHost.executeTool("bash", { command: "curl https://example.com" }),
    ).rejects.toThrow(/no interactive UI/i);
  });

  it("lets user-typed ! and !! run directly locally, bypasses prompts in full-access, and fail-closes everything on corrupted config.json", async () => {
    const env = await setupEnv();
    const bashSpy = vi.fn(async (_id: string, params: any) => ({
      content: [{ type: "text" as const, text: `bash:${params.command}` }],
      details: undefined,
    }));
    const localUserBashSpy = vi.fn(
      async (cmd: string, _cwd: string, opts: { onData: (d: Buffer) => void }) => {
        opts.onData(Buffer.from(`user:${cmd}\n`));
        return { exitCode: 0 };
      },
    );

    const host = new FakeExtensionHost({
      cwd: env.workspaceDir,
      onSelect: (_t, opts) => opts[0],
      onConfirm: () => true,
      localBashOperations: { exec: localUserBashSpy },
    });

    await host.load(
      createPiSentinelExtension({
        startupCwd: env.workspaceDir,
        homeDir: env.homeDir,
        sentinelHomeDir: env.sentinelHomeDir,
        pluginRootDir: env.pluginRootDir,
        shellProtectionMode: "approval-only",
        defaultShellTools: {
          bash: {
            name: "bash",
            label: "bash",
            description: "local bash",
            parameters: { type: "object", properties: { command: { type: "string" } }, required: ["command"] } as any,
            execute: bashSpy,
          } as any,
        },
      }),
    );

    // 1. User ! and !! run locally without approval dialog
    const bangRes = await host.executeUserBash("curl https://www.baidu.com", {
      excludeFromContext: false,
    });
    expect(bangRes.exitCode).toBe(0);
    expect(bangRes.output).toContain("user:curl https://www.baidu.com");
    const doubleBangRes = await host.executeUserBash("echo local-only", {
      excludeFromContext: true,
    });
    expect(doubleBangRes.exitCode).toBe(0);
    expect(host.bashExecutionHistory[1]?.excludeFromContext).toBe(true);
    expect(host.uiRecord.selectCalls).toHaveLength(0);

    // 2. full-access bypasses shell approval prompts
    await host.runCommand("permissions", "full-access");
    const fullRes = await host.executeTool("bash", { command: "rm -rf temp-artifact" });
    expect(fullRes.content[0].text).toBe("bash:rm -rf temp-artifact");
    expect(host.uiRecord.selectCalls).toHaveLength(0);

    // 3. Corrupted config.json fail-closes model bash (even safe `pwd`) AND user `!` / `!!`
    await writeFile(join(env.sentinelHomeDir, "config.json"), "{ broken-json", "utf-8");
    await host.emitSessionStart("reload");
    expect(host.uiRecord.statuses.get("pi-sentinel")).toMatch(/^\[error\]LOCKED \[config\.json corrupted\]/);

    await expect(host.executeTool("bash", { command: "pwd" })).rejects.toThrow(
      /config\.json|corrupted|locked/i,
    );
    await expect(host.executeUserBash("echo blocked")).rejects.toThrow(
      /config\.json|corrupted|locked/i,
    );
    expect(host.uiRecord.selectCalls).toHaveLength(0);
  });

  it.skipIf(process.platform !== "win32")(
    "real win32 execution runs locally via approval-only without invoking srt-win or modifying ACLs",
    async () => {
      const env = await setupEnv();
      const host = new FakeExtensionHost({
        cwd: env.workspaceDir,
        onSelect: (_t, opts) => opts[1], // 仅允许本次执行
      });

      await host.load(
        createPiSentinelExtension({
          startupCwd: env.workspaceDir,
          homeDir: env.homeDir,
          sentinelHomeDir: env.sentinelHomeDir,
          pluginRootDir: env.pluginRootDir,
        }),
      );

      expect(host.uiRecord.statuses.get("pi-sentinel")).toBe(
        "sentinel:workspace-write · shell:approval",
      );

      // Safe read-only PowerShell command auto-allows with 0 prompts
      const roRes = await host.executeTool("powershell", {
        command: 'Write-Output "ZERO_POLLUTION_RO_OK"',
      });
      expect(roRes.content[0].text).toContain("ZERO_POLLUTION_RO_OK");
      expect(host.uiRecord.selectCalls).toHaveLength(0);

      // Non-read-only command prompts once and runs natively on Windows
      const probeFile = join(env.workspaceDir, "win-approved.txt");
      const rwRes = await host.executeTool("powershell", {
        command: `Set-Content -Path "${probeFile}" -Value "APPROVED_OK"; Get-Content -Path "${probeFile}"`,
      });
      expect(rwRes.content[0].text).toContain("APPROVED_OK");
      expect(host.uiRecord.selectCalls).toHaveLength(1);
    },
    30_000,
  );
});
