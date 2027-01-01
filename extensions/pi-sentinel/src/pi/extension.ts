import { existsSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  CONFIG_DIR_NAME,
  getAgentDir,
  type ExtensionAPI,
  type ExtensionContext,
  type ExtensionFactory,
} from "@earendil-works/pi-coding-agent";
import { ApprovalManager } from "../core/approval-manager.ts";
import {
  AuditRecorder,
  JsonlAuditLogger,
  type AuditLoggerPort,
} from "../core/audit-log.ts";
import { GuardedFileIo } from "../core/guarded-file-io.ts";
import { NodeFileSystemPort } from "../core/node-fs-port.ts";
import { expandHomePath, getPathLib } from "../core/path-utils.ts";
import { PermissionManager } from "../core/permission-manager.ts";
import { SafeSearchService } from "../core/safe-search.ts";
import { NodeSentinelStorage, type SentinelStoragePort } from "../core/storage.ts";
import type {
  ApprovalUiPort,
  FileSystemPort,
  PermissionMode,
  ShellProtectionMode,
} from "../core/types.ts";
import { WorkspaceManager } from "../core/workspace-manager.ts";
import { SandboxManager } from "../sandbox/sandbox-manager.ts";
import type { SandboxRunner } from "../sandbox/types.ts";
import { registerSentinelCommands } from "./commands.ts";
import { registerFileAndSearchTools, type DefaultSearchToolsOverride } from "./file-tools.ts";
import { registerShellTools, type DefaultShellToolsOverride } from "./shell-tools.ts";
import {
  notifyStorageHealthIssues,
  refreshStatusBar,
  type DiscoveredUnmanagedTool,
  type SentinelCommandDependencies,
} from "./status-bar.ts";

export type { DefaultSearchToolsOverride, DefaultShellToolsOverride };

// Built-in Pi shell tools are tracked separately under uncontrolled entries if takeover fails,
// so they are not duplicated in the third-party UnmanagedTool list.
const BUILTIN_SHELL_TOOL_NAMES: ReadonlySet<string> = new Set(["bash", "powershell"]);

export interface PiSentinelOptions {
  readonly startupCwd?: string;
  readonly homeDir?: string;
  readonly sentinelHomeDir?: string;
  readonly pluginRootDir?: string;
  readonly initialMode?: PermissionMode;
  readonly fsPort?: FileSystemPort;
  readonly storage?: SentinelStoragePort;
  readonly auditLogger?: AuditLoggerPort;
  readonly platform?: NodeJS.Platform;
  readonly defaultSearchTools?: DefaultSearchToolsOverride;
  readonly defaultShellTools?: DefaultShellToolsOverride;
  readonly shellProtectionMode?: ShellProtectionMode;
  readonly sandboxRunner?: SandboxRunner;
  readonly networkApprovalTimeoutMs?: number;
}

function defaultPluginRootDir(): string {
  const startDir = path.dirname(fileURLToPath(import.meta.url));
  let dir = startDir;
  while (true) {
    if (existsSync(path.join(dir, "package.json"))) {
      return dir;
    }
    const parent = path.dirname(dir);
    if (parent === dir) {
      return path.resolve(startDir, "..", "..");
    }
    dir = parent;
  }
}

function resolveSentinelHomeDir(
  homeDir: string,
  platform: NodeJS.Platform,
  options: {
    readonly explicit?: string;
    readonly hasExplicitHomeDir: boolean;
  },
): string {
  const pathLib = getPathLib(platform);
  if (options.explicit) {
    return expandHomePath(options.explicit, homeDir, platform);
  }
  const fromEnv = process.env.PI_SENTINEL_HOME?.trim();
  if (fromEnv) {
    return expandHomePath(fromEnv, homeDir, platform);
  }
  if (!options.hasExplicitHomeDir) {
    return pathLib.join(getAgentDir(), "pi-sentinel");
  }
  const fromAgentEnv = process.env.PI_CODING_AGENT_DIR?.trim();
  if (fromAgentEnv) {
    return pathLib.join(expandHomePath(fromAgentEnv, homeDir, platform), "pi-sentinel");
  }
  return pathLib.join(homeDir, CONFIG_DIR_NAME, "agent", "pi-sentinel");
}

function createUiPortFromContext(ctx: ExtensionContext | undefined): ApprovalUiPort {
  if (!ctx || !ctx.hasUI || !ctx.ui) {
    return {
      hasUI: false,
      select: async () => undefined,
      confirm: async () => false,
    };
  }
  return {
    hasUI: true,
    select: (title, options, opts) =>
      ctx.ui.select(title, [...options], {
        ...(opts?.signal ? { signal: opts.signal } : {}),
        ...(opts?.timeout !== undefined ? { timeout: opts.timeout } : {}),
        ...(opts?.blockedKind ? { blockedKind: opts.blockedKind } : {}),
      }),
    confirm: (title, message, opts) =>
      ctx.ui.confirm(title, message, {
        ...(opts?.signal ? { signal: opts.signal } : {}),
        ...(opts?.timeout !== undefined ? { timeout: opts.timeout } : {}),
        ...(opts?.blockedKind ? { blockedKind: opts.blockedKind } : {}),
      }),
  };
}

export function createPiSentinelExtension(options: PiSentinelOptions = {}): ExtensionFactory {
  return async (pi: ExtensionAPI) => {
    const platform = options.platform ?? process.platform;
    const fsPort = options.fsPort ?? new NodeFileSystemPort(platform);
    const homeDir = options.homeDir ?? homedir();
    const sentinelHomeDir = resolveSentinelHomeDir(homeDir, platform, {
      ...(options.sentinelHomeDir !== undefined ? { explicit: options.sentinelHomeDir } : {}),
      hasExplicitHomeDir: options.homeDir !== undefined,
    });
    const pluginRootDir = options.pluginRootDir ?? defaultPluginRootDir();

    let currentCwd = options.startupCwd ?? process.cwd();
    let lastUiCtx: ExtensionContext | undefined;

    const workspaceManager = new WorkspaceManager(currentCwd, fsPort, platform);
    const storage =
      options.storage ?? new NodeSentinelStorage(sentinelHomeDir, homeDir, platform);
    const permissionManager = new PermissionManager({
      workspaceManager,
      fsPort,
      pluginRootDir,
      sentinelHomeDir,
      homeDir,
      storage,
      ...(options.initialMode ? { initialMode: options.initialMode } : {}),
      platform,
    });
    // Only attach local-disk JsonlAuditLogger by default when using real NodeSentinelStorage
    // (avoiding surprise real-disk writes when tests inject mock storage with virtual paths).
    const auditLogger: AuditLoggerPort | undefined =
      options.auditLogger ??
      (options.storage
        ? undefined
        : JsonlAuditLogger.forSentinelHome(sentinelHomeDir, platform, {
            isEnabled: () => permissionManager.isAuditLogEnabled(),
          }));
    const auditRecorder = new AuditRecorder({
      logger: auditLogger,
      contextProvider: permissionManager,
      getSessionId: () => lastUiCtx?.sessionManager?.getSessionId?.(),
    });
    const approvalManager = new ApprovalManager({
      permissionManager,
      platform,
      auditRecorder,
      ...(options.networkApprovalTimeoutMs !== undefined
        ? { networkApprovalTimeoutMs: options.networkApprovalTimeoutMs }
        : {}),
    });
    const guardedFileIo = new GuardedFileIo({
      permissionManager,
      fsPort,
      platform,
    });
    const searchService = new SafeSearchService({
      permissionManager,
      fsPort,
      platform,
    });
    const shellProtectionMode: ShellProtectionMode =
      options.shellProtectionMode ??
      (options.sandboxRunner
        ? "os-sandbox"
        : platform === "win32"
          ? "approval-only"
          : "os-sandbox");
    const sandboxRunner: SandboxRunner | undefined =
      shellProtectionMode === "os-sandbox"
        ? (options.sandboxRunner ?? new SandboxManager({ platform }))
        : undefined;

    await permissionManager.bootstrap(currentCwd);

    const normalizeCtx = (ctx: any) => {
      const effectiveCwd = ctx?.cwd || currentCwd;
      return {
        effectiveCwd,
        effectiveCtx: ctx ? { ...ctx, cwd: effectiveCwd } : ({ cwd: effectiveCwd } as any),
      };
    };

    const managedToolNames = new Set<string>();
    const registerManagedTool: ExtensionAPI["registerTool"] = (tool) => {
      managedToolNames.add(tool.name);
      pi.registerTool(tool);
    };

    const observedUnmanagedTools = new Set<string>();
    const getDiscoveredUnmanagedTools = (): readonly DiscoveredUnmanagedTool[] => {
      const byName = new Map<string, DiscoveredUnmanagedTool>();
      try {
        for (const tool of pi.getAllTools?.() ?? []) {
          if (
            tool.exposure === "hidden" ||
            managedToolNames.has(tool.name) ||
            BUILTIN_SHELL_TOOL_NAMES.has(tool.name)
          ) {
            continue;
          }
          byName.set(tool.name, {
            name: tool.name,
            ...(tool.namespace?.name ? { namespace: tool.namespace.name } : {}),
          });
        }
        for (const pending of pi.getPendingNamespaces?.() ?? []) {
          const pendingName = `${pending.namespace.name} (connecting)`;
          if (!byName.has(pendingName)) {
            byName.set(pendingName, {
              name: pendingName,
              namespace: pending.namespace.name,
            });
          }
        }
      } catch {
        // getAllTools()/getPendingNamespaces() throw until session_start binds the runtime
      }
      for (const name of observedUnmanagedTools) {
        if (!byName.has(name) && !managedToolNames.has(name) && !BUILTIN_SHELL_TOOL_NAMES.has(name)) {
          byName.set(name, { name });
        }
      }
      return [...byName.values()].sort((a, b) => a.name.localeCompare(b.name));
    };

    const onContextSeen = (ctx: ExtensionContext | undefined) => {
      if (ctx) {
        lastUiCtx = ctx;
      }
    };

    let commandDeps!: SentinelCommandDependencies;

    const refreshStatusBarForCtx = (ctx: ExtensionContext | undefined) => {
      const uiCtx = ctx?.ui ? ctx : lastUiCtx;
      if (uiCtx) {
        refreshStatusBar(uiCtx, commandDeps);
      }
    };

    const withApprovalsStatusRefresh = async <T>(
      ctx: ExtensionContext | undefined,
      task: () => Promise<T>,
    ): Promise<T> => {
      const prevApprovalsStatus = permissionManager.getStorageHealth().approvals.status;
      try {
        return await task();
      } finally {
        if (permissionManager.getStorageHealth().approvals.status !== prevApprovalsStatus) {
          refreshStatusBarForCtx(ctx);
        }
      }
    };

    registerFileAndSearchTools({
      registerManagedTool,
      permissionManager,
      approvalManager,
      auditRecorder,
      guardedFileIo,
      searchService,
      fsPort,
      homeDir,
      platform,
      getCurrentCwd: () => currentCwd,
      normalizeCtx,
      createUiPort: createUiPortFromContext,
      onContextSeen,
      withApprovalsStatusRefresh,
      ...(options.defaultSearchTools ? { defaultSearchTools: options.defaultSearchTools } : {}),
    });

    pi.on("tool_call", async (event, ctx) => {
      // Only tools actually taken over by Pi Sentinel bypass UnmanagedTool interception.
      if (managedToolNames.has(event.toolName)) {
        return undefined;
      }
      if (!BUILTIN_SHELL_TOOL_NAMES.has(event.toolName)) {
        observedUnmanagedTools.add(event.toolName);
      }
      try {
        const auth = await approvalManager.authorizeUnmanagedTool({
          toolName: event.toolName,
          input: event.input as Record<string, unknown> | undefined,
          uiPort: createUiPortFromContext(ctx),
          ...(ctx.signal ? { signal: ctx.signal } : {}),
        });
        if (!auth.allowed) {
          return { block: true, reason: auth.reason };
        }
        return undefined;
      } catch (error) {
        const detail = error instanceof Error ? error.message : String(error);
        const reason = `Permission denied: UnmanagedTool "${event.toolName}" blocked fail-closed (${detail}).`;
        await auditRecorder.emit({
          event: "unmanaged_tool",
          outcome: "error",
          tool: event.toolName,
          decisionSource: "fail-closed-error",
          reason,
        });
        return {
          block: true,
          reason,
        };
      }
    });

    const uncontrolledEntries = registerShellTools({
      pi,
      registerManagedTool,
      unmanagedShellToolName: (name) => {
        managedToolNames.delete(name);
      },
      permissionManager,
      approvalManager,
      auditRecorder,
      shellProtectionMode,
      sandboxRunner,
      getCurrentCwd: () => currentCwd,
      normalizeCtx,
      createUiPort: createUiPortFromContext,
      getLastUiCtx: () => lastUiCtx,
      onContextSeen,
      refreshStatusBarForCtx,
      withApprovalsStatusRefresh,
      ...(options.defaultShellTools ? { defaultShellTools: options.defaultShellTools } : {}),
    });

    commandDeps = {
      permissionManager,
      auditRecorder,
      getCurrentCwd: () => currentCwd,
      homeDir,
      platform,
      shellProtectionMode,
      sandboxRunner,
      getUncontrolledEntries: () => [...uncontrolledEntries],
      getDiscoveredUnmanagedTools,
    };

    registerSentinelCommands(pi, commandDeps);

    pi.on("session_start", async (event, ctx) => {
      lastUiCtx = ctx;
      if (event.reason !== "startup") {
        observedUnmanagedTools.clear();
      }
      const { cwd: nextCwd } = await permissionManager.handleSessionStart({
        reason: event.reason,
        ...(ctx.cwd ? { cwd: ctx.cwd } : {}),
        currentCwd,
      });
      currentCwd = nextCwd;

      if (sandboxRunner && sandboxRunner.getStatus().health === "uninitialized") {
        await sandboxRunner.initialize();
      }
      const storageHealth = permissionManager.getStorageHealth();
      await auditRecorder.emit({
        event: "session.start",
        outcome: "info",
        cwd: currentCwd,
        reason: event.reason,
        details: {
          shellProtectionMode,
          configStatus: storageHealth.config.status,
          approvalsStatus: storageHealth.approvals.status,
          ...(sandboxRunner ? { sandboxHealth: sandboxRunner.getStatus().health } : {}),
        },
      });
      notifyStorageHealthIssues(ctx, permissionManager);
      refreshStatusBar(ctx, commandDeps);
    });
  };
}
