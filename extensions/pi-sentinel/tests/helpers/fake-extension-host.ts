import { mkdtemp, mkdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createLocalBashOperations,
  type BashOperations,
  type ExtensionAPI,
  type ExtensionCommandContext,
  type ExtensionContext,
  type ExtensionFactory,
  type ExtensionHandler,
  type ExtensionToolContext,
  type ExtensionUIContext,
  type RegisteredCommand,
  type SessionStartEvent,
  type ToolCallEvent,
  type ToolCallEventResult,
  type ToolDefinition,
  type ToolInfo,
  type UserBashEvent,
  type UserBashEventResult,
} from "@earendil-works/pi-coding-agent";

export interface FakeBashResult {
  readonly output: string;
  readonly exitCode: number | undefined;
  readonly cancelled: boolean;
  readonly truncated: boolean;
}

export interface RecordedSelectCall {
  readonly title: string;
  readonly options: readonly string[];
  readonly timeout: number | undefined;
  readonly blockedKind: string | undefined;
}

export interface RecordedConfirmCall {
  readonly title: string;
  readonly message: string;
  readonly timeout: number | undefined;
  readonly blockedKind: string | undefined;
}

export type FakeSelectHandler = (
  title: string,
  options: readonly string[],
  opts?: { timeout?: number; signal?: AbortSignal; blockedKind?: string },
) => Promise<string | undefined> | string | undefined;

export type FakeConfirmHandler = (
  title: string,
  message: string,
  opts?: { timeout?: number; signal?: AbortSignal; blockedKind?: string },
) => Promise<boolean> | boolean;

export interface FakeThirdPartyTool {
  readonly name: string;
  readonly description?: string;
  readonly exposure?: "direct" | "model-only" | "codemode" | "deferred" | "hidden";
  readonly namespace?: { readonly name: string; readonly description?: string };
  readonly execute: (
    toolCallId: string,
    params: Record<string, unknown>,
    signal?: AbortSignal,
  ) => Promise<any> | any;
}

export interface FakeHostOptions {
  cwd: string;
  initialActiveTools?: string[];
  thirdPartyTools?: readonly FakeThirdPartyTool[];
  hasUI?: boolean;
  onSelect?: FakeSelectHandler;
  onConfirm?: FakeConfirmHandler;
  failingRegistrations?: {
    readonly tools?: readonly string[];
    readonly events?: readonly string[];
  };
  localBashOperations?: BashOperations;
}

export interface RecordedBashExecution {
  readonly command: string;
  readonly excludeFromContext: boolean;
  readonly result: FakeBashResult;
}

export interface FakeUiRecord {
  blockingDialogsCalled: string[];
  selectCalls: RecordedSelectCall[];
  confirmCalls: RecordedConfirmCall[];
  notifications: Array<{ message: string; type: string | undefined }>;
  statuses: Map<string, string | undefined>;
}

export interface TestTempEnvironment {
  rootDir: string;
  workspaceDir: string;
  outsideDir: string;
  homeDir: string;
  sentinelHomeDir: string;
  pluginRootDir: string;
  cleanup: () => Promise<void>;
}

export async function createTempTestEnvironment(): Promise<TestTempEnvironment> {
  const rootDir = await mkdtemp(join(tmpdir(), "pi-sentinel-test-"));
  const workspaceDir = join(rootDir, "workspace");
  const outsideDir = join(rootDir, "outside");
  const homeDir = join(rootDir, "home");
  const sentinelHomeDir = join(homeDir, ".pi", "agent", "pi-sentinel");
  const pluginRootDir = join(rootDir, "plugin-root");

  await Promise.all([
    mkdir(workspaceDir, { recursive: true }),
    mkdir(outsideDir, { recursive: true }),
    mkdir(homeDir, { recursive: true }),
    mkdir(sentinelHomeDir, { recursive: true }),
    mkdir(pluginRootDir, { recursive: true }),
  ]);

  return {
    rootDir,
    workspaceDir,
    outsideDir,
    homeDir,
    sentinelHomeDir,
    pluginRootDir,
    cleanup: () => rm(rootDir, { recursive: true, force: true }),
  };
}

export class FakeExtensionHost {
  readonly uiRecord: FakeUiRecord = {
    blockingDialogsCalled: [],
    selectCalls: [],
    confirmCalls: [],
    notifications: [],
    statuses: new Map(),
  };

  readonly bashExecutionHistory: RecordedBashExecution[] = [];

  private cwd: string;
  private readonly hasUI: boolean;
  private onSelectHandler: FakeSelectHandler | undefined;
  private onConfirmHandler: FakeConfirmHandler | undefined;
  private readonly failingToolRegistrations: ReadonlySet<string>;
  private readonly failingEventRegistrations: ReadonlySet<string>;
  private readonly localBashOperations: BashOperations | undefined;
  private readonly baseActiveTools: string[];
  private readonly registeredTools = new Map<string, ToolDefinition<any, any, any>>();
  private readonly thirdPartyTools = new Map<string, FakeThirdPartyTool>();
  private readonly registeredCommands = new Map<
    string,
    Omit<RegisteredCommand, "name" | "sourceInfo">
  >();
  private readonly handlers = new Map<string, Array<ExtensionHandler<any, any>>>();
  private activeTools: string[] = [];
  private bound = false;
  private callSeq = 0;

  constructor(options: FakeHostOptions) {
    this.cwd = options.cwd;
    this.hasUI = options.hasUI ?? true;
    this.onSelectHandler = options.onSelect;
    this.onConfirmHandler = options.onConfirm;
    this.failingToolRegistrations = new Set(options.failingRegistrations?.tools ?? []);
    this.failingEventRegistrations = new Set(options.failingRegistrations?.events ?? []);
    this.localBashOperations = options.localBashOperations;
    this.baseActiveTools = [...(options.initialActiveTools ?? ["read", "bash", "edit", "write"])];
    for (const thirdPartyTool of options.thirdPartyTools ?? []) {
      this.thirdPartyTools.set(thirdPartyTool.name, thirdPartyTool);
    }
  }

  setSelectHandler(handler: FakeSelectHandler | undefined): void {
    this.onSelectHandler = handler;
  }

  setConfirmHandler(handler: FakeConfirmHandler | undefined): void {
    this.onConfirmHandler = handler;
  }

  private assertBound(): void {
    if (!this.bound) {
      throw new Error("Extension runtime is not initialized yet");
    }
  }

  private createUi(): ExtensionUIContext {
    const recordBlocking = (method: string) => {
      this.uiRecord.blockingDialogsCalled.push(method);
    };
    return {
      select: async (
        title: string,
        options: string[],
        opts?: { timeout?: number; signal?: AbortSignal; blockedKind?: string },
      ) => {
        recordBlocking("select");
        this.uiRecord.selectCalls.push({
          title,
          options: [...options],
          timeout: opts?.timeout,
          blockedKind: opts?.blockedKind,
        });
        if (this.onSelectHandler) {
          return this.onSelectHandler(title, options, opts);
        }
        return undefined;
      },
      confirm: async (
        title: string,
        message: string,
        opts?: { timeout?: number; signal?: AbortSignal; blockedKind?: string },
      ) => {
        recordBlocking("confirm");
        this.uiRecord.confirmCalls.push({
          title,
          message,
          timeout: opts?.timeout,
          blockedKind: opts?.blockedKind,
        });
        if (this.onConfirmHandler) {
          return this.onConfirmHandler(title, message, opts);
        }
        return false;
      },
      input: async () => {
        recordBlocking("input");
        return undefined;
      },
      custom: async () => {
        recordBlocking("custom");
        return undefined as never;
      },
      editor: async () => {
        recordBlocking("editor");
        return undefined;
      },
      notify: (message: string, type?: "info" | "warning" | "error") => {
        this.uiRecord.notifications.push({ message, type });
      },
      setStatus: (key: string, text: string | undefined) => {
        this.uiRecord.statuses.set(key, text);
      },
      theme: {
        fg: (color: string, text: string) => `[${color}]${text}`,
      },
    } as unknown as ExtensionUIContext;
  }

  private createContext(overrides?: { cwd?: string; signal?: AbortSignal }): ExtensionContext {
    return {
      ui: this.createUi(),
      mode: this.hasUI ? "tui" : "print",
      hasUI: this.hasUI,
      cwd: overrides?.cwd ?? this.cwd,
      signal: overrides?.signal,
      isIdle: () => true,
      isProjectTrusted: () => true,
      hasPendingMessages: () => false,
      abort: () => {},
      shutdown: () => {},
      getContextUsage: () => undefined,
      compact: () => {},
      getSystemPrompt: () => "",
      model: undefined,
      scopedModels: [],
      sessionManager: {
        getSessionId: () => "fake-session-id",
        getSessionFile: () => undefined,
      },
    } as unknown as ExtensionContext;
  }

  private buildAllToolsInfo(): ToolInfo[] {
    const map = new Map<string, ToolInfo>();
    const makeInfo = (
      name: string,
      description: string,
      namespace?: { readonly name: string; readonly description?: string },
      exposure: "direct" | "model-only" | "codemode" | "deferred" | "hidden" = "direct",
    ): ToolInfo =>
      ({
        name,
        description,
        parameters: {} as any,
        exposure,
        ...(namespace ? { namespace } : {}),
        sourceInfo: { source: "test", path: "" } as any,
      }) as ToolInfo;

    for (const baseName of this.baseActiveTools) {
      map.set(baseName, makeInfo(baseName, `Built-in ${baseName}`));
    }
    for (const [name, def] of this.registeredTools.entries()) {
      map.set(name, makeInfo(name, def.description, def.namespace, def.exposure ?? "direct"));
    }
    for (const [name, tool] of this.thirdPartyTools.entries()) {
      map.set(
        name,
        makeInfo(name, tool.description ?? `Third-party ${name}`, tool.namespace, tool.exposure ?? "direct"),
      );
    }
    return [...map.values()];
  }

  private createApi(): ExtensionAPI {
    return {
      on: (event: string, handler: ExtensionHandler<any, any>) => {
        if (this.failingEventRegistrations.has(event)) {
          throw new Error(`Simulated failure registering event "${event}"`);
        }
        const list = this.handlers.get(event) ?? [];
        list.push(handler);
        this.handlers.set(event, list);
        return () => {
          const current = this.handlers.get(event);
          if (!current) return;
          const idx = current.indexOf(handler);
          if (idx >= 0) current.splice(idx, 1);
        };
      },
      registerTool: (tool: ToolDefinition<any, any, any>) => {
        if (this.failingToolRegistrations.has(tool.name)) {
          throw new Error(`Simulated failure registering tool "${tool.name}"`);
        }
        this.registeredTools.set(tool.name, tool);
      },
      registerCommand: (
        name: string,
        options: Omit<RegisteredCommand, "name" | "sourceInfo">,
      ) => {
        this.registeredCommands.set(name, options);
      },
      getActiveTools: () => {
        this.assertBound();
        return [...this.activeTools];
      },
      getAllTools: () => {
        this.assertBound();
        return this.buildAllToolsInfo();
      },
      setActiveTools: (toolNames: string[]) => {
        this.assertBound();
        this.activeTools = [...new Set(toolNames)];
      },
    } as unknown as ExtensionAPI;
  }

  async load(factory: ExtensionFactory): Promise<void> {
    const api = this.createApi();
    await factory(api);

    // Mirrors Pi AgentSession._refreshToolRegistry() / _isActivatedOnRegistration():
    // Registered tools with defaultActive !== false are added to activeTools.
    const nextActive = [...this.baseActiveTools];
    for (const thirdPartyTool of this.thirdPartyTools.values()) {
      if (
        (thirdPartyTool.exposure ?? "direct") !== "hidden" &&
        !nextActive.includes(thirdPartyTool.name)
      ) {
        nextActive.push(thirdPartyTool.name);
      }
    }
    for (const tool of this.registeredTools.values()) {
      const exposure = tool.exposure ?? "direct";
      const declarable = exposure === "direct" || exposure === "model-only";
      const activatedOnRegistration = declarable && tool.defaultActive !== false;
      if (activatedOnRegistration && !nextActive.includes(tool.name)) {
        nextActive.push(tool.name);
      }
    }
    this.activeTools = [...new Set(nextActive)];
    this.bound = true;

    await this.emitSessionStart("startup");
  }

  getActiveTools(): string[] {
    this.assertBound();
    return [...this.activeTools];
  }

  getRegisteredTool(name: string): ToolDefinition<any, any, any> | undefined {
    return this.registeredTools.get(name);
  }

  getRegisteredCommand(name: string) {
    return this.registeredCommands.get(name);
  }

  async runCommand(name: string, args = ""): Promise<void> {
    this.assertBound();
    const cmd = this.registeredCommands.get(name);
    if (!cmd) {
      throw new Error(`Command "/${name}" is not registered`);
    }
    const baseCtx = this.createContext();
    const cmdCtx = {
      ...baseCtx,
      waitForIdle: async () => {},
      reload: async () => {
        await this.emitSessionStart("reload");
      },
    } as unknown as ExtensionCommandContext;
    await cmd.handler(args, cmdCtx);
  }

  async emitSessionStart(
    reason: SessionStartEvent["reason"] = "reload",
    newCwd?: string,
  ): Promise<void> {
    this.assertBound();
    if (newCwd) {
      this.cwd = newCwd;
    }
    const ctx = this.createContext();
    const event: SessionStartEvent = { type: "session_start", reason };
    for (const handler of this.handlers.get("session_start") ?? []) {
      await handler(event, ctx);
    }
  }

  async emitToolCall(
    event: ToolCallEvent,
    options?: { cwdOverride?: string; signal?: AbortSignal },
  ): Promise<ToolCallEventResult | undefined> {
    this.assertBound();
    const ctx = this.createContext({
      ...(options?.cwdOverride ? { cwd: options.cwdOverride } : {}),
      ...(options?.signal ? { signal: options.signal } : {}),
    });
    let result: ToolCallEventResult | undefined;
    for (const handler of this.handlers.get("tool_call") ?? []) {
      const handlerResult = (await handler(event, ctx)) as ToolCallEventResult | undefined;
      if (handlerResult) {
        result = handlerResult;
        if (result.block) {
          return result;
        }
      }
    }
    return result;
  }

  async executeUserBash(
    command: string,
    options?: {
      readonly excludeFromContext?: boolean;
      readonly signal?: AbortSignal;
      readonly onChunk?: (chunk: string) => void;
      readonly cwdOverride?: string;
    },
  ): Promise<FakeBashResult> {
    this.assertBound();
    const effectiveCwd = options?.cwdOverride ?? this.cwd;
    const excludeFromContext = Boolean(options?.excludeFromContext);
    const ctx = this.createContext({
      cwd: effectiveCwd,
      ...(options?.signal ? { signal: options.signal } : {}),
    });
    const event: UserBashEvent = {
      type: "user_bash",
      command,
      excludeFromContext,
      cwd: effectiveCwd,
    };

    let hookResult: UserBashEventResult | undefined;
    for (const handler of this.handlers.get("user_bash") ?? []) {
      const res = (await handler(event, ctx)) as UserBashEventResult | undefined;
      if (res !== undefined) {
        hookResult = res;
        break;
      }
    }

    let bashResult: FakeBashResult;
    if (hookResult && "result" in hookResult && hookResult.result !== undefined) {
      bashResult = hookResult.result;
    } else {
      const ops =
        hookResult && "operations" in hookResult && hookResult.operations
          ? hookResult.operations
          : (this.localBashOperations ?? createLocalBashOperations());
      const chunks: string[] = [];
      let exitCode: number | null = null;
      try {
        ({ exitCode } = await ops.exec(command, effectiveCwd, {
          onData: (data: Buffer) => {
            const text = data.toString("utf-8").replace(/\r/g, "");
            if (text) {
              chunks.push(text);
              options?.onChunk?.(text);
            }
          },
          ...(options?.signal ? { signal: options.signal } : {}),
        }));
      } catch (err) {
        if (!options?.signal?.aborted) {
          throw err;
        }
      }
      const cancelled = options?.signal?.aborted ?? false;
      bashResult = {
        output: chunks.join(""),
        exitCode: cancelled ? undefined : (exitCode ?? undefined),
        cancelled,
        truncated: false,
      };
    }

    this.bashExecutionHistory.push({
      command,
      excludeFromContext,
      result: bashResult,
    });
    return bashResult;
  }

  async executeTool(
    name: string,
    params: Record<string, unknown>,
    options?:
      | string
      | {
          cwdOverride?: string;
          signal?: AbortSignal;
          onUpdate?: (partial: any) => void;
        },
  ) {
    this.assertBound();
    const registered = this.registeredTools.get(name);
    const thirdParty = this.thirdPartyTools.get(name);
    if (!registered && !thirdParty) {
      throw new Error(`Tool "${name}" is not registered`);
    }
    const cwdOverride = typeof options === "string" ? options : options?.cwdOverride;
    const signal = typeof options === "string" ? undefined : options?.signal;
    const onUpdate = typeof options === "string" ? undefined : options?.onUpdate;
    const callId = `call-${++this.callSeq}`;
    const prepared = registered?.prepareArguments ? registered.prepareArguments(params) : params;

    const hookResult = await this.emitToolCall(
      {
        type: "tool_call",
        toolCallId: callId,
        toolName: name,
        input: prepared as Record<string, unknown>,
      } as ToolCallEvent,
      {
        ...(cwdOverride ? { cwdOverride } : {}),
        ...(signal ? { signal } : {}),
      },
    );
    if (hookResult?.block) {
      throw new Error(hookResult.reason ?? `Tool "${name}" blocked by extension`);
    }

    if (thirdParty && !registered) {
      return thirdParty.execute(callId, prepared as Record<string, unknown>, signal);
    }

    const baseCtx = this.createContext({
      ...(cwdOverride ? { cwd: cwdOverride } : {}),
      ...(signal ? { signal } : {}),
    });
    const toolCtx = {
      ...baseCtx,
      tools: [],
      executeTool: async () => {
        throw new Error("Nested executeTool not implemented in FakeExtensionHost");
      },
    } as unknown as ExtensionToolContext;

    return registered!.execute(callId, prepared, signal, onUpdate, toolCtx);
  }
}
