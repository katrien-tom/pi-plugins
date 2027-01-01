import { appendFile, mkdir, rename, stat, unlink } from "node:fs/promises";
import path from "node:path";
import { getPathLib, isEnoent } from "./path-utils.ts";
import type { PermissionMode, ProjectKey } from "./types.ts";

export const DEFAULT_AUDIT_LOG_FILENAME = "audit.jsonl";
export const DEFAULT_AUDIT_MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MiB
export const DEFAULT_AUDIT_MAX_ROTATED_FILES = 3;
export const MAX_AUDIT_COMMAND_LENGTH = 4096;

export type AuditOutcome =
  | "allow"
  | "deny"
  | "applied"
  | "cancelled"
  | "error"
  | "info";

export type AuditEventKind =
  | "session.start"
  | "file.read"
  | "file.write"
  | "shell.command"
  | "shell.write_roots"
  | "network.access"
  | "unmanaged_tool"
  | "policy.mode_change"
  | "workspace.add"
  | "workspace.remove"
  | "approval.revoke"
  | "approval.clear"
  | "config.reload"
  | "config.reset"
  | "sandbox.recover";

export interface AuditLogEntry {
  readonly ts: string;
  readonly pid: number;
  readonly event: AuditEventKind;
  readonly outcome: AuditOutcome;
  readonly projectKey: ProjectKey;
  readonly mode: PermissionMode;
  readonly policyVersion: number;
  readonly sessionId?: string;
  readonly tool?: string;
  readonly target?: string;
  readonly cwd?: string;
  readonly command?: string;
  readonly commandTruncated?: boolean;
  readonly commandLength?: number;
  readonly decisionSource?: string;
  readonly scope?: "once" | "session" | "permanent";
  readonly grantId?: string;
  readonly reason?: string;
  readonly details?: Record<string, unknown>;
}

export type AuditLogInput = Omit<AuditLogEntry, "ts" | "pid">;

export interface AuditLoggerPort {
  readonly filePath: string;
  record(entry: AuditLogInput): Promise<void>;
  flush?(): Promise<void>;
}

export interface AuditCommandFields {
  readonly command: string;
  readonly commandTruncated?: true;
  readonly commandLength?: number;
}

export function prepareAuditCommand(rawCommand: string): AuditCommandFields {
  if (rawCommand.length <= MAX_AUDIT_COMMAND_LENGTH) {
    return { command: rawCommand };
  }
  return {
    command: `${rawCommand.slice(0, MAX_AUDIT_COMMAND_LENGTH - 3)}...`,
    commandTruncated: true,
    commandLength: rawCommand.length,
  };
}

export interface JsonlAuditLoggerOptions {
  readonly filePath: string;
  readonly maxFileBytes?: number;
  readonly maxRotatedFiles?: number;
  readonly isEnabled?: () => boolean;
  readonly now?: () => Date;
}

function rotatedAuditPath(baseFilePath: string, index: number): string {
  if (baseFilePath.endsWith(".jsonl")) {
    return `${baseFilePath.slice(0, -".jsonl".length)}.${index}.jsonl`;
  }
  return `${baseFilePath}.${index}`;
}

/**
 * Append-only JSONL audit logger with serialized writes and size-based rotation.
 * Disk I/O errors are caught internally so audit failures never disrupt tool execution
 * or permission enforcement.
 */
export class JsonlAuditLogger implements AuditLoggerPort {
  readonly filePath: string;
  private readonly maxFileBytes: number;
  private readonly maxRotatedFiles: number;
  private readonly isEnabled: () => boolean;
  private readonly now: () => Date;
  private writeChain: Promise<void> = Promise.resolve();

  constructor(options: JsonlAuditLoggerOptions) {
    this.filePath = options.filePath;
    this.maxFileBytes = Math.max(256, options.maxFileBytes ?? DEFAULT_AUDIT_MAX_FILE_BYTES);
    this.maxRotatedFiles = Math.max(0, options.maxRotatedFiles ?? DEFAULT_AUDIT_MAX_ROTATED_FILES);
    this.isEnabled = options.isEnabled ?? (() => true);
    this.now = options.now ?? (() => new Date());
  }

  static forSentinelHome(
    sentinelHomeDir: string,
    platform: NodeJS.Platform = process.platform,
    options?: Omit<JsonlAuditLoggerOptions, "filePath">,
  ): JsonlAuditLogger {
    const pathLib = getPathLib(platform);
    return new JsonlAuditLogger({
      ...options,
      filePath: pathLib.join(sentinelHomeDir, DEFAULT_AUDIT_LOG_FILENAME),
    });
  }

  record(entry: AuditLogInput): Promise<void> {
    if (!this.isEnabled()) {
      return Promise.resolve();
    }

    const fullEntry: AuditLogEntry = {
      ts: this.now().toISOString(),
      pid: process.pid,
      ...entry,
    };
    const serialized = `${JSON.stringify(fullEntry)}\n`;
    const byteLength = Buffer.byteLength(serialized, "utf-8");

    const task = this.writeChain.then(() => this.appendLine(serialized, byteLength));
    // Keep the chain resolved even if an unexpected error escapes.
    this.writeChain = task.catch(() => {});
    return this.writeChain;
  }

  flush(): Promise<void> {
    return this.writeChain;
  }

  private async rotateIfNeeded(incomingBytes: number): Promise<void> {
    let currentSize = 0;
    try {
      const info = await stat(this.filePath);
      currentSize = info.size;
    } catch (error) {
      if (isEnoent(error)) {
        return;
      }
      throw error;
    }

    if (currentSize <= 0 || currentSize + incomingBytes <= this.maxFileBytes) {
      return;
    }

    if (this.maxRotatedFiles === 0) {
      await unlink(this.filePath).catch(() => {});
      return;
    }

    const oldest = rotatedAuditPath(this.filePath, this.maxRotatedFiles);
    await unlink(oldest).catch(() => {});

    for (let i = this.maxRotatedFiles - 1; i >= 1; i -= 1) {
      const src = rotatedAuditPath(this.filePath, i);
      const dst = rotatedAuditPath(this.filePath, i + 1);
      await rename(src, dst).catch((err) => {
        if (!isEnoent(err)) {
          throw err;
        }
      });
    }

    await rename(this.filePath, rotatedAuditPath(this.filePath, 1)).catch((err) => {
      if (!isEnoent(err)) {
        throw err;
      }
    });
  }

  private async appendLine(line: string, byteLength: number): Promise<void> {
    if (!this.isEnabled()) {
      return;
    }
    try {
      await mkdir(path.dirname(this.filePath), { recursive: true });
      await this.rotateIfNeeded(byteLength);
      await appendFile(this.filePath, line, "utf-8");
    } catch {
      // Never block or crash policy/tool execution due to audit log I/O errors.
    }
  }
}

export interface AuditContextProvider {
  getProjectKey(): ProjectKey;
  getMode(): PermissionMode;
  getPolicyVersion(): number;
}

export type AuditRecordFields = Omit<
  AuditLogInput,
  "projectKey" | "mode" | "policyVersion" | "sessionId"
> & {
  readonly sessionId?: string;
};

/**
 * Convenience helper that enriches audit entries with live PermissionManager metadata
 * and optional Pi session ID before delegating to AuditLoggerPort.
 */
export class AuditRecorder {
  private readonly logger: AuditLoggerPort | undefined;
  private readonly contextProvider: AuditContextProvider;
  private readonly getSessionId: () => string | undefined;

  constructor(options: {
    readonly logger: AuditLoggerPort | undefined;
    readonly contextProvider: AuditContextProvider;
    readonly getSessionId?: () => string | undefined;
  }) {
    this.logger = options.logger;
    this.contextProvider = options.contextProvider;
    this.getSessionId = options.getSessionId ?? (() => undefined);
  }

  get filePath(): string | undefined {
    return this.logger?.filePath;
  }

  async emit(fields: AuditRecordFields): Promise<void> {
    if (!this.logger) {
      return;
    }
    const sessionId = fields.sessionId ?? this.getSessionId();
    await this.logger.record({
      ...fields,
      projectKey: this.contextProvider.getProjectKey(),
      mode: this.contextProvider.getMode(),
      policyVersion: this.contextProvider.getPolicyVersion(),
      ...(sessionId ? { sessionId } : {}),
    });
  }

  async flush(): Promise<void> {
    await this.logger?.flush?.();
  }
}
