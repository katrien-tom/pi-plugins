import { randomUUID } from "node:crypto";
import { copyFile, mkdir, readFile, rename, unlink, writeFile } from "node:fs/promises";
import path from "node:path";
import {
  isValidDenyDomainPattern,
  isValidNetworkHost,
  isValidNetworkPort,
  normalizeDenyDomainPattern,
  normalizeNetworkHost,
} from "./network-utils.ts";
import {
  canonicalPathKey,
  expandHomePath,
  getPathLib,
  isEnoent,
  normalizeCanonicalPath,
} from "./path-utils.ts";
import type {
  PathPolicyRule,
  PersistedApprovalGrant,
  ProjectKey,
  RestrictedPermissionMode,
  StorageHealth,
} from "./types.ts";

export const CURRENT_SCHEMA_VERSION = 1 as const;

const GLOB_CHARS_RE = /[*?[\]]/;

const CONFIG_ALLOWED_KEYS = new Set([
  "schemaVersion",
  "denyRead",
  "denyWrite",
  "denyDomains",
  "disabledDefaultCredentialDirs",
  "allowLocalBinding",
  "autoAllowSafeReadOnlyShellCommands",
  "extraSafeReadOnlyShellCommands",
  "auditLogEnabled",
]);
const PATH_RULE_ALLOWED_KEYS = new Set(["path", "match"]);
const APPROVALS_ROOT_ALLOWED_KEYS = new Set(["schemaVersion", "projects"]);
const FILE_WRITE_GRANT_ALLOWED_KEYS = new Set([
  "id",
  "kind",
  "scope",
  "mode",
  "canonicalTarget",
  "grantedAt",
]);
const NETWORK_GRANT_ALLOWED_KEYS = new Set([
  "id",
  "kind",
  "scope",
  "mode",
  "host",
  "port",
  "grantedAt",
]);

export interface ParsedSentinelConfig {
  readonly schemaVersion: 1;
  readonly denyRead: readonly PathPolicyRule[];
  readonly denyWrite: readonly PathPolicyRule[];
  readonly denyDomains: readonly string[];
  readonly disabledDefaultCredentialDirs: readonly string[];
  readonly allowLocalBinding: boolean;
  readonly autoAllowSafeReadOnlyShellCommands: boolean;
  readonly extraSafeReadOnlyShellCommands: readonly string[];
  readonly auditLogEnabled: boolean;
}

export type LoadConfigResult =
  | {
      readonly status: "absent";
      readonly filePath: string;
    }
  | {
      readonly status: "ok";
      readonly filePath: string;
      readonly config: ParsedSentinelConfig;
    }
  | {
      readonly status: "corrupted";
      readonly filePath: string;
      readonly error: string;
    };

export type LoadApprovalsResult =
  | {
      readonly status: "absent";
      readonly filePath: string;
      readonly projects: Record<ProjectKey, readonly PersistedApprovalGrant[]>;
    }
  | {
      readonly status: "ok";
      readonly filePath: string;
      readonly projects: Record<ProjectKey, readonly PersistedApprovalGrant[]>;
    }
  | {
      readonly status: "corrupted";
      readonly filePath: string;
      readonly projects: Record<ProjectKey, readonly PersistedApprovalGrant[]>;
      readonly error: string;
    };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertOnlyAllowedKeys(
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  label: string,
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      throw new Error(`unknown field "${key}" in ${label}`);
    }
  }
}

function isRestrictedPermissionMode(value: unknown): value is RestrictedPermissionMode {
  return value === "read-only" || value === "workspace-write";
}

function formatError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function parsePathRuleList(
  rawList: unknown,
  fieldName: string,
  homeDir: string,
  platform: NodeJS.Platform,
): PathPolicyRule[] {
  if (rawList === undefined) {
    return [];
  }
  if (!Array.isArray(rawList)) {
    throw new Error(`"${fieldName}" must be an array`);
  }

  const pathLib = getPathLib(platform);
  const parsed: PathPolicyRule[] = [];

  for (let i = 0; i < rawList.length; i++) {
    const item = rawList[i];
    let rawPath: string;
    let match: "exact" | "subtree" = "subtree";

    if (typeof item === "string") {
      rawPath = item.trim();
    } else if (isPlainObject(item)) {
      assertOnlyAllowedKeys(item, PATH_RULE_ALLOWED_KEYS, `${fieldName}[${i}]`);
      if (typeof item.path !== "string") {
        throw new Error(`"${fieldName}[${i}].path" must be a string`);
      }
      rawPath = item.path.trim();
      if (item.match !== undefined) {
        if (item.match !== "exact" && item.match !== "subtree") {
          throw new Error(`"${fieldName}[${i}].match" must be "exact" or "subtree"`);
        }
        match = item.match;
      }
    } else {
      throw new Error(`"${fieldName}[${i}]" must be a string or { path, match } object`);
    }

    if (!rawPath) {
      throw new Error(`"${fieldName}[${i}]" cannot be empty`);
    }
    if (rawPath.includes("\0")) {
      throw new Error(`"${fieldName}[${i}]" contains null byte`);
    }
    if (GLOB_CHARS_RE.test(rawPath)) {
      throw new Error(
        `"${fieldName}[${i}]" ("${rawPath}") contains unsupported glob characters; only exact or subtree paths are allowed`,
      );
    }

    const hasTrailingSeparator = /[\\/]$/.test(rawPath);
    const expanded = expandHomePath(rawPath, homeDir, platform);
    if (!pathLib.isAbsolute(expanded)) {
      throw new Error(
        `"${fieldName}[${i}]" ("${rawPath}") must be an absolute path or start with "~/"`,
      );
    }

    parsed.push({
      path: normalizeCanonicalPath(expanded, platform),
      match,
      ...(match === "subtree" && hasTrailingSeparator ? { isDirectory: true } : {}),
    });
  }
  return parsed;
}

export function validateConfigObject(
  raw: unknown,
  homeDir: string,
  platform: NodeJS.Platform = process.platform,
): ParsedSentinelConfig {
  if (!isPlainObject(raw)) {
    throw new Error("config root must be a JSON object");
  }
  // ADR-0005: Reject unknown keys so typos in deny rules fail closed instead of silently dropping rules
  assertOnlyAllowedKeys(raw, CONFIG_ALLOWED_KEYS, "config.json");

  if (raw.schemaVersion !== CURRENT_SCHEMA_VERSION) {
    throw new Error(
      `unsupported schemaVersion "${String(raw.schemaVersion)}" (expected ${CURRENT_SCHEMA_VERSION})`,
    );
  }

  const denyRead = parsePathRuleList(raw.denyRead, "denyRead", homeDir, platform);
  const denyWrite = parsePathRuleList(raw.denyWrite, "denyWrite", homeDir, platform);

  let denyDomains: string[] = [];
  if (raw.denyDomains !== undefined) {
    if (!Array.isArray(raw.denyDomains)) {
      throw new Error('"denyDomains" must be an array of domain patterns');
    }
    denyDomains = raw.denyDomains.map((item, idx) => {
      if (typeof item !== "string" || !isValidDenyDomainPattern(item)) {
        throw new Error(
          `"denyDomains[${idx}]" ("${String(item)}") must be an exact hostname, IP literal, or "*.domain" pattern`,
        );
      }
      return normalizeDenyDomainPattern(item);
    });
  }

  let disabledDefaultCredentialDirs: string[] = [];
  if (raw.disabledDefaultCredentialDirs !== undefined) {
    if (!Array.isArray(raw.disabledDefaultCredentialDirs)) {
      throw new Error('"disabledDefaultCredentialDirs" must be an array of strings');
    }
    disabledDefaultCredentialDirs = raw.disabledDefaultCredentialDirs.map((item, idx) => {
      if (typeof item !== "string" || !item.trim()) {
        throw new Error(`"disabledDefaultCredentialDirs[${idx}]" must be a non-empty string`);
      }
      return item.trim();
    });
  }

  let allowLocalBinding = false;
  if (raw.allowLocalBinding !== undefined) {
    if (typeof raw.allowLocalBinding !== "boolean") {
      throw new Error('"allowLocalBinding" must be a boolean');
    }
    allowLocalBinding = raw.allowLocalBinding;
  }

  let autoAllowSafeReadOnlyShellCommands = true;
  if (raw.autoAllowSafeReadOnlyShellCommands !== undefined) {
    if (typeof raw.autoAllowSafeReadOnlyShellCommands !== "boolean") {
      throw new Error('"autoAllowSafeReadOnlyShellCommands" must be a boolean');
    }
    autoAllowSafeReadOnlyShellCommands = raw.autoAllowSafeReadOnlyShellCommands;
  }

  let extraSafeReadOnlyShellCommands: string[] = [];
  if (raw.extraSafeReadOnlyShellCommands !== undefined) {
    if (!Array.isArray(raw.extraSafeReadOnlyShellCommands)) {
      throw new Error('"extraSafeReadOnlyShellCommands" must be an array of non-empty command strings');
    }
    extraSafeReadOnlyShellCommands = raw.extraSafeReadOnlyShellCommands.map((item, idx) => {
      if (typeof item !== "string" || !item.trim() || /[\r\n\0]/.test(item)) {
        throw new Error(
          `"extraSafeReadOnlyShellCommands[${idx}]" must be a single-line non-empty command string`,
        );
      }
      return item.trim();
    });
  }

  let auditLogEnabled = true;
  if (raw.auditLogEnabled !== undefined) {
    if (typeof raw.auditLogEnabled !== "boolean") {
      throw new Error('"auditLogEnabled" must be a boolean');
    }
    auditLogEnabled = raw.auditLogEnabled;
  }

  return {
    schemaVersion: CURRENT_SCHEMA_VERSION,
    denyRead,
    denyWrite,
    denyDomains,
    disabledDefaultCredentialDirs,
    allowLocalBinding,
    autoAllowSafeReadOnlyShellCommands,
    extraSafeReadOnlyShellCommands,
    auditLogEnabled,
  };
}

function validatePersistedGrantBase(
  raw: Record<string, unknown>,
  label: string,
): {
  readonly id: string;
  readonly mode: RestrictedPermissionMode;
  readonly grantedAt: string;
} {
  if (typeof raw.id !== "string" || !raw.id.trim()) {
    throw new Error(`${label}.id must be a non-empty string`);
  }
  if (raw.scope !== "permanent") {
    throw new Error(`${label}.scope must be "permanent"`);
  }
  if (!isRestrictedPermissionMode(raw.mode)) {
    throw new Error(`${label}.mode must be "read-only" or "workspace-write"`);
  }
  if (typeof raw.grantedAt !== "string" || Number.isNaN(Date.parse(raw.grantedAt))) {
    throw new Error(`${label}.grantedAt must be a valid ISO timestamp`);
  }
  return { id: raw.id, mode: raw.mode, grantedAt: raw.grantedAt };
}

function validatePersistedGrant(
  raw: unknown,
  label: string,
  platform: NodeJS.Platform,
): PersistedApprovalGrant {
  if (!isPlainObject(raw)) {
    throw new Error(`${label} must be an object`);
  }

  if (raw.kind === "file-write") {
    assertOnlyAllowedKeys(raw, FILE_WRITE_GRANT_ALLOWED_KEYS, label);
    const base = validatePersistedGrantBase(raw, label);
    const pathLib = getPathLib(platform);
    if (
      typeof raw.canonicalTarget !== "string" ||
      !raw.canonicalTarget.trim() ||
      raw.canonicalTarget.includes("\0") ||
      !pathLib.isAbsolute(raw.canonicalTarget)
    ) {
      throw new Error(`${label}.canonicalTarget must be a valid absolute path`);
    }

    return {
      ...base,
      kind: "file-write",
      scope: "permanent",
      canonicalTarget: normalizeCanonicalPath(raw.canonicalTarget, platform),
    };
  }

  if (raw.kind === "network") {
    assertOnlyAllowedKeys(raw, NETWORK_GRANT_ALLOWED_KEYS, label);
    const base = validatePersistedGrantBase(raw, label);
    if (typeof raw.host !== "string" || !isValidNetworkHost(raw.host)) {
      throw new Error(`${label}.host must be a valid hostname or IP address`);
    }
    if (!isValidNetworkPort(raw.port)) {
      throw new Error(`${label}.port must be an integer between 1 and 65535`);
    }

    return {
      ...base,
      kind: "network",
      scope: "permanent",
      host: normalizeNetworkHost(raw.host),
      port: raw.port,
    };
  }

  throw new Error(`${label}.kind "${String(raw.kind)}" is unsupported`);
}

export function validateApprovalsObject(
  raw: unknown,
  platform: NodeJS.Platform = process.platform,
): Record<ProjectKey, readonly PersistedApprovalGrant[]> {
  if (!isPlainObject(raw)) {
    throw new Error("approvals root must be a JSON object");
  }
  assertOnlyAllowedKeys(raw, APPROVALS_ROOT_ALLOWED_KEYS, "approvals.json");

  if (raw.schemaVersion !== CURRENT_SCHEMA_VERSION) {
    throw new Error(
      `unsupported schemaVersion "${String(raw.schemaVersion)}" (expected ${CURRENT_SCHEMA_VERSION})`,
    );
  }
  if (!isPlainObject(raw.projects)) {
    throw new Error('"projects" must be an object mapping ProjectKey to grant arrays');
  }

  const pathLib = getPathLib(platform);
  const projects: Record<ProjectKey, PersistedApprovalGrant[]> = {};

  for (const [rawKey, grantList] of Object.entries(raw.projects)) {
    if (!rawKey.trim() || rawKey.includes("\0") || !pathLib.isAbsolute(rawKey)) {
      throw new Error(`invalid ProjectKey "${rawKey}" in projects`);
    }
    if (!Array.isArray(grantList)) {
      throw new Error(`projects["${rawKey}"] must be an array`);
    }
    const normalizedKey = canonicalPathKey(rawKey, platform);
    const validated = grantList.map((entry, idx) =>
      validatePersistedGrant(entry, `projects["${rawKey}"][${idx}]`, platform),
    );
    projects[normalizedKey] = [...(projects[normalizedKey] ?? []), ...validated];
  }
  return projects;
}

export interface SentinelStoragePort {
  readonly configFilePath: string;
  readonly approvalsFilePath: string;
  loadConfig(): Promise<LoadConfigResult>;
  loadApprovals(): Promise<LoadApprovalsResult>;
  saveApprovals(projects: Record<ProjectKey, readonly PersistedApprovalGrant[]>): Promise<void>;
  resetConfig?(): Promise<{ readonly backupFilePath?: string }>;
}

export async function atomicWriteJsonFile(filePath: string, payload: unknown): Promise<void> {
  const dir = path.dirname(filePath);
  await mkdir(dir, { recursive: true });
  const tmpPath = path.join(dir, `${path.basename(filePath)}.tmp-${process.pid}-${randomUUID()}`);
  const serialized = `${JSON.stringify(payload, null, 2)}\n`;
  try {
    await writeFile(tmpPath, serialized, "utf-8");
    await rename(tmpPath, filePath);
  } catch (error) {
    await unlink(tmpPath).catch(() => {});
    throw error;
  }
}

async function readAndParseJson<T>(
  filePath: string,
  validate: (parsed: unknown) => T,
): Promise<
  | { readonly status: "absent" }
  | { readonly status: "ok"; readonly value: T }
  | { readonly status: "corrupted"; readonly error: string }
> {
  let rawText: string;
  try {
    rawText = await readFile(filePath, "utf-8");
  } catch (error) {
    if (isEnoent(error)) {
      return { status: "absent" };
    }
    return { status: "corrupted", error: formatError(error) };
  }

  try {
    const parsed = JSON.parse(rawText) as unknown;
    return { status: "ok", value: validate(parsed) };
  } catch (error) {
    return { status: "corrupted", error: formatError(error) };
  }
}

export class NodeSentinelStorage implements SentinelStoragePort {
  readonly configFilePath: string;
  readonly approvalsFilePath: string;
  private readonly homeDir: string;
  private readonly platform: NodeJS.Platform;

  constructor(
    sentinelHomeDir: string,
    homeDir: string,
    platform: NodeJS.Platform = process.platform,
  ) {
    const pathLib = getPathLib(platform);
    this.configFilePath = pathLib.join(sentinelHomeDir, "config.json");
    this.approvalsFilePath = pathLib.join(sentinelHomeDir, "approvals.json");
    this.homeDir = homeDir;
    this.platform = platform;
  }

  async loadConfig(): Promise<LoadConfigResult> {
    const res = await readAndParseJson(this.configFilePath, (parsed) =>
      validateConfigObject(parsed, this.homeDir, this.platform),
    );
    if (res.status === "absent") {
      return { status: "absent", filePath: this.configFilePath };
    }
    if (res.status === "corrupted") {
      return { status: "corrupted", filePath: this.configFilePath, error: res.error };
    }
    return { status: "ok", filePath: this.configFilePath, config: res.value };
  }

  async loadApprovals(): Promise<LoadApprovalsResult> {
    const res = await readAndParseJson(this.approvalsFilePath, (parsed) =>
      validateApprovalsObject(parsed, this.platform),
    );
    if (res.status === "absent") {
      return { status: "absent", filePath: this.approvalsFilePath, projects: {} };
    }
    if (res.status === "corrupted") {
      return {
        status: "corrupted",
        filePath: this.approvalsFilePath,
        projects: {},
        error: res.error,
      };
    }
    return { status: "ok", filePath: this.approvalsFilePath, projects: res.value };
  }

  async saveApprovals(
    projects: Record<ProjectKey, readonly PersistedApprovalGrant[]>,
  ): Promise<void> {
    await atomicWriteJsonFile(this.approvalsFilePath, {
      schemaVersion: CURRENT_SCHEMA_VERSION,
      projects,
    });
  }

  async resetConfig(): Promise<{ readonly backupFilePath?: string }> {
    const dir = path.dirname(this.configFilePath);
    await mkdir(dir, { recursive: true });

    let backupFilePath: string | undefined;
    try {
      const stamp = new Date().toISOString().replace(/[:.]/g, "-");
      const candidateBackup = path.join(
        dir,
        `${path.basename(this.configFilePath)}.corrupted-${stamp}-${randomUUID().slice(0, 8)}.bak`,
      );
      await copyFile(this.configFilePath, candidateBackup);
      backupFilePath = candidateBackup;
    } catch (error) {
      if (!isEnoent(error)) {
        throw error;
      }
    }

    await atomicWriteJsonFile(this.configFilePath, {
      schemaVersion: CURRENT_SCHEMA_VERSION,
    });
    return backupFilePath ? { backupFilePath } : {};
  }
}

export function buildStorageHealth(
  configResult: LoadConfigResult,
  approvalsResult: LoadApprovalsResult,
): StorageHealth {
  return {
    config:
      configResult.status === "corrupted"
        ? {
            status: "corrupted",
            filePath: configResult.filePath,
            error: configResult.error,
          }
        : {
            status: configResult.status,
            filePath: configResult.filePath,
          },
    approvals:
      approvalsResult.status === "corrupted"
        ? {
            status: "corrupted",
            filePath: approvalsResult.filePath,
            error: approvalsResult.error,
          }
        : {
            status: approvalsResult.status,
            filePath: approvalsResult.filePath,
          },
  };
}
