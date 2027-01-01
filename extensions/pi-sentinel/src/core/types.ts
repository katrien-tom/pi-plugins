export type PermissionMode = "read-only" | "workspace-write" | "full-access";

export type RestrictedPermissionMode = Exclude<PermissionMode, "full-access">;

export type ProjectKey = string;

export type FileOperationKind = "read" | "write";

export type ShellEntryKind = "bash" | "powershell" | "user-bash";

export type ShellProtectionMode = "os-sandbox" | "approval-only";

export interface ShellSandboxPolicy {
  readonly allowWrite: readonly string[];
  readonly denyRead: readonly string[];
  readonly denyWrite: readonly string[];
  readonly allowedDomains: readonly string[];
  readonly deniedDomains: readonly string[];
  readonly allowLocalBinding: boolean;
}

export interface ToolExecutionModeDecision {
  readonly effect: "allow-unrestricted" | "allow-restricted";
  readonly reason: string;
}

export type RuntimeExceptionEntry =
  | {
      readonly kind: "isolated-temp-dir";
      readonly baseDir: string;
    }
  | {
      readonly kind: "local-binding";
    };

export type ShellPolicyDecision =
  | {
      readonly effect: "allow-unrestricted";
      readonly reason: string;
    }
  | {
      readonly effect: "allow-sandboxed";
      readonly reason: string;
      readonly policy: ShellSandboxPolicy;
    }
  | {
      readonly effect: "deny";
      readonly reason: string;
    };

export type WorkspaceRootSource = "startup" | "manual";

export interface WorkspaceRoot {
  readonly canonicalPath: string;
  readonly source: WorkspaceRootSource;
}

export interface FileIdentity {
  readonly dev: bigint;
  readonly ino: bigint;
}

export interface PathPolicyRule {
  readonly path: string;
  readonly match: "exact" | "subtree";
  readonly isDirectory?: boolean;
}

export type PolicyDecision =
  | {
      readonly effect: "allow";
      readonly reason: string;
      readonly canonicalTarget: string;
      readonly expectedIdentity?: FileIdentity;
      readonly unrestricted?: boolean;
      readonly decisionSource?: "full-access" | "read" | "workspace" | "grant";
    }
  | {
      readonly effect: "ask";
      readonly reason: string;
      readonly canonicalTarget: string;
      readonly expectedIdentity?: FileIdentity;
    }
  | {
      readonly effect: "deny";
      readonly reason: string;
      readonly canonicalTarget?: string;
    };

export interface FileWriteApprovalGrant {
  readonly id: string;
  readonly kind: "file-write";
  readonly scope: "session" | "permanent";
  readonly mode: RestrictedPermissionMode;
  readonly canonicalTarget: string;
  readonly grantedAt: string;
}

export interface UnmanagedToolApprovalGrant {
  readonly id: string;
  readonly kind: "unmanaged-tool";
  readonly scope: "session";
  readonly mode: RestrictedPermissionMode;
  readonly toolName: string;
  readonly grantedAt: string;
}

export interface ShellWriteRootApprovalGrant {
  readonly id: string;
  readonly kind: "shell-write-root";
  readonly scope: "session";
  readonly mode: RestrictedPermissionMode;
  readonly canonicalRoot: string;
  readonly grantedAt: string;
}

export type ShellCommandPolicyDecision =
  | {
      readonly effect: "allow";
      readonly reason: string;
      readonly autoAllowedReadOnly?: boolean;
      readonly decisionSource?: "full-access" | "extra-readonly" | "auto-readonly" | "grant:session";
    }
  | {
      readonly effect: "ask";
      readonly reason: string;
      readonly normalizedCommand: string;
    }
  | {
      readonly effect: "deny";
      readonly reason: string;
    };

export interface ShellCommandApprovalGrant {
  readonly id: string;
  readonly kind: "shell-command";
  readonly scope: "session";
  readonly mode: RestrictedPermissionMode;
  readonly shell: "bash" | "powershell";
  readonly command: string;
  readonly grantedAt: string;
}

export interface NetworkApprovalGrant {
  readonly id: string;
  readonly kind: "network";
  readonly scope: "session" | "permanent";
  readonly mode: RestrictedPermissionMode;
  readonly host: string;
  readonly port: number;
  readonly grantedAt: string;
}

export type SessionApprovalGrant =
  | FileWriteApprovalGrant
  | UnmanagedToolApprovalGrant
  | ShellWriteRootApprovalGrant
  | ShellCommandApprovalGrant
  | NetworkApprovalGrant;

export interface NetworkPolicyDecision {
  readonly effect: "allow" | "ask" | "deny";
  readonly reason: string;
  readonly host: string;
  readonly port: number | undefined;
  readonly targetKey: string;
  readonly decisionSource?:
    | "full-access"
    | "grant"
    | "deny-rule"
    | "config-locked"
    | "invalid-target"
    | "ask";
}

export interface ShellWriteRootCandidate {
  readonly requestedPath: string;
  readonly canonicalRoot: string;
}

export type ShellWriteRootsEvaluation =
  | {
      readonly effect: "allow";
      readonly canonicalRoots: readonly string[];
    }
  | {
      readonly effect: "ask";
      readonly canonicalRoots: readonly string[];
      readonly rootsNeedingApproval: readonly ShellWriteRootCandidate[];
    }
  | {
      readonly effect: "deny";
      readonly reason: string;
    };

export interface UnmanagedToolDecision {
  readonly effect: "allow" | "ask" | "deny";
  readonly reason: string;
  readonly toolName: string;
  readonly decisionSource?: "full-access" | "grant:session" | "config-locked" | "ask";
}

export type PersistedFileWriteGrant = Omit<FileWriteApprovalGrant, "scope"> & {
  readonly scope: "permanent";
};

export type PersistedNetworkGrant = Omit<NetworkApprovalGrant, "scope"> & {
  readonly scope: "permanent";
};

export type PersistedApprovalGrant = PersistedFileWriteGrant | PersistedNetworkGrant;

export type FileLoadHealth =
  | {
      readonly status: "ok" | "absent";
      readonly filePath: string;
    }
  | {
      readonly status: "corrupted";
      readonly filePath: string;
      readonly error: string;
    };

export interface StorageHealth {
  readonly config: FileLoadHealth;
  readonly approvals: FileLoadHealth;
}

export interface ApprovalPromptOptions {
  readonly signal?: AbortSignal;
  readonly timeout?: number;
  readonly blockedKind?: "permission";
}

export interface ApprovalUiPort {
  readonly hasUI: boolean;
  select(
    title: string,
    options: readonly string[],
    opts?: ApprovalPromptOptions,
  ): Promise<string | undefined>;
  confirm(
    title: string,
    message: string,
    opts?: ApprovalPromptOptions,
  ): Promise<boolean>;
}

export interface FileStatInfo {
  readonly isSymbolicLink: boolean;
  readonly isDirectory: boolean;
  readonly isFile: boolean;
  readonly isSpecialDevice: boolean;
  readonly nlink: bigint;
  readonly dev: bigint;
  readonly ino: bigint;
}

export interface DirEntryInfo {
  readonly name: string;
  readonly isDirectory: boolean;
  readonly isFile: boolean;
  readonly isSymbolicLink: boolean;
}

export interface FileSystemPort {
  realpath(targetPath: string): Promise<string>;
  lstat(targetPath: string): Promise<FileStatInfo>;
  access(targetPath: string, mode: number): Promise<void>;
  readFile(targetPath: string): Promise<Buffer>;
  writeFile(targetPath: string, content: string): Promise<void>;
  readFileSafe(canonicalTarget: string, expectedIdentity?: FileIdentity): Promise<Buffer>;
  writeFileSafe(
    canonicalTarget: string,
    content: string,
    expectedIdentity?: FileIdentity,
  ): Promise<void>;
  mkdir(dirPath: string): Promise<void>;
  readdirWithTypes(dirPath: string): Promise<readonly DirEntryInfo[]>;
}

export class PermissionDeniedError extends Error {
  readonly decision: PolicyDecision;

  constructor(decision: PolicyDecision) {
    super(decision.reason);
    this.name = "PermissionDeniedError";
    this.decision = decision;
  }
}
