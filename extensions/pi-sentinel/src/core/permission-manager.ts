import { ApprovalGrantStore, formatApprovalGrantTarget } from "./approval-grant-store.ts";
import {
  formatHostPort,
  matchesDomainDenyRule,
  validateNetworkHostPort,
} from "./network-utils.ts";
import {
  canonicalPathKey,
  expandHomePath,
  getDangerousDevicePathReason,
  getPathLib,
  isEnoent,
  isPathWithinRoot,
  normalizeCanonicalPath,
  resolveCanonicalPath,
  resolveExistingDirectoryRoot,
  resolveTargetPath,
  sameCanonicalPath,
} from "./path-utils.ts";
import {
  classifySafeReadOnlyShellCommand,
  extractCandidatePathsFromArgs,
} from "./safe-shell-command.ts";
import {
  buildStorageHealth,
  type LoadApprovalsResult,
  type LoadConfigResult,
  type SentinelStoragePort,
} from "./storage.ts";
import {
  type FileIdentity,
  type FileOperationKind,
  type FileSystemPort,
  type FileWriteApprovalGrant,
  type NetworkApprovalGrant,
  type NetworkPolicyDecision,
  type PathPolicyRule,
  PermissionDeniedError,
  type PermissionMode,
  type PersistedApprovalGrant,
  type PersistedFileWriteGrant,
  type PersistedNetworkGrant,
  type PolicyDecision,
  type ProjectKey,
  type RestrictedPermissionMode,
  type SessionApprovalGrant,
  type ShellCommandApprovalGrant,
  type ShellCommandPolicyDecision,
  type ShellEntryKind,
  type ShellPolicyDecision,
  type ShellWriteRootApprovalGrant,
  type ShellWriteRootCandidate,
  type ShellWriteRootsEvaluation,
  type StorageHealth,
  type ToolExecutionModeDecision,
  type UnmanagedToolApprovalGrant,
  type UnmanagedToolDecision,
  type WorkspaceRoot,
} from "./types.ts";
import type { WorkspaceManager } from "./workspace-manager.ts";

export { formatApprovalGrantTarget };

export const DEFAULT_CREDENTIAL_DIR_NAMES = [".ssh", ".gnupg", ".aws", ".kube"] as const;

export interface DefaultProtectionInput {
  readonly pluginRootDir: string;
  readonly sentinelHomeDir: string;
  readonly homeDir: string;
  readonly disabledDefaultCredentialDirs?: readonly string[];
  readonly platform?: NodeJS.Platform;
}

export interface DefaultProtectionPaths {
  readonly hardProtectedPaths: readonly string[];
  readonly hardProtectedShellDenyReadPaths: readonly string[];
  readonly denyPolicyPaths: readonly string[];
}

export function buildDefaultProtectionPaths(input: DefaultProtectionInput): DefaultProtectionPaths {
  const platform = input.platform ?? process.platform;
  const pathLib = getPathLib(platform);

  const disabledNames = new Set<string>();
  const disabledCanonicalKeys = new Set<string>();
  for (const rawEntry of input.disabledDefaultCredentialDirs ?? []) {
    const trimmed = rawEntry.trim();
    if (!trimmed) continue;
    disabledNames.add(trimmed.toLowerCase());
    const expanded = expandHomePath(trimmed, input.homeDir, platform);
    if (pathLib.isAbsolute(expanded)) {
      disabledCanonicalKeys.add(canonicalPathKey(expanded, platform));
    }
  }

  // Hard-Protected Paths are NEVER affected by disabledDefaultCredentialDirs
  const normalizedPluginRoot = normalizeCanonicalPath(input.pluginRootDir, platform);
  const normalizedSentinelHome = normalizeCanonicalPath(input.sentinelHomeDir, platform);
  const hardProtectedPaths = [normalizedPluginRoot, normalizedSentinelHome];
  const hardProtectedShellDenyReadPaths = [normalizedSentinelHome];

  const denyPolicyPaths = DEFAULT_CREDENTIAL_DIR_NAMES.filter((dirName) => {
    const fullPath = normalizeCanonicalPath(pathLib.join(input.homeDir, dirName), platform);
    const fullKey = canonicalPathKey(fullPath, platform);
    return !disabledNames.has(dirName.toLowerCase()) && !disabledCanonicalKeys.has(fullKey);
  }).map((dirName) => normalizeCanonicalPath(pathLib.join(input.homeDir, dirName), platform));

  return {
    hardProtectedPaths,
    hardProtectedShellDenyReadPaths,
    denyPolicyPaths,
  };
}

export interface PermissionManagerOptions {
  readonly workspaceManager: WorkspaceManager;
  readonly fsPort: FileSystemPort;
  readonly pluginRootDir: string;
  readonly sentinelHomeDir: string;
  readonly homeDir: string;
  readonly storage?: SentinelStoragePort;
  readonly initialMode?: PermissionMode;
  readonly platform?: NodeJS.Platform;
}

export class PermissionManager {
  private mode: PermissionMode;
  private readonly workspaceManager: WorkspaceManager;
  private readonly fsPort: FileSystemPort;
  private readonly storage: SentinelStoragePort | undefined;
  private readonly pluginRootDir: string;
  private readonly sentinelHomeDir: string;
  private readonly homeDir: string;
  private readonly platform: NodeJS.Platform;
  private readonly grantStore: ApprovalGrantStore;

  private hardProtectedPaths: string[] = [];
  private hardProtectedShellDenyReadPaths: string[] = [];
  private denyReadRules: PathPolicyRule[] = [];
  private denyWriteRules: PathPolicyRule[] = [];
  private denyDomains: string[] = [];
  private allowLocalBinding = false;
  private autoAllowSafeReadOnlyShellCommands = true;
  private extraSafeReadOnlyShellCommands: string[] = [];
  private auditLogEnabled = true;

  private policyVersion = 1;
  private invalidationVersion = 1;
  private initialized = false;
  private storageHealth: StorageHealth;

  constructor(options: PermissionManagerOptions) {
    this.workspaceManager = options.workspaceManager;
    this.fsPort = options.fsPort;
    this.storage = options.storage;
    this.pluginRootDir = options.pluginRootDir;
    this.sentinelHomeDir = options.sentinelHomeDir;
    this.homeDir = options.homeDir;
    this.platform = options.platform ?? process.platform;
    this.mode = options.initialMode ?? "workspace-write";

    const defaults = buildDefaultProtectionPaths({
      pluginRootDir: this.pluginRootDir,
      sentinelHomeDir: this.sentinelHomeDir,
      homeDir: this.homeDir,
      platform: this.platform,
    });
    this.hardProtectedPaths = [...defaults.hardProtectedPaths];
    this.hardProtectedShellDenyReadPaths = [...defaults.hardProtectedShellDenyReadPaths];
    const defaultDenyRules: PathPolicyRule[] = defaults.denyPolicyPaths.map((p) => ({
      path: p,
      match: "subtree",
      isDirectory: true,
    }));
    this.denyReadRules = [...defaultDenyRules];
    this.denyWriteRules = [...defaultDenyRules];

    const defaultPaths = this.defaultStoragePaths();
    this.storageHealth = {
      config: { status: "absent", filePath: defaultPaths.configFilePath },
      approvals: { status: "absent", filePath: defaultPaths.approvalsFilePath },
    };

    this.grantStore = new ApprovalGrantStore({
      storage: this.storage,
      platform: this.platform,
      onApprovalsHealthChanged: (approvals) => {
        this.storageHealth = { ...this.storageHealth, approvals };
      },
      onApprovalsCorruptedDuringMutation: () => {
        this.invalidateActiveAuthorizations();
      },
    });
  }

  private defaultStoragePaths(): { configFilePath: string; approvalsFilePath: string } {
    const pathLib = getPathLib(this.platform);
    return {
      configFilePath:
        this.storage?.configFilePath ?? pathLib.join(this.sentinelHomeDir, "config.json"),
      approvalsFilePath:
        this.storage?.approvalsFilePath ?? pathLib.join(this.sentinelHomeDir, "approvals.json"),
    };
  }

  private getConfigLockedReason(scopeMessage: string, prefix = "Permission denied"): string | undefined {
    if (this.storageHealth.config.status !== "corrupted") {
      return undefined;
    }
    return `${prefix}: user config "${this.storageHealth.config.filePath}" is corrupted (${this.storageHealth.config.error}); ${scopeMessage}`;
  }

  isLocalBindingAllowed(): boolean {
    return this.allowLocalBinding;
  }

  isAutoAllowSafeReadOnlyShellCommandsEnabled(): boolean {
    return this.autoAllowSafeReadOnlyShellCommands;
  }

  getExtraSafeReadOnlyShellCommands(): readonly string[] {
    return [...this.extraSafeReadOnlyShellCommands];
  }

  isAuditLogEnabled(): boolean {
    return this.auditLogEnabled;
  }

  getMode(): PermissionMode {
    return this.mode;
  }

  setMode(nextMode: PermissionMode): void {
    if (this.mode === nextMode) {
      return;
    }
    this.mode = nextMode;
    if (nextMode === "read-only") {
      // Switching to a stricter mode never inherits conflicting session grants
      this.grantStore.pruneNonReadOnlySessionGrants();
    }
    this.invalidateActiveAuthorizations();
  }

  resetSessionState(): void {
    this.mode = "workspace-write";
    this.workspaceManager.resetManualRoots();
    this.grantStore.clearSessionGrants();
    this.invalidateActiveAuthorizations();
  }

  async bootstrap(startupCwd?: string): Promise<void> {
    await this.workspaceManager.initialize(startupCwd);
    await this.initialize();
  }

  async handleSessionStart(params: {
    readonly reason: string;
    readonly cwd?: string;
    readonly currentCwd: string;
  }): Promise<{ readonly cwd: string; readonly cwdChanged: boolean }> {
    const cwdChanged = Boolean(params.cwd && params.cwd !== params.currentCwd);
    const nextCwd = cwdChanged && params.cwd ? params.cwd : params.currentCwd;
    if (params.reason !== "startup") {
      // Reset session state and bump PolicyVersion synchronously before awaiting I/O
      this.resetSessionState();
    }
    if (cwdChanged) {
      await this.workspaceManager.initialize(nextCwd);
    }
    if (params.reason !== "startup") {
      await this.initialize();
    } else if (cwdChanged) {
      this.clearSessionGrants();
    }
    return { cwd: nextCwd, cwdChanged };
  }

  getPolicyVersion(): number {
    return this.policyVersion;
  }

  getInvalidationVersion(): number {
    return this.invalidationVersion;
  }

  getProjectKey(): ProjectKey {
    return this.workspaceManager.getProjectKey();
  }

  getWorkspaceRoots(): readonly string[] {
    return this.workspaceManager.getRoots().map((r) => r.canonicalPath);
  }

  getWorkspaceRootEntries(): readonly WorkspaceRoot[] {
    return this.workspaceManager.getRoots();
  }

  private findOverlappingHardProtectedPath(
    canonicalDir: string,
    activeHardProtected: readonly string[],
  ): string | undefined {
    for (const protectedRoot of activeHardProtected) {
      if (
        isPathWithinRoot(canonicalDir, protectedRoot, this.platform) ||
        isPathWithinRoot(protectedRoot, canonicalDir, this.platform)
      ) {
        return protectedRoot;
      }
    }
    return undefined;
  }

  async previewWorkspaceRoot(
    rawPath: string,
    cwd: string,
  ): Promise<{ readonly canonicalPath: string; readonly resolvedViaLink: boolean }> {
    const expanded = expandHomePath(rawPath, this.homeDir, this.platform);
    const candidate = await this.workspaceManager.resolveCandidateManualRoot(expanded, cwd);
    const activeHardProtected = await this.resolveRootCandidates(this.hardProtectedPaths);
    const overlapping = this.findOverlappingHardProtectedPath(
      candidate.canonicalPath,
      activeHardProtected,
    );
    if (overlapping) {
      throw new PermissionDeniedError({
        effect: "deny",
        reason: `拒绝添加目录 "${candidate.canonicalPath}"：该目录与 Hard-Protected Path ("${overlapping}") 重叠或覆盖硬保护位置。`,
        canonicalTarget: candidate.canonicalPath,
      });
    }
    return candidate;
  }

  async addWorkspaceRoot(rawPath: string, cwd: string): Promise<WorkspaceRoot> {
    const candidate = await this.previewWorkspaceRoot(rawPath, cwd);
    const added = this.workspaceManager.addResolvedManualRoot(candidate.canonicalPath);
    this.invalidateActiveAuthorizations();
    return added;
  }

  async removeWorkspaceRoot(
    rawPath: string,
    cwd: string,
  ): Promise<{
    readonly removed: WorkspaceRoot;
    readonly remainingGrantsUnderRoot: readonly (SessionApprovalGrant | PersistedApprovalGrant)[];
  }> {
    const expanded = expandHomePath(rawPath, this.homeDir, this.platform);
    const removed = await this.workspaceManager.removeManualRoot(expanded, cwd);
    this.invalidateActiveAuthorizations();

    const remainingGrantsUnderRoot = this.grantStore.findGrantsUnderRoot(
      this.getProjectKey(),
      removed.canonicalPath,
    );
    return { removed, remainingGrantsUnderRoot };
  }

  async validateRemovableWorkspaceRoot(rawPath: string, cwd: string): Promise<WorkspaceRoot> {
    const expanded = expandHomePath(rawPath, this.homeDir, this.platform);
    return this.workspaceManager.resolveRemovableManualRoot(expanded, cwd);
  }

  hasGrantById(grantId: string): boolean {
    return this.grantStore.hasGrantById(this.getProjectKey(), grantId);
  }

  listActiveSessionShellWriteRoots(): readonly ShellWriteRootApprovalGrant[] {
    return this.grantStore.listActiveSessionShellWriteRoots((m) => this.isGrantModeCompatible(m));
  }

  listCurrentProjectGrants(): {
    readonly projectKey: ProjectKey;
    readonly session: readonly SessionApprovalGrant[];
    readonly permanent: readonly PersistedApprovalGrant[];
  } {
    return this.grantStore.listCurrentProjectGrants(this.getProjectKey());
  }

  async revokeGrantById(
    grantId: string,
  ): Promise<
    | { readonly revoked: false }
    | {
        readonly revoked: true;
        readonly scope: "session" | "permanent";
        readonly grant: SessionApprovalGrant | PersistedApprovalGrant;
      }
  > {
    const result = await this.grantStore.revokeGrantById(this.getProjectKey(), grantId);
    if (result.revoked) {
      this.invalidateActiveAuthorizations();
    }
    return result;
  }

  async clearPermanentGrantsForCurrentProject(): Promise<number> {
    const removedCount = await this.grantStore.clearPermanentGrantsForProject(
      this.getProjectKey(),
    );
    this.invalidateActiveAuthorizations();
    return removedCount;
  }

  getStorageHealth(): StorageHealth {
    return this.storageHealth;
  }

  isConfigLocked(): boolean {
    return this.storageHealth.config.status === "corrupted";
  }

  async reloadConfig(): Promise<StorageHealth> {
    await this.initialize();
    return this.storageHealth;
  }

  async resetConfig(): Promise<{
    readonly backupFilePath?: string;
    readonly storageHealth: StorageHealth;
  }> {
    if (!this.storage?.resetConfig) {
      throw new Error("当前存储后端不支持重置 config.json。");
    }
    const { backupFilePath } = await this.storage.resetConfig();
    await this.initialize();
    return {
      ...(backupFilePath ? { backupFilePath } : {}),
      storageHealth: this.storageHealth,
    };
  }

  /**
   * Records a purely additive grant: increments PolicyVersion so queued approvals re-evaluate,
   * without invalidating unrelated in-flight authorizations that were already granted.
   */
  private recordAdditiveGrant(): void {
    this.policyVersion += 1;
  }

  /**
   * Records a policy tightening, revocation, mode/workspace change, or config reload:
   * increments both PolicyVersion and invalidationVersion so pending/in-flight decisions are invalidated.
   */
  private invalidateActiveAuthorizations(): void {
    this.policyVersion += 1;
    this.invalidationVersion += 1;
  }

  private requireRestrictedMode(action: string, canonicalTarget?: string): RestrictedPermissionMode {
    if (this.mode === "full-access") {
      throw new PermissionDeniedError({
        effect: "deny",
        reason: `Permission denied: cannot ${action} in full-access mode.`,
        ...(canonicalTarget ? { canonicalTarget } : {}),
      });
    }
    return this.mode;
  }

  assertCanSavePermanentApproval(canonicalTarget: string): void {
    const configLockedReason = this.getConfigLockedReason(
      "cannot save permanent approval while config is corrupted.",
    );
    if (configLockedReason) {
      throw new PermissionDeniedError({
        effect: "deny",
        reason: configLockedReason,
        canonicalTarget,
      });
    }
    if (this.storageHealth.approvals.status === "corrupted") {
      throw new PermissionDeniedError({
        effect: "deny",
        reason: `Permission denied: cannot save permanent approval because "${this.storageHealth.approvals.filePath}" is corrupted (${this.storageHealth.approvals.error}); fix or clear it before saving new permanent grants.`,
        canonicalTarget,
      });
    }
  }

  grantSessionFileWrite(canonicalTarget: string): FileWriteApprovalGrant {
    const restrictedMode = this.requireRestrictedMode("grant session file write", canonicalTarget);
    const grant = this.grantStore.grantSessionFileWrite(canonicalTarget, restrictedMode);
    this.recordAdditiveGrant();
    return grant;
  }

  async grantPermanentFileWrite(canonicalTarget: string): Promise<PersistedFileWriteGrant> {
    const normalized = normalizeCanonicalPath(canonicalTarget, this.platform);
    const targetKey = canonicalPathKey(normalized, this.platform);
    const restrictedMode = this.requireRestrictedMode("save permanent approval", canonicalTarget);
    this.assertCanSavePermanentApproval(canonicalTarget);

    const grant = await this.grantStore.upsertPermanentGrant({
      projectKey: this.getProjectKey(),
      mode: restrictedMode,
      actionLabel: "保存永久授权",
      targetLabel: canonicalTarget,
      matchesExisting: (g) =>
        g.kind === "file-write" &&
        canonicalPathKey(g.canonicalTarget, this.platform) === targetKey &&
        g.mode === restrictedMode,
      buildGrant: (seq) => ({
        id: `perm-fw-${Date.now()}-${seq}`,
        kind: "file-write",
        scope: "permanent",
        mode: restrictedMode,
        canonicalTarget: normalized,
        grantedAt: new Date().toISOString(),
      }),
    });
    this.recordAdditiveGrant();
    return grant;
  }

  grantSessionUnmanagedTool(toolName: string): UnmanagedToolApprovalGrant {
    const restrictedMode = this.requireRestrictedMode("grant session unmanaged tool approval");
    const grant = this.grantStore.grantSessionUnmanagedTool(toolName, restrictedMode);
    this.recordAdditiveGrant();
    return grant;
  }

  grantSessionShellWriteRoot(canonicalRoot: string): ShellWriteRootApprovalGrant {
    const restrictedMode = this.requireRestrictedMode(
      "grant session shell writeRoot approval",
      canonicalRoot,
    );
    // Strictly scoped to Shell; never added to WorkspaceManager so file tools stay unaffected.
    const grant = this.grantStore.grantSessionShellWriteRoot(canonicalRoot, restrictedMode);
    this.recordAdditiveGrant();
    return grant;
  }

  grantSessionShellCommand(
    shell: "bash" | "powershell",
    normalizedCommand: string,
  ): ShellCommandApprovalGrant {
    const restrictedMode = this.requireRestrictedMode("grant session shell command approval");
    const grant = this.grantStore.grantSessionShellCommand(shell, normalizedCommand, restrictedMode);
    this.recordAdditiveGrant();
    return grant;
  }

  async evaluateUnsandboxedShellCommand(
    shell: "bash" | "powershell",
    rawCommand: string,
    cwd: string,
  ): Promise<ShellCommandPolicyDecision> {
    if (this.mode === "full-access") {
      return {
        effect: "allow",
        reason: `Shell tool "${shell}" allowed without restriction in full-access mode.`,
        decisionSource: "full-access",
      };
    }

    const lockedReason = this.getConfigLockedReason(
      `Restricted Mode shell "${shell}" is locked fail-closed until fixed.`,
    );
    if (lockedReason) {
      return { effect: "deny", reason: lockedReason };
    }

    const trimmed = rawCommand.trim();
    if (!trimmed) {
      return {
        effect: "ask",
        reason: `Approval required: empty or whitespace-only "${shell}" command.`,
        normalizedCommand: trimmed,
      };
    }

    if (this.extraSafeReadOnlyShellCommands.includes(trimmed)) {
      return {
        effect: "allow",
        reason: "Allowed by user-configured extraSafeReadOnlyShellCommands.",
        autoAllowedReadOnly: true,
        decisionSource: "extra-readonly",
      };
    }

    if (this.autoAllowSafeReadOnlyShellCommands) {
      const check = classifySafeReadOnlyShellCommand(trimmed);
      if (check.safe) {
        const candidatePaths = [
          cwd,
          ...extractCandidatePathsFromArgs(check.args ?? [], cwd, this.homeDir, this.platform, {
            ...(check.inspectsFiles ? { includeBareArgs: true } : {}),
          }),
        ];
        let touchesProtectedPath = false;
        const activeProtected = check.recursiveInspection
          ? [
              ...(await this.resolveRootCandidates(this.hardProtectedPaths)),
              ...(await this.resolveRuleCandidates(this.denyReadRules)).map((r) => r.path),
            ]
          : [];

        for (const candidate of candidatePaths) {
          if (await this.checkPathDenied(candidate, cwd, "read")) {
            touchesProtectedPath = true;
            break;
          }
          if (check.recursiveInspection) {
            try {
              const resolvedCandidate = await resolveTargetPath(
                candidate,
                cwd,
                this.fsPort,
                this.platform,
              );
              if (
                activeProtected.some((protectedPath) =>
                  isPathWithinRoot(protectedPath, resolvedCandidate, this.platform),
                )
              ) {
                touchesProtectedPath = true;
                break;
              }
            } catch {
              // Non-path positional arguments (e.g. search pattern token in `rg foo src`) are ignored here
            }
          }
        }
        if (!touchesProtectedPath) {
          return {
            effect: "allow",
            reason: `Auto-allowed safe read-only command (${check.reason}).`,
            autoAllowedReadOnly: true,
            decisionSource: "auto-readonly",
          };
        }
      }
    }

    if (
      this.grantStore.hasMatchingSessionShellCommand(shell, trimmed, (m) =>
        this.isGrantModeCompatible(m),
      )
    ) {
      return {
        effect: "allow",
        reason: `Allowed by session exact-command Approval Grant for "${shell}".`,
        decisionSource: "grant:session",
      };
    }

    return {
      effect: "ask",
      reason: `Approval required: "${shell}" runs without an OS sandbox in ${this.mode} mode.`,
      normalizedCommand: trimmed,
    };
  }

  evaluateSearchExecution(): ToolExecutionModeDecision {
    if (this.mode === "full-access") {
      return {
        effect: "allow-unrestricted",
        reason: "Search tool allowed without restriction in full-access mode.",
      };
    }
    return {
      effect: "allow-restricted",
      reason: `Search tool uses safe Node.js traversal in ${this.mode} mode.`,
    };
  }

  evaluateFileToolExecution(tool: "read" | "write" | "edit"): ToolExecutionModeDecision {
    if (this.mode === "full-access") {
      return {
        effect: "allow-unrestricted",
        reason: `File tool "${tool}" allowed without plugin restrictions in full-access mode.`,
      };
    }
    return {
      effect: "allow-restricted",
      reason: `File tool "${tool}" guarded by Pi Sentinel in ${this.mode} mode.`,
    };
  }

  async evaluateShellWriteRoots(
    rawRoots: readonly string[],
    cwd: string,
  ): Promise<ShellWriteRootsEvaluation> {
    if (this.mode === "full-access") {
      return { effect: "allow", canonicalRoots: [] };
    }

    const lockedReason = this.getConfigLockedReason(
      "Shell writeRoots are blocked fail-closed in Restricted Mode until fixed.",
    );
    if (lockedReason) {
      return { effect: "deny", reason: lockedReason };
    }

    const activeHardProtected = await this.resolveRootCandidates(this.hardProtectedPaths);
    const activeDenyWriteRules = await this.resolveRuleCandidates(this.denyWriteRules);

    const seenKeys = new Set<string>();
    const canonicalRoots: string[] = [];
    const rootsNeedingApproval: ShellWriteRootCandidate[] = [];

    for (const rawEntry of rawRoots) {
      const trimmed = rawEntry.trim();
      if (!trimmed) {
        return {
          effect: "deny",
          reason: "Permission denied: shell writeRoots entries must be non-empty directory paths.",
        };
      }

      const expanded = expandHomePath(trimmed, this.homeDir, this.platform);
      const resolved = await resolveExistingDirectoryRoot(expanded, cwd, this.fsPort, this.platform);
      if (!resolved.ok) {
        if (resolved.kind === "dangerous-device") {
          return {
            effect: "deny",
            reason: `Permission denied: ${resolved.detail}.`,
          };
        }
        if (resolved.kind === "not-directory") {
          return {
            effect: "deny",
            reason: `Permission denied: shell writeRoot "${resolved.canonicalPath ?? trimmed}" must be an existing directory.`,
          };
        }
        return {
          effect: "deny",
          reason: `Permission denied: shell writeRoot "${trimmed}" does not exist or cannot be resolved (${resolved.detail}).`,
        };
      }

      const canonicalRoot = resolved.canonicalPath;

      const overlappingProtected = this.findOverlappingHardProtectedPath(
        canonicalRoot,
        activeHardProtected,
      );
      if (overlappingProtected) {
        return {
          effect: "deny",
          reason: `Permission denied: shell writeRoot "${canonicalRoot}" overlaps Hard-Protected Path ("${overlappingProtected}").`,
        };
      }

      for (const rule of activeDenyWriteRules) {
        if (this.matchesPathRule(canonicalRoot, rule)) {
          return {
            effect: "deny",
            reason: `Permission denied: shell writeRoot "${canonicalRoot}" matches deny Policy Rule ("${rule.path}").`,
          };
        }
      }

      const key = canonicalPathKey(canonicalRoot, this.platform);
      if (seenKeys.has(key)) {
        continue;
      }
      seenKeys.add(key);
      canonicalRoots.push(canonicalRoot);

      // Workspace covers writeRoots in workspace-write mode only (never in read-only).
      // File-level grants NEVER satisfy directory-level Shell writeRoots.
      const coveredByWorkspace =
        this.mode === "workspace-write" && this.workspaceManager.isWithinWorkspace(canonicalRoot);
      const coveredBySessionShellGrant = this.grantStore.hasMatchingSessionShellWriteRoot(
        canonicalRoot,
        (m) => this.isGrantModeCompatible(m),
      );

      if (!coveredByWorkspace && !coveredBySessionShellGrant) {
        rootsNeedingApproval.push({
          requestedPath: trimmed,
          canonicalRoot,
        });
      }
    }

    if (rootsNeedingApproval.length === 0) {
      return { effect: "allow", canonicalRoots };
    }
    return { effect: "ask", canonicalRoots, rootsNeedingApproval };
  }

  evaluateShellExecution(
    shell: ShellEntryKind,
    temporaryWriteRoots: readonly string[] = [],
  ): ShellPolicyDecision {
    if (this.mode === "full-access") {
      return {
        effect: "allow-unrestricted",
        reason: `Shell entry "${shell}" allowed without sandbox in full-access mode.`,
      };
    }

    const lockedReason = this.getConfigLockedReason(
      `Restricted Mode shell "${shell}" is locked fail-closed until fixed.`,
    );
    if (lockedReason) {
      return { effect: "deny", reason: lockedReason };
    }

    const dedupePaths = (paths: readonly string[]): string[] => {
      const seen = new Set<string>();
      const result: string[] = [];
      for (const p of paths) {
        const key = canonicalPathKey(p, this.platform);
        if (!seen.has(key)) {
          seen.add(key);
          result.push(p);
        }
      }
      return result;
    };

    const dedupeDenyPaths = (
      entries: readonly { readonly path: string; readonly isDirectory?: boolean }[],
    ): string[] => {
      const seen = new Set<string>();
      const result: string[] = [];
      for (const entry of entries) {
        const key = canonicalPathKey(entry.path, this.platform);
        if (!seen.has(key)) {
          seen.add(key);
          result.push(entry.path);
        }
      }
      return result;
    };

    const sessionShellRoots = this.listActiveSessionShellWriteRoots().map((g) => g.canonicalRoot);

    const allowWrite =
      this.mode === "workspace-write"
        ? dedupePaths([...this.getWorkspaceRoots(), ...sessionShellRoots, ...temporaryWriteRoots])
        : dedupePaths([...sessionShellRoots, ...temporaryWriteRoots]);
    // Keep pluginRootDir in Shell denyWrite (anti-tamper) while omitting it from Shell denyRead:
    // vendored POSIX SRT runtime helpers (Linux apply-seccomp, srt-proxy-agent.jar) live under
    // pluginRootDir/node_modules and must stay readable/executable to the sandbox itself.
    // sentinelHomeDir (user config and approvals) stays in both denyRead and denyWrite, and
    // built-in file/search tools continue to block all Hard-Protected Paths for reads and writes.
    const hardProtectedShellReadEntries = this.hardProtectedShellDenyReadPaths.map((p) => ({
      path: p,
      isDirectory: true,
    }));
    const hardProtectedWriteEntries = this.hardProtectedPaths.map((p) => ({
      path: p,
      isDirectory: true,
    }));
    const denyRead = dedupeDenyPaths([...hardProtectedShellReadEntries, ...this.denyReadRules]);
    const denyWrite = dedupeDenyPaths([...hardProtectedWriteEntries, ...this.denyWriteRules]);

    return {
      effect: "allow-sandboxed",
      reason:
        this.mode === "read-only"
          ? `Sandboxed shell "${shell}" running in read-only mode (no default project write roots).`
          : `Sandboxed shell "${shell}" running in workspace-write mode.`,
      policy: {
        allowWrite,
        denyRead,
        denyWrite,
        allowedDomains: [],
        deniedDomains: [...this.denyDomains],
        allowLocalBinding: this.allowLocalBinding,
      },
    };
  }

  evaluateUnmanagedTool(toolName: string): UnmanagedToolDecision {
    if (this.mode === "full-access") {
      return {
        effect: "allow",
        reason: "Allowed in full-access mode.",
        toolName,
        decisionSource: "full-access",
      };
    }

    const lockedReason = this.getConfigLockedReason(
      `UnmanagedTool "${toolName}" is blocked fail-closed in Restricted Mode until fixed.`,
    );
    if (lockedReason) {
      return { effect: "deny", reason: lockedReason, toolName, decisionSource: "config-locked" };
    }

    if (
      this.grantStore.hasMatchingSessionUnmanagedTool(toolName, (m) =>
        this.isGrantModeCompatible(m),
      )
    ) {
      return {
        effect: "allow",
        reason: `Allowed by session Approval Grant for UnmanagedTool "${toolName}".`,
        toolName,
        decisionSource: "grant:session",
      };
    }

    return {
      effect: "ask",
      reason: `Approval required: UnmanagedTool "${toolName}" is not sandboxed in ${this.mode} mode.`,
      toolName,
      decisionSource: "ask",
    };
  }

  clearSessionGrants(): void {
    this.grantStore.clearSessionGrants();
    this.invalidateActiveAuthorizations();
  }

  private isGrantModeCompatible(grantMode: RestrictedPermissionMode): boolean {
    if (this.mode === "read-only") {
      return grantMode === "read-only";
    }
    return grantMode === "workspace-write" || grantMode === "read-only";
  }

  grantSessionNetworkAccess(rawHost: string, rawPort: number): NetworkApprovalGrant {
    const validated = validateNetworkHostPort(rawHost, rawPort);
    if (!validated) {
      throw new PermissionDeniedError({
        effect: "deny",
        reason: `Permission denied: invalid network target "${rawHost}:${String(rawPort)}".`,
      });
    }
    const restrictedMode = this.requireRestrictedMode(
      "grant session network approval",
      validated.targetKey,
    );
    const grant = this.grantStore.grantSessionNetwork(
      validated.host,
      validated.port,
      validated.targetKey,
      restrictedMode,
    );
    this.recordAdditiveGrant();
    return grant;
  }

  async grantPermanentNetworkAccess(
    rawHost: string,
    rawPort: number,
  ): Promise<PersistedNetworkGrant> {
    const validated = validateNetworkHostPort(rawHost, rawPort);
    if (!validated) {
      throw new PermissionDeniedError({
        effect: "deny",
        reason: `Permission denied: invalid network target "${rawHost}:${String(rawPort)}".`,
      });
    }
    const restrictedMode = this.requireRestrictedMode(
      "save permanent network approval",
      validated.targetKey,
    );
    this.assertCanSavePermanentApproval(validated.targetKey);

    const grant = await this.grantStore.upsertPermanentGrant({
      projectKey: this.getProjectKey(),
      mode: restrictedMode,
      actionLabel: "保存永久网络授权",
      targetLabel: validated.targetKey,
      matchesExisting: (g) =>
        g.kind === "network" &&
        formatHostPort(g.host, g.port) === validated.targetKey &&
        g.mode === restrictedMode,
      buildGrant: (seq) => ({
        id: `perm-net-${Date.now()}-${seq}`,
        kind: "network",
        scope: "permanent",
        mode: restrictedMode,
        host: validated.host,
        port: validated.port,
        grantedAt: new Date().toISOString(),
      }),
    });
    this.recordAdditiveGrant();
    return grant;
  }

  evaluateNetworkAccess(rawHost: string, rawPort: number | undefined): NetworkPolicyDecision {
    const validated = validateNetworkHostPort(rawHost, rawPort);
    if (!validated) {
      return {
        effect: "deny",
        reason: `Network access denied: invalid target "${String(rawHost)}:${String(rawPort)}".`,
        host: String(rawHost),
        port: rawPort,
        targetKey: `${String(rawHost)}:${String(rawPort)}`,
        decisionSource: "invalid-target",
      };
    }

    if (this.mode === "full-access") {
      return {
        effect: "allow",
        reason: "Allowed in full-access mode.",
        host: validated.host,
        port: validated.port,
        targetKey: validated.targetKey,
        decisionSource: "full-access",
      };
    }

    // Step 1: Fail-Closed config lock & static denyDomains always take precedence over Approval Grants
    const denyCheck = this.evaluateDomainDeny(validated.host);
    if (denyCheck.denied) {
      return {
        effect: "deny",
        reason: denyCheck.reason ?? `Network access denied for "${validated.targetKey}".`,
        host: validated.host,
        port: validated.port,
        targetKey: validated.targetKey,
        decisionSource: this.isConfigLocked() ? "config-locked" : "deny-rule",
      };
    }

    // Step 3: Exact host:port session or current-project permanent Approval Grant
    if (
      this.grantStore.hasMatchingNetworkGrant(this.getProjectKey(), validated.targetKey, (m) =>
        this.isGrantModeCompatible(m),
      )
    ) {
      return {
        effect: "allow",
        reason: `Allowed by exact host:port Approval Grant for "${validated.targetKey}".`,
        host: validated.host,
        port: validated.port,
        targetKey: validated.targetKey,
        decisionSource: "grant",
      };
    }

    // Step 4: Interactive approval required (including loopback localhost/127.0.0.1/::1)
    return {
      effect: "ask",
      reason: `Approval required: outbound network connection to "${validated.targetKey}" in ${this.mode} mode.`,
      host: validated.host,
      port: validated.port,
      targetKey: validated.targetKey,
      decisionSource: "ask",
    };
  }

  evaluateDomainDeny(host: string): { readonly denied: boolean; readonly reason?: string } {
    if (this.mode === "full-access") {
      return { denied: false };
    }
    const lockedReason = this.getConfigLockedReason(
      "outbound network access is locked fail-closed until fixed.",
      "Network access denied",
    );
    if (lockedReason) {
      return { denied: true, reason: lockedReason };
    }
    for (const rule of this.denyDomains) {
      if (matchesDomainDenyRule(host, rule)) {
        return {
          denied: true,
          reason: `Network access denied: host "${host}" matches deny Policy Rule "${rule}".`,
        };
      }
    }
    return { denied: false };
  }

  private async resolveRootCandidates(paths: readonly string[]): Promise<string[]> {
    const resolved = new Set<string>();
    for (const rawPath of paths) {
      const logical = normalizeCanonicalPath(rawPath, this.platform);
      resolved.add(logical);
      try {
        const canonical = await resolveCanonicalPath(logical, this.fsPort, this.platform);
        resolved.add(canonical);
      } catch {
        // Keep normalized logical path if inaccessible or dangling at startup
      }
    }
    return [...resolved];
  }

  private async resolveRuleCandidates(rules: readonly PathPolicyRule[]): Promise<PathPolicyRule[]> {
    const expanded: PathPolicyRule[] = [];
    for (const rule of rules) {
      const candidates = await this.resolveRootCandidates([rule.path]);
      for (const candidate of candidates) {
        expanded.push({
          path: candidate,
          match: rule.match,
          ...(rule.isDirectory ? { isDirectory: true } : {}),
        });
      }
    }
    return expanded;
  }

  private matchesPathRule(canonicalTarget: string, rule: PathPolicyRule): boolean {
    if (rule.match === "exact") {
      return sameCanonicalPath(canonicalTarget, rule.path, this.platform);
    }
    return isPathWithinRoot(canonicalTarget, rule.path, this.platform);
  }

  async initialize(): Promise<void> {
    const defaultPaths = this.defaultStoragePaths();
    let configResult: LoadConfigResult = {
      status: "absent",
      filePath: defaultPaths.configFilePath,
    };
    let approvalsResult: LoadApprovalsResult = {
      status: "absent",
      filePath: defaultPaths.approvalsFilePath,
      projects: {},
    };

    if (this.storage) {
      [configResult, approvalsResult] = await Promise.all([
        this.storage.loadConfig(),
        this.storage.loadApprovals(),
      ]);
    }

    this.storageHealth = buildStorageHealth(configResult, approvalsResult);

    // ADR-0005: When approvals.json is corrupted, ignore all persisted grants (empty map)
    this.grantStore.setPersistedProjects(
      approvalsResult.status === "ok" ? approvalsResult.projects : {},
    );

    const disabledDefaults =
      configResult.status === "ok" ? configResult.config.disabledDefaultCredentialDirs : [];
    const defaults = buildDefaultProtectionPaths({
      pluginRootDir: this.pluginRootDir,
      sentinelHomeDir: this.sentinelHomeDir,
      homeDir: this.homeDir,
      disabledDefaultCredentialDirs: disabledDefaults,
      platform: this.platform,
    });

    this.hardProtectedPaths = await this.resolveRootCandidates(defaults.hardProtectedPaths);
    this.hardProtectedShellDenyReadPaths = await this.resolveRootCandidates(
      defaults.hardProtectedShellDenyReadPaths,
    );

    const defaultCredentialRules: PathPolicyRule[] = defaults.denyPolicyPaths.map((p) => ({
      path: p,
      match: "subtree",
      isDirectory: true,
    }));

    const customDenyRead = configResult.status === "ok" ? configResult.config.denyRead : [];
    const customDenyWrite = configResult.status === "ok" ? configResult.config.denyWrite : [];

    this.denyReadRules = await this.resolveRuleCandidates([
      ...defaultCredentialRules,
      ...customDenyRead,
    ]);
    this.denyWriteRules = await this.resolveRuleCandidates([
      ...defaultCredentialRules,
      ...customDenyWrite,
    ]);
    this.denyDomains = configResult.status === "ok" ? [...configResult.config.denyDomains] : [];
    this.allowLocalBinding =
      configResult.status === "ok" ? configResult.config.allowLocalBinding : false;
    this.autoAllowSafeReadOnlyShellCommands =
      configResult.status === "ok" ? configResult.config.autoAllowSafeReadOnlyShellCommands : true;
    this.extraSafeReadOnlyShellCommands =
      configResult.status === "ok"
        ? [...configResult.config.extraSafeReadOnlyShellCommands]
        : [];
    // Fail-closed: keep audit logging enabled when config.json is absent or corrupted.
    this.auditLogEnabled =
      configResult.status === "ok" ? configResult.config.auditLogEnabled : true;
    if (this.initialized) {
      this.invalidateActiveAuthorizations();
    } else {
      this.initialized = true;
    }
  }

  private async resolveAndCheckDeny(
    rawPath: string,
    cwd: string,
    operation: FileOperationKind,
  ): Promise<
    | { readonly denied: Extract<PolicyDecision, { effect: "deny" }> }
    | { readonly denied: undefined; readonly canonicalTarget: string }
  > {
    const rawDeviceReason = getDangerousDevicePathReason(rawPath, this.platform);
    if (rawDeviceReason) {
      return {
        denied: {
          effect: "deny",
          reason: `Permission denied: ${rawDeviceReason}.`,
        },
      };
    }

    let canonicalTarget: string;
    try {
      canonicalTarget = await resolveTargetPath(rawPath, cwd, this.fsPort, this.platform);
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      return {
        denied: {
          effect: "deny",
          reason: `Permission denied: unable to safely resolve target path "${rawPath}" (${detail}).`,
        },
      };
    }

    const canonicalDeviceReason = getDangerousDevicePathReason(canonicalTarget, this.platform);
    if (canonicalDeviceReason) {
      return {
        denied: {
          effect: "deny",
          reason: `Permission denied: ${canonicalDeviceReason}.`,
          canonicalTarget,
        },
      };
    }

    const activeHardProtected = await this.resolveRootCandidates(this.hardProtectedPaths);
    for (const protectedRoot of activeHardProtected) {
      if (isPathWithinRoot(canonicalTarget, protectedRoot, this.platform)) {
        return {
          denied: {
            effect: "deny",
            reason: `Permission denied: "${canonicalTarget}" is inside a Hard-Protected Path ("${protectedRoot}").`,
            canonicalTarget,
          },
        };
      }
    }

    // ADR-0005: When config.json is corrupted, lock all writes fail-closed in Restricted Mode
    if (operation === "write") {
      const lockedReason = this.getConfigLockedReason(
        "Restricted Mode is locked fail-closed for writes until fixed.",
      );
      if (lockedReason) {
        return {
          denied: {
            effect: "deny",
            reason: lockedReason,
            canonicalTarget,
          },
        };
      }
    }

    const rulesToCheck = operation === "read" ? this.denyReadRules : this.denyWriteRules;
    const activeDenyRules = await this.resolveRuleCandidates(rulesToCheck);
    for (const rule of activeDenyRules) {
      if (this.matchesPathRule(canonicalTarget, rule)) {
        return {
          denied: {
            effect: "deny",
            reason: `Permission denied: "${canonicalTarget}" matches a deny Policy Rule ("${rule.path}").`,
            canonicalTarget,
          },
        };
      }
    }

    return { denied: undefined, canonicalTarget };
  }

  async checkPathDenied(
    rawPath: string,
    cwd: string,
    operation: FileOperationKind,
  ): Promise<Extract<PolicyDecision, { effect: "deny" }> | undefined> {
    if (this.mode === "full-access") {
      return undefined;
    }
    const check = await this.resolveAndCheckDeny(rawPath, cwd, operation);
    return check.denied;
  }

  /**
   * Freezes the canonical parent directory (plus the distinct canonical logical parent for
   * cross-directory file symlinks) at authorization time so execution-time mkdir checks
   * cannot be bypassed by a post-approval parent directory symlink swap (TOCTOU).
   */
  async resolveApprovedParentDirs(
    rawPath: string,
    cwd: string,
    canonicalTarget: string,
  ): Promise<readonly string[]> {
    const pathLib = getPathLib(this.platform);
    const canonicalParent = normalizeCanonicalPath(pathLib.dirname(canonicalTarget), this.platform);
    const requestedAbsolute = pathLib.resolve(cwd, rawPath);
    const rawParent = pathLib.dirname(requestedAbsolute);
    try {
      const resolvedLogicalParent = await resolveTargetPath(
        rawParent,
        cwd,
        this.fsPort,
        this.platform,
      );
      if (!sameCanonicalPath(resolvedLogicalParent, canonicalParent, this.platform)) {
        return [canonicalParent, resolvedLogicalParent];
      }
    } catch {
      // Fail closed to canonicalParent only when logical parent cannot be safely resolved
    }
    return [canonicalParent];
  }

  async evaluateFileOperation(
    operation: FileOperationKind,
    rawPath: string,
    cwd: string,
  ): Promise<PolicyDecision> {
    if (this.mode === "full-access") {
      try {
        const canonicalTarget = await resolveTargetPath(rawPath, cwd, this.fsPort, this.platform);
        return {
          effect: "allow",
          reason: "Allowed in full-access mode.",
          canonicalTarget,
          unrestricted: true,
          decisionSource: "full-access",
        };
      } catch {
        const pathLib = getPathLib(this.platform);
        return {
          effect: "allow",
          reason: "Allowed in full-access mode.",
          canonicalTarget: pathLib.resolve(cwd, rawPath),
          unrestricted: true,
          decisionSource: "full-access",
        };
      }
    }

    // Step 1: Unresolvable paths, dangerous devices, Hard-Protected Paths, config-corrupt lock, and deny Policy Rules
    const check = await this.resolveAndCheckDeny(rawPath, cwd, operation);
    if (check.denied) {
      return check.denied;
    }
    const { canonicalTarget } = check;

    // Inspect target metadata (if existing): reject special device files, directory writes, and multi-hardlink writes
    let expectedIdentity: FileIdentity | undefined;
    try {
      const stat = await this.fsPort.lstat(canonicalTarget);
      if (stat.isSpecialDevice) {
        return {
          effect: "deny",
          reason: `Permission denied: refusing ${operation} on special device file "${canonicalTarget}".`,
          canonicalTarget,
        };
      }
      if (operation === "write" && stat.isDirectory) {
        return {
          effect: "deny",
          reason: `Permission denied: target "${canonicalTarget}" is a directory, not a writable file.`,
          canonicalTarget,
        };
      }
      if (operation === "write" && stat.isFile && stat.nlink > 1n) {
        return {
          effect: "deny",
          reason: `Permission denied: refusing to write multi-hardlink file "${canonicalTarget}" (nlink=${stat.nlink}).`,
          canonicalTarget,
        };
      }
      if (stat.isFile) {
        expectedIdentity = { dev: stat.dev, ino: stat.ino };
      }
    } catch (error) {
      if (!isEnoent(error)) {
        const detail = error instanceof Error ? error.message : String(error);
        return {
          effect: "deny",
          reason: `Permission denied: unable to inspect target "${canonicalTarget}" (${detail}).`,
          canonicalTarget,
        };
      }
    }

    // Step 2: Permission Mode and Workspace permissions
    if (operation === "read") {
      return {
        effect: "allow",
        reason: "Ordinary file read is allowed in Restricted Mode.",
        canonicalTarget,
        ...(expectedIdentity ? { expectedIdentity } : {}),
        decisionSource: "read",
      };
    }

    if (this.mode === "workspace-write" && this.workspaceManager.isWithinWorkspace(canonicalTarget)) {
      return {
        effect: "allow",
        reason: "Target is inside the active Workspace in workspace-write mode.",
        canonicalTarget,
        ...(expectedIdentity ? { expectedIdentity } : {}),
        decisionSource: "workspace",
      };
    }

    // Step 3: Matching Approval Grant (session or project-scoped permanent; never overrides Step 1 denies)
    if (
      this.grantStore.hasMatchingFileWriteGrant(this.getProjectKey(), canonicalTarget, (m) =>
        this.isGrantModeCompatible(m),
      )
    ) {
      return {
        effect: "allow",
        reason: `Allowed by Approval Grant for "${canonicalTarget}".`,
        canonicalTarget,
        ...(expectedIdentity ? { expectedIdentity } : {}),
        decisionSource: "grant",
      };
    }

    // Step 4: Interactive approval required
    const askDetail =
      this.mode === "read-only"
        ? `Approval required: writing "${canonicalTarget}" in read-only mode.`
        : `Approval required: writing "${canonicalTarget}" outside the active Workspace.`;
    return {
      effect: "ask",
      reason: askDetail,
      canonicalTarget,
      ...(expectedIdentity ? { expectedIdentity } : {}),
    };
  }
}
