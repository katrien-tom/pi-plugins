import { formatHostPort } from "./network-utils.ts";
import { canonicalPathKey, isPathWithinRoot, normalizeCanonicalPath } from "./path-utils.ts";
import type { SentinelStoragePort } from "./storage.ts";
import {
  type FileLoadHealth,
  type FileWriteApprovalGrant,
  type NetworkApprovalGrant,
  PermissionDeniedError,
  type PersistedApprovalGrant,
  type PersistedFileWriteGrant,
  type PersistedNetworkGrant,
  type ProjectKey,
  type RestrictedPermissionMode,
  type SessionApprovalGrant,
  type ShellCommandApprovalGrant,
  type ShellWriteRootApprovalGrant,
  type UnmanagedToolApprovalGrant,
} from "./types.ts";

export function formatApprovalGrantTarget(
  grant: SessionApprovalGrant | PersistedApprovalGrant,
): string {
  switch (grant.kind) {
    case "unmanaged-tool":
      return grant.toolName;
    case "shell-write-root":
      return grant.canonicalRoot;
    case "shell-command":
      return `${grant.shell}: ${grant.command}`;
    case "network":
      return formatHostPort(grant.host, grant.port);
    case "file-write":
      return grant.canonicalTarget;
    default: {
      const _exhaustive: never = grant;
      return String(_exhaustive);
    }
  }
}

export interface ApprovalGrantStoreOptions {
  readonly storage: SentinelStoragePort | undefined;
  readonly platform: NodeJS.Platform;
  readonly onApprovalsHealthChanged: (nextHealth: FileLoadHealth) => void;
  readonly onApprovalsCorruptedDuringMutation: () => void;
}

/**
 * Internal ApprovalGrant store owned by PermissionManager.
 * Centralizes session grant maps, project-scoped persisted grants, atomic persistence
 * transactions, and target matching without exposing an alternate policy decision entry point.
 */
export class ApprovalGrantStore {
  private readonly storage: SentinelStoragePort | undefined;
  private readonly platform: NodeJS.Platform;
  private readonly onApprovalsHealthChanged: (nextHealth: FileLoadHealth) => void;
  private readonly onApprovalsCorruptedDuringMutation: () => void;

  private grantSeq = 0;
  private readonly sessionFileWriteGrants = new Map<string, FileWriteApprovalGrant>();
  private readonly sessionUnmanagedToolGrants = new Map<string, UnmanagedToolApprovalGrant>();
  private readonly sessionShellWriteRootGrants = new Map<string, ShellWriteRootApprovalGrant>();
  private readonly sessionShellCommandGrants = new Map<string, ShellCommandApprovalGrant>();
  private readonly sessionNetworkGrants = new Map<string, NetworkApprovalGrant>();
  private persistedProjects: Record<ProjectKey, PersistedApprovalGrant[]> = {};

  constructor(options: ApprovalGrantStoreOptions) {
    this.storage = options.storage;
    this.platform = options.platform;
    this.onApprovalsHealthChanged = options.onApprovalsHealthChanged;
    this.onApprovalsCorruptedDuringMutation = options.onApprovalsCorruptedDuringMutation;
  }

  private sessionGrantMaps(): readonly Map<string, SessionApprovalGrant>[] {
    return [
      this.sessionFileWriteGrants,
      this.sessionUnmanagedToolGrants,
      this.sessionShellWriteRootGrants,
      this.sessionShellCommandGrants,
      this.sessionNetworkGrants,
    ];
  }

  private cloneProjects(
    source: Record<ProjectKey, readonly PersistedApprovalGrant[]>,
  ): Record<ProjectKey, PersistedApprovalGrant[]> {
    return Object.fromEntries(Object.entries(source).map(([k, v]) => [k, [...v]]));
  }

  setPersistedProjects(source: Record<ProjectKey, readonly PersistedApprovalGrant[]>): void {
    this.persistedProjects = this.cloneProjects(source);
  }

  clearSessionGrants(): void {
    for (const map of this.sessionGrantMaps()) {
      map.clear();
    }
  }

  pruneNonReadOnlySessionGrants(): void {
    for (const map of this.sessionGrantMaps()) {
      for (const [key, grant] of map.entries()) {
        if (grant.mode !== "read-only") {
          map.delete(key);
        }
      }
    }
  }

  hasGrantById(projectKey: ProjectKey, grantId: string): boolean {
    for (const map of this.sessionGrantMaps()) {
      for (const grant of map.values()) {
        if (grant.id === grantId) {
          return true;
        }
      }
    }
    const projectGrants = this.persistedProjects[projectKey] ?? [];
    return projectGrants.some((g) => g.id === grantId);
  }

  listActiveSessionShellWriteRoots(
    isModeCompatible: (mode: RestrictedPermissionMode) => boolean,
  ): readonly ShellWriteRootApprovalGrant[] {
    return [...this.sessionShellWriteRootGrants.values()].filter((g) => isModeCompatible(g.mode));
  }

  listCurrentProjectGrants(projectKey: ProjectKey): {
    readonly projectKey: ProjectKey;
    readonly session: readonly SessionApprovalGrant[];
    readonly permanent: readonly PersistedApprovalGrant[];
  } {
    const session = this.sessionGrantMaps().flatMap((map) => [...map.values()]);
    return {
      projectKey,
      session,
      permanent: [...(this.persistedProjects[projectKey] ?? [])],
    };
  }

  findGrantsUnderRoot(
    projectKey: ProjectKey,
    canonicalRoot: string,
  ): readonly (SessionApprovalGrant | PersistedApprovalGrant)[] {
    const matches: (SessionApprovalGrant | PersistedApprovalGrant)[] = [];
    for (const grant of this.sessionFileWriteGrants.values()) {
      if (isPathWithinRoot(grant.canonicalTarget, canonicalRoot, this.platform)) {
        matches.push(grant);
      }
    }
    for (const grant of this.sessionShellWriteRootGrants.values()) {
      if (
        isPathWithinRoot(grant.canonicalRoot, canonicalRoot, this.platform) ||
        isPathWithinRoot(canonicalRoot, grant.canonicalRoot, this.platform)
      ) {
        matches.push(grant);
      }
    }
    for (const grant of this.persistedProjects[projectKey] ?? []) {
      if (
        grant.kind === "file-write" &&
        isPathWithinRoot(grant.canonicalTarget, canonicalRoot, this.platform)
      ) {
        matches.push(grant);
      }
    }
    return matches;
  }

  hasMatchingSessionShellWriteRoot(
    canonicalDir: string,
    isModeCompatible: (mode: RestrictedPermissionMode) => boolean,
  ): boolean {
    for (const grant of this.sessionShellWriteRootGrants.values()) {
      if (
        isModeCompatible(grant.mode) &&
        isPathWithinRoot(canonicalDir, grant.canonicalRoot, this.platform)
      ) {
        return true;
      }
    }
    return false;
  }

  hasMatchingSessionUnmanagedTool(
    toolName: string,
    isModeCompatible: (mode: RestrictedPermissionMode) => boolean,
  ): boolean {
    const sessionGrant = this.sessionUnmanagedToolGrants.get(toolName);
    return Boolean(sessionGrant && isModeCompatible(sessionGrant.mode));
  }

  hasMatchingSessionShellCommand(
    shell: "bash" | "powershell",
    normalizedCommand: string,
    isModeCompatible: (mode: RestrictedPermissionMode) => boolean,
  ): boolean {
    const sessionGrant = this.sessionShellCommandGrants.get(`${shell}\0${normalizedCommand}`);
    return Boolean(sessionGrant && isModeCompatible(sessionGrant.mode));
  }

  private hasMatchingSessionOrPermanentGrant<
    TSession extends SessionApprovalGrant,
    TPersisted extends PersistedApprovalGrant,
  >(params: {
    readonly projectKey: ProjectKey;
    readonly sessionMap: ReadonlyMap<string, TSession>;
    readonly key: string;
    readonly isModeCompatible: (mode: RestrictedPermissionMode) => boolean;
    readonly matchesPersisted: (grant: PersistedApprovalGrant) => grant is TPersisted;
  }): boolean {
    const sessionGrant = params.sessionMap.get(params.key);
    if (sessionGrant && params.isModeCompatible(sessionGrant.mode)) {
      return true;
    }

    const projectGrants = this.persistedProjects[params.projectKey] ?? [];
    for (const grant of projectGrants) {
      if (params.matchesPersisted(grant) && params.isModeCompatible(grant.mode)) {
        return true;
      }
    }
    return false;
  }

  hasMatchingFileWriteGrant(
    projectKey: ProjectKey,
    canonicalTarget: string,
    isModeCompatible: (mode: RestrictedPermissionMode) => boolean,
  ): boolean {
    const key = canonicalPathKey(canonicalTarget, this.platform);
    return this.hasMatchingSessionOrPermanentGrant({
      projectKey,
      sessionMap: this.sessionFileWriteGrants,
      key,
      isModeCompatible,
      matchesPersisted: (grant): grant is PersistedFileWriteGrant =>
        grant.kind === "file-write" &&
        canonicalPathKey(grant.canonicalTarget, this.platform) === key,
    });
  }

  hasMatchingNetworkGrant(
    projectKey: ProjectKey,
    targetKey: string,
    isModeCompatible: (mode: RestrictedPermissionMode) => boolean,
  ): boolean {
    return this.hasMatchingSessionOrPermanentGrant({
      projectKey,
      sessionMap: this.sessionNetworkGrants,
      key: targetKey,
      isModeCompatible,
      matchesPersisted: (grant): grant is PersistedNetworkGrant =>
        grant.kind === "network" && formatHostPort(grant.host, grant.port) === targetKey,
    });
  }

  grantSessionFileWrite(
    canonicalTarget: string,
    mode: RestrictedPermissionMode,
  ): FileWriteApprovalGrant {
    const normalized = normalizeCanonicalPath(canonicalTarget, this.platform);
    const key = canonicalPathKey(normalized, this.platform);
    const grant: FileWriteApprovalGrant = {
      id: `session-fw-${++this.grantSeq}`,
      kind: "file-write",
      scope: "session",
      mode,
      canonicalTarget: normalized,
      grantedAt: new Date().toISOString(),
    };
    this.sessionFileWriteGrants.set(key, grant);
    return grant;
  }

  grantSessionUnmanagedTool(
    toolName: string,
    mode: RestrictedPermissionMode,
  ): UnmanagedToolApprovalGrant {
    const grant: UnmanagedToolApprovalGrant = {
      id: `session-ut-${++this.grantSeq}`,
      kind: "unmanaged-tool",
      scope: "session",
      mode,
      toolName,
      grantedAt: new Date().toISOString(),
    };
    this.sessionUnmanagedToolGrants.set(toolName, grant);
    return grant;
  }

  grantSessionShellWriteRoot(
    canonicalRoot: string,
    mode: RestrictedPermissionMode,
  ): ShellWriteRootApprovalGrant {
    const normalized = normalizeCanonicalPath(canonicalRoot, this.platform);
    const key = canonicalPathKey(normalized, this.platform);
    const grant: ShellWriteRootApprovalGrant = {
      id: `session-swr-${++this.grantSeq}`,
      kind: "shell-write-root",
      scope: "session",
      mode,
      canonicalRoot: normalized,
      grantedAt: new Date().toISOString(),
    };
    this.sessionShellWriteRootGrants.set(key, grant);
    return grant;
  }

  grantSessionShellCommand(
    shell: "bash" | "powershell",
    normalizedCommand: string,
    mode: RestrictedPermissionMode,
  ): ShellCommandApprovalGrant {
    const key = `${shell}\0${normalizedCommand}`;
    const grant: ShellCommandApprovalGrant = {
      id: `session-sc-${++this.grantSeq}`,
      kind: "shell-command",
      scope: "session",
      mode,
      shell,
      command: normalizedCommand,
      grantedAt: new Date().toISOString(),
    };
    this.sessionShellCommandGrants.set(key, grant);
    return grant;
  }

  grantSessionNetwork(
    host: string,
    port: number,
    targetKey: string,
    mode: RestrictedPermissionMode,
  ): NetworkApprovalGrant {
    const grant: NetworkApprovalGrant = {
      id: `session-net-${++this.grantSeq}`,
      kind: "network",
      scope: "session",
      mode,
      host,
      port,
      grantedAt: new Date().toISOString(),
    };
    this.sessionNetworkGrants.set(targetKey, grant);
    return grant;
  }

  private async loadFreshApprovalsForMutation(
    actionLabel: string,
    canonicalTarget?: string,
  ): Promise<{
    readonly status: "ok" | "absent";
    readonly projects: Record<ProjectKey, PersistedApprovalGrant[]>;
  }> {
    if (!this.storage) {
      return { status: "ok", projects: this.cloneProjects(this.persistedProjects) };
    }
    const fresh = await this.storage.loadApprovals();
    if (fresh.status === "corrupted") {
      this.onApprovalsHealthChanged({
        status: "corrupted",
        filePath: fresh.filePath,
        error: fresh.error,
      });
      this.persistedProjects = {};
      this.onApprovalsCorruptedDuringMutation();
      throw new PermissionDeniedError({
        effect: "deny",
        reason: `无法${actionLabel}："${fresh.filePath}" 已损坏 (${fresh.error})，保留原坏文件不覆盖，请手动检查修复。`,
        ...(canonicalTarget ? { canonicalTarget } : {}),
      });
    }
    return { status: fresh.status, projects: this.cloneProjects(fresh.projects) };
  }

  private async persistMutatedProjects(
    nextProjects: Record<ProjectKey, PersistedApprovalGrant[]>,
  ): Promise<void> {
    if (this.storage) {
      await this.storage.saveApprovals(nextProjects);
      this.onApprovalsHealthChanged({
        status: "ok",
        filePath: this.storage.approvalsFilePath,
      });
    }
    this.persistedProjects = nextProjects;
  }

  async upsertPermanentGrant<T extends PersistedApprovalGrant>(params: {
    readonly projectKey: ProjectKey;
    readonly mode: RestrictedPermissionMode;
    readonly actionLabel: string;
    readonly targetLabel: string;
    readonly buildGrant: (idSeq: number) => T;
    readonly matchesExisting: (existing: PersistedApprovalGrant) => boolean;
  }): Promise<T> {
    const { projects: baseProjects } = await this.loadFreshApprovalsForMutation(
      params.actionLabel,
      params.targetLabel,
    );

    const existing = baseProjects[params.projectKey] ?? [];
    const filtered = existing.filter((g) => !params.matchesExisting(g));
    const grant = params.buildGrant(++this.grantSeq);

    const nextProjects: Record<ProjectKey, PersistedApprovalGrant[]> = {
      ...baseProjects,
      [params.projectKey]: [...filtered, grant],
    };

    await this.persistMutatedProjects(nextProjects);
    return grant;
  }

  async revokeGrantById(
    projectKey: ProjectKey,
    grantId: string,
  ): Promise<
    | { readonly revoked: false }
    | {
        readonly revoked: true;
        readonly scope: "session" | "permanent";
        readonly grant: SessionApprovalGrant | PersistedApprovalGrant;
      }
  > {
    for (const map of this.sessionGrantMaps()) {
      for (const [key, grant] of map.entries()) {
        if (grant.id === grantId) {
          map.delete(key);
          return { revoked: true, scope: "session", grant };
        }
      }
    }

    const currentPermanent = this.persistedProjects[projectKey] ?? [];
    const targetGrant = currentPermanent.find((g) => g.id === grantId);
    if (!targetGrant) {
      return { revoked: false };
    }

    const { projects: nextProjects } = await this.loadFreshApprovalsForMutation(
      "撤销永久授权",
      formatApprovalGrantTarget(targetGrant),
    );
    const updatedList = (nextProjects[projectKey] ?? []).filter((g) => g.id !== grantId);
    if (updatedList.length > 0) {
      nextProjects[projectKey] = updatedList;
    } else {
      delete nextProjects[projectKey];
    }
    await this.persistMutatedProjects(nextProjects);
    return { revoked: true, scope: "permanent", grant: targetGrant };
  }

  async clearPermanentGrantsForProject(projectKey: ProjectKey): Promise<number> {
    const { status, projects: nextProjects } =
      await this.loadFreshApprovalsForMutation("清除永久授权");

    const removedCount = (nextProjects[projectKey] ?? []).length;
    delete nextProjects[projectKey];

    // Avoid creating an empty approvals.json on disk when it did not exist and nothing was removed
    if (status === "absent" && removedCount === 0) {
      this.persistedProjects = nextProjects;
      return 0;
    }

    await this.persistMutatedProjects(nextProjects);
    return removedCount;
  }
}
