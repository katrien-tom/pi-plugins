import {
  canonicalPathKey,
  getPathLib,
  isPathWithinRoot,
  normalizeCanonicalPath,
  resolveCanonicalPath,
  resolveExistingDirectoryRoot,
  resolveTargetPath,
  sameCanonicalPath,
} from "./path-utils.ts";
import {
  type FileSystemPort,
  PermissionDeniedError,
  type ProjectKey,
  type WorkspaceRoot,
} from "./types.ts";

export class WorkspaceManager {
  private startupRoot: WorkspaceRoot;
  private readonly extraRoots = new Map<string, WorkspaceRoot>();
  private readonly fsPort: FileSystemPort;
  private readonly platform: NodeJS.Platform;

  constructor(
    startupCwd: string,
    fsPort: FileSystemPort,
    platform: NodeJS.Platform = process.platform,
  ) {
    this.fsPort = fsPort;
    this.platform = platform;
    this.startupRoot = {
      canonicalPath: normalizeCanonicalPath(startupCwd, platform),
      source: "startup",
    };
  }

  async initialize(startupCwd?: string): Promise<void> {
    const target = startupCwd ?? this.startupRoot.canonicalPath;
    const canonical = await resolveCanonicalPath(target, this.fsPort, this.platform);
    this.startupRoot = {
      canonicalPath: canonical,
      source: "startup",
    };
  }

  getProjectKey(): ProjectKey {
    return canonicalPathKey(this.startupRoot.canonicalPath, this.platform);
  }

  getRoots(): readonly WorkspaceRoot[] {
    return [this.startupRoot, ...this.extraRoots.values()];
  }

  isWithinWorkspace(canonicalTargetPath: string): boolean {
    for (const root of this.getRoots()) {
      if (isPathWithinRoot(canonicalTargetPath, root.canonicalPath, this.platform)) {
        return true;
      }
    }
    return false;
  }

  async resolveCandidateManualRoot(
    rawPath: string,
    cwd: string,
  ): Promise<{ readonly canonicalPath: string; readonly resolvedViaLink: boolean }> {
    const resolved = await resolveExistingDirectoryRoot(rawPath, cwd, this.fsPort, this.platform);
    if (!resolved.ok) {
      if (resolved.kind === "dangerous-device") {
        throw new PermissionDeniedError({
          effect: "deny",
          reason: `Permission denied: ${resolved.detail}.`,
          ...(resolved.canonicalPath ? { canonicalTarget: resolved.canonicalPath } : {}),
        });
      }
      if (resolved.kind === "not-found") {
        throw new Error(`目录不存在："${resolved.canonicalPath ?? rawPath}"。`);
      }
      if (resolved.kind === "not-directory") {
        throw new Error(`目标 "${resolved.canonicalPath ?? rawPath}" 不是目录。`);
      }
      throw new PermissionDeniedError({
        effect: "deny",
        reason: `无法安全解析目录 "${rawPath}" (${resolved.detail}).`,
      });
    }

    const { canonicalPath, resolvedViaLink } = resolved;
    this.assertCanAddManualRoot(canonicalPath);

    return {
      canonicalPath,
      resolvedViaLink,
    };
  }

  private assertCanAddManualRoot(canonicalPath: string): string {
    if (sameCanonicalPath(canonicalPath, this.startupRoot.canonicalPath, this.platform)) {
      throw new Error(`目录 "${canonicalPath}" 已是启动根目录。`);
    }
    const key = canonicalPathKey(canonicalPath, this.platform);
    if (this.extraRoots.has(key)) {
      throw new Error(`目录 "${canonicalPath}" 已在当前 Workspace 中。`);
    }
    return key;
  }

  addResolvedManualRoot(canonicalPath: string): WorkspaceRoot {
    const normalized = normalizeCanonicalPath(canonicalPath, this.platform);
    const key = this.assertCanAddManualRoot(normalized);
    const root: WorkspaceRoot = {
      canonicalPath: normalized,
      source: "manual",
    };
    this.extraRoots.set(key, root);
    return root;
  }

  async resolveRemovableManualRoot(rawPath: string, cwd: string): Promise<WorkspaceRoot> {
    let canonicalDir: string;
    try {
      canonicalDir = await resolveTargetPath(rawPath, cwd, this.fsPort, this.platform);
    } catch {
      const pathLib = getPathLib(this.platform);
      canonicalDir = normalizeCanonicalPath(pathLib.resolve(cwd, rawPath), this.platform);
    }

    if (sameCanonicalPath(canonicalDir, this.startupRoot.canonicalPath, this.platform)) {
      throw new PermissionDeniedError({
        effect: "deny",
        reason: `拒绝移除：启动根目录 "${this.startupRoot.canonicalPath}" 不允许从 Workspace 中移除。`,
        canonicalTarget: this.startupRoot.canonicalPath,
      });
    }

    const key = canonicalPathKey(canonicalDir, this.platform);
    const existing = this.extraRoots.get(key);
    if (!existing) {
      throw new PermissionDeniedError({
        effect: "deny",
        reason: `无法移除：目录 "${canonicalDir}" 不在当前 Workspace 中。`,
        canonicalTarget: canonicalDir,
      });
    }

    return existing;
  }

  async removeManualRoot(rawPath: string, cwd: string): Promise<WorkspaceRoot> {
    const existing = await this.resolveRemovableManualRoot(rawPath, cwd);
    const key = canonicalPathKey(existing.canonicalPath, this.platform);
    this.extraRoots.delete(key);
    return existing;
  }

  resetManualRoots(): void {
    this.extraRoots.clear();
  }
}
