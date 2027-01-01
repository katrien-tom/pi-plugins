import type { AuthorizedFileWrite } from "./approval-manager.ts";
import { resolveTargetPath, sameCanonicalPath } from "./path-utils.ts";
import type { PermissionManager } from "./permission-manager.ts";
import { type FileIdentity, type FileSystemPort, PermissionDeniedError } from "./types.ts";

export interface GuardedFileIoOptions {
  readonly permissionManager: PermissionManager;
  readonly fsPort: FileSystemPort;
  readonly platform?: NodeJS.Platform;
}

/**
 * Executes file reads, parent directory creation, and writes against policy decisions
 * and post-approval tokens, enforcing PolicyVersion invalidation and TOCTOU identity checks.
 */
export class GuardedFileIo {
  private readonly permissionManager: PermissionManager;
  private readonly fsPort: FileSystemPort;
  private readonly platform: NodeJS.Platform;

  constructor(options: GuardedFileIoOptions) {
    this.permissionManager = options.permissionManager;
    this.fsPort = options.fsPort;
    this.platform = options.platform ?? process.platform;
  }

  private assertAuthorizationActive(auth: AuthorizedFileWrite): void {
    if (this.permissionManager.getInvalidationVersion() !== auth.invalidationVersion) {
      throw new PermissionDeniedError({
        effect: "deny",
        reason: `Permission denied: PolicyVersion changed before executing write to "${auth.canonicalTarget}"; approval invalidated.`,
        canonicalTarget: auth.canonicalTarget,
      });
    }
  }

  async resolveAuthorizedTarget(
    targetPath: string,
    effectiveCwd: string,
    auth: AuthorizedFileWrite,
  ): Promise<string> {
    this.assertAuthorizationActive(auth);
    const resolved = await resolveTargetPath(targetPath, effectiveCwd, this.fsPort, this.platform);
    if (!sameCanonicalPath(resolved, auth.canonicalTarget, this.platform)) {
      throw new PermissionDeniedError({
        effect: "deny",
        reason: `Permission denied: resolved target "${resolved}" does not match approved target "${auth.canonicalTarget}".`,
        canonicalTarget: resolved,
      });
    }
    return auth.canonicalTarget;
  }

  async ensureAuthorizedParentDir(
    dirPath: string,
    effectiveCwd: string,
    auth: AuthorizedFileWrite,
  ): Promise<void> {
    this.assertAuthorizationActive(auth);
    const resolvedDir = await resolveTargetPath(dirPath, effectiveCwd, this.fsPort, this.platform);

    // Compare ONLY against parent directories frozen at authorization time so a post-approval
    // symlink/junction swap on an intermediate directory cannot redirect mkdir outside boundaries.
    const matchesApprovedParent = auth.approvedParentDirs.some((approved) =>
      sameCanonicalPath(resolvedDir, approved, this.platform),
    );
    if (!matchesApprovedParent) {
      const canonicalParent = auth.approvedParentDirs[0] ?? auth.canonicalTarget;
      throw new PermissionDeniedError({
        effect: "deny",
        reason: `Permission denied: directory "${resolvedDir}" does not match approved file parent "${canonicalParent}".`,
        canonicalTarget: resolvedDir,
      });
    }

    const denied = await this.permissionManager.checkPathDenied(resolvedDir, effectiveCwd, "write");
    if (denied) {
      throw new PermissionDeniedError(denied);
    }

    await this.fsPort.mkdir(resolvedDir);
  }

  async readGuardedFile(
    targetPath: string,
    cwd: string,
  ): Promise<{ readonly canonicalTarget: string; readonly buffer: Buffer }> {
    const decision = await this.permissionManager.evaluateFileOperation("read", targetPath, cwd);
    if (decision.effect !== "allow") {
      throw new PermissionDeniedError(decision);
    }
    const buffer = decision.unrestricted
      ? await this.fsPort.readFile(decision.canonicalTarget)
      : await this.fsPort.readFileSafe(decision.canonicalTarget, decision.expectedIdentity);
    return { canonicalTarget: decision.canonicalTarget, buffer };
  }

  async readAuthorizedFile(
    targetPath: string,
    effectiveCwd: string,
    auth: AuthorizedFileWrite,
  ): Promise<{ readonly buffer: Buffer; readonly identity?: FileIdentity }> {
    const canonical = await this.resolveAuthorizedTarget(targetPath, effectiveCwd, auth);
    if (auth.unrestricted) {
      return { buffer: await this.fsPort.readFile(canonical) };
    }
    const buffer = await this.fsPort.readFileSafe(canonical, auth.expectedIdentity);
    let identity = auth.expectedIdentity;
    if (!identity) {
      const stat = await this.fsPort.lstat(canonical);
      if (stat.isFile) {
        identity = { dev: stat.dev, ino: stat.ino };
      }
    }
    return {
      buffer,
      ...(identity ? { identity } : {}),
    };
  }

  async writeAuthorizedFile(
    targetPath: string,
    content: string,
    effectiveCwd: string,
    auth: AuthorizedFileWrite,
    pinnedIdentity?: FileIdentity,
  ): Promise<void> {
    const canonical = await this.resolveAuthorizedTarget(targetPath, effectiveCwd, auth);
    if (auth.unrestricted) {
      await this.fsPort.writeFile(canonical, content);
      return;
    }
    await this.fsPort.writeFileSafe(canonical, content, pinnedIdentity ?? auth.expectedIdentity);
  }
}
