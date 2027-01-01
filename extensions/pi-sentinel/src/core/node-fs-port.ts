import { constants as fsConstants, type BigIntStats } from "node:fs";
import { access, lstat, mkdir, open, readdir, readFile, realpath, writeFile } from "node:fs/promises";
import path from "node:path";
import { isWindowsPlatform, normalizeCanonicalPath } from "./path-utils.ts";
import type {
  DirEntryInfo,
  FileIdentity,
  FileOperationKind,
  FileStatInfo,
  FileSystemPort,
} from "./types.ts";

function isSpecialDeviceStat(stat: BigIntStats): boolean {
  return stat.isBlockDevice() || stat.isCharacterDevice() || stat.isFIFO() || stat.isSocket();
}

function toFileStatInfo(stat: BigIntStats): FileStatInfo {
  return {
    isSymbolicLink: stat.isSymbolicLink(),
    isDirectory: stat.isDirectory(),
    isFile: stat.isFile(),
    isSpecialDevice: isSpecialDeviceStat(stat),
    nlink: stat.nlink,
    dev: stat.dev,
    ino: stat.ino,
  };
}

function verifyHandleStat(
  stat: BigIntStats,
  canonicalTarget: string,
  expectedIdentity: FileIdentity | undefined,
  operation: FileOperationKind,
): void {
  if (isSpecialDeviceStat(stat)) {
    throw new Error(`Refusing file operation on special device "${canonicalTarget}".`);
  }
  if (operation === "write" && stat.nlink > 1n) {
    throw new Error(
      `File identity check failed: refusing to write multi-hardlink file "${canonicalTarget}" (nlink=${stat.nlink}).`,
    );
  }
  if (expectedIdentity && (stat.dev !== expectedIdentity.dev || stat.ino !== expectedIdentity.ino)) {
    throw new Error(
      `File identity mismatch: target "${canonicalTarget}" changed before operation (expected dev=${expectedIdentity.dev}, ino=${expectedIdentity.ino}; actual dev=${stat.dev}, ino=${stat.ino}).`,
    );
  }
}

export class NodeFileSystemPort implements FileSystemPort {
  private readonly platform: NodeJS.Platform;

  constructor(platform: NodeJS.Platform = process.platform) {
    this.platform = platform;
  }

  async realpath(targetPath: string): Promise<string> {
    return realpath(targetPath);
  }

  async lstat(targetPath: string): Promise<FileStatInfo> {
    const stat = await lstat(targetPath, { bigint: true });
    return toFileStatInfo(stat);
  }

  async access(targetPath: string, mode: number): Promise<void> {
    await access(targetPath, mode);
  }

  async readFile(targetPath: string): Promise<Buffer> {
    return readFile(targetPath);
  }

  async writeFile(targetPath: string, content: string): Promise<void> {
    await writeFile(targetPath, content, "utf-8");
  }

  private async verifyWindowsPathUnchanged(targetPath: string): Promise<BigIntStats> {
    const preStat = await lstat(targetPath, { bigint: true });
    if (preStat.isSymbolicLink()) {
      throw new Error(`Refusing to follow symbolic link at "${targetPath}".`);
    }
    const real = normalizeCanonicalPath(await realpath(targetPath), "win32");
    const expectedNorm = normalizeCanonicalPath(targetPath, "win32");
    if (real.toLowerCase() !== expectedNorm.toLowerCase()) {
      throw new Error(
        `File identity mismatch: target "${targetPath}" resolved to unexpected real path "${real}".`,
      );
    }
    return preStat;
  }

  private async verifyWindowsPreOpen(options: {
    readonly canonicalTarget: string;
    readonly expectedIdentity?: FileIdentity;
    readonly operation: FileOperationKind;
    readonly targetExists: boolean;
  }): Promise<void> {
    if (!options.targetExists) {
      // For new file creation on Windows, verify parent directory was not swapped to a junction/symlink
      const parentDir = path.win32.dirname(options.canonicalTarget);
      await this.verifyWindowsPathUnchanged(parentDir);
      return;
    }

    const preStat = await this.verifyWindowsPathUnchanged(options.canonicalTarget);
    verifyHandleStat(preStat, options.canonicalTarget, options.expectedIdentity, options.operation);
  }

  async readFileSafe(canonicalTarget: string, expectedIdentity?: FileIdentity): Promise<Buffer> {
    const win = isWindowsPlatform(this.platform);
    if (win) {
      await this.verifyWindowsPreOpen({
        canonicalTarget,
        ...(expectedIdentity ? { expectedIdentity } : {}),
        operation: "read",
        targetExists: true,
      });
    }

    const flags = win
      ? fsConstants.O_RDONLY
      : fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
    const handle = await open(canonicalTarget, flags);
    try {
      const handleStat = await handle.stat({ bigint: true });
      verifyHandleStat(handleStat, canonicalTarget, expectedIdentity, "read");
      return await handle.readFile();
    } finally {
      await handle.close();
    }
  }

  async writeFileSafe(
    canonicalTarget: string,
    content: string,
    expectedIdentity?: FileIdentity,
  ): Promise<void> {
    const win = isWindowsPlatform(this.platform);
    const isExisting = expectedIdentity !== undefined;

    if (win) {
      await this.verifyWindowsPreOpen({
        canonicalTarget,
        ...(expectedIdentity ? { expectedIdentity } : {}),
        operation: "write",
        targetExists: isExisting,
      });
    }

    const noFollow = win ? 0 : (fsConstants.O_NOFOLLOW ?? 0);
    // For existing targets, open WITHOUT O_TRUNC so we verify handle (dev, ino) & nlink BEFORE truncating.
    // For new targets, open with O_CREAT | O_EXCL so an unexpectedly appearing file/link fails closed.
    const flags = isExisting
      ? fsConstants.O_WRONLY | noFollow
      : fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | noFollow;

    const handle = await open(canonicalTarget, flags);
    try {
      const handleStat = await handle.stat({ bigint: true });
      verifyHandleStat(handleStat, canonicalTarget, expectedIdentity, "write");
      if (isExisting) {
        await handle.truncate(0);
      }
      await handle.writeFile(content, "utf-8");
    } finally {
      await handle.close();
    }
  }

  async mkdir(dirPath: string): Promise<void> {
    await mkdir(dirPath, { recursive: true });
  }

  async readdirWithTypes(dirPath: string): Promise<readonly DirEntryInfo[]> {
    const entries = await readdir(dirPath, { withFileTypes: true });
    return entries.map((entry) => ({
      name: entry.name,
      isDirectory: entry.isDirectory(),
      isFile: entry.isFile(),
      isSymbolicLink: entry.isSymbolicLink(),
    }));
  }
}
