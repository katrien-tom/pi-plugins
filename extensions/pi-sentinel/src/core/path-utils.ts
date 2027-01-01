import path from "node:path";
import { fileURLToPath } from "node:url";
import type { FileSystemPort } from "./types.ts";

const WINDOWS_RESERVED_DEVICE_RE = /^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9]|lpt[1-9])$/i;

export function isWindowsPlatform(platform: NodeJS.Platform = process.platform): boolean {
  return platform === "win32";
}

export function getPathLib(platform: NodeJS.Platform = process.platform) {
  return isWindowsPlatform(platform) ? path.win32 : path.posix;
}

export function expandHomePath(
  inputPath: string,
  homeDir: string,
  platform: NodeJS.Platform = process.platform,
): string {
  const pathLib = getPathLib(platform);
  if (inputPath === "~") {
    return homeDir;
  }
  if (inputPath.startsWith("~/") || (isWindowsPlatform(platform) && inputPath.startsWith("~\\"))) {
    return pathLib.join(homeDir, inputPath.slice(2));
  }
  return inputPath;
}

/**
 * Converts Git Bash, MSYS, Cygwin, and WSL drive paths (`/c/...`, `/mnt/c/...`, `/cygdrive/c/...`)
 * to native Windows drive paths, matching Pi's built-in `normalizeWindowsShellPath`.
 */
export function normalizeWindowsShellPath(filePath: string): string {
  if (!filePath.startsWith("/") || filePath.startsWith("//") || filePath.includes("\\")) {
    return filePath;
  }
  const match = filePath.match(/^\/(?:mnt\/|cygdrive\/)?([a-z])(?:\/(.*))?$/i);
  if (!match) {
    return filePath;
  }
  const suffix = match[2]?.replaceAll("/", "\\");
  return `${match[1]!.toUpperCase()}:\\${suffix ?? ""}`;
}

/**
 * Normalizes Pi tool input paths (Windows MSYS/Cygwin/WSL drive paths, `~` home prefix,
 * and `file://` URLs) matching Pi's built-in `normalizePath` semantics.
 */
export function normalizePiInputPath(
  rawPath: string,
  homeDir: string,
  platform: NodeJS.Platform = process.platform,
): string {
  let cleaned = isWindowsPlatform(platform) ? normalizeWindowsShellPath(rawPath) : rawPath;
  cleaned = expandHomePath(cleaned, homeDir, platform);
  if (/^file:\/\//i.test(cleaned)) {
    try {
      cleaned = fileURLToPath(cleaned);
    } catch {
      // Leave unparseable file:// strings intact so downstream checks fail closed
    }
  }
  return cleaned;
}

/**
 * Normalizes leading Windows extended-length prefixes (including mixed/forward slashes):
 * - \\?\UNC\server\share or //?/UNC/server/share -> \\server\share
 * - \\?\C:\path or //?/C:/path -> C:\path
 */
function stripWindowsExtendedPrefix(inputPath: string): string {
  if (/^[\\/]{2}\?[\\/]UNC[\\/]/i.test(inputPath)) {
    return `\\\\${inputPath.slice(8)}`;
  }
  if (/^[\\/]{2}\?[\\/][A-Za-z]:/.test(inputPath)) {
    return inputPath.slice(4);
  }
  return inputPath;
}

export function getDangerousDevicePathReason(
  candidatePath: string,
  platform: NodeJS.Platform = process.platform,
): string | undefined {
  if (candidatePath.includes("\0")) {
    return "path contains null byte";
  }

  if (isWindowsPlatform(platform)) {
    // Reject Win32 device namespace \\.\... (any slash combination: \\.\, //./, \\./, \/.\)
    if (/^[\\/]{2}\.[\\/]/.test(candidatePath)) {
      return `Windows device namespace path "${candidatePath}" is not permitted`;
    }

    // Reject \\?\... (or //?/...) device object paths that are neither standard drive paths nor UNC
    if (
      /^[\\/]{2}\?[\\/]/.test(candidatePath) &&
      !/^[\\/]{2}\?[\\/][A-Za-z]:/i.test(candidatePath) &&
      !/^[\\/]{2}\?[\\/]UNC[\\/]/i.test(candidatePath)
    ) {
      return `Windows kernel object path "${candidatePath}" is not permitted`;
    }

    const stripped = stripWindowsExtendedPrefix(candidatePath);
    const segments = stripped.split(/[\\/]+/).filter(Boolean);
    const startIdx = /^[A-Za-z]:$/.test(segments[0] ?? "") ? 1 : 0;

    for (let i = startIdx; i < segments.length; i++) {
      const seg = segments[i]!;
      // Alternate Data Stream syntax (colon in non-drive segment)
      if (seg.includes(":")) {
        return `Windows alternate data stream or colon in segment "${seg}" is not permitted`;
      }
      const trimmed = seg.replace(/[. ]+$/, "");
      const baseName = trimmed.split(".")[0] ?? "";
      if (WINDOWS_RESERVED_DEVICE_RE.test(baseName)) {
        return `Windows reserved device name "${seg}" is not permitted`;
      }
    }
    return undefined;
  }

  // POSIX dangerous device & kernel memory paths
  const normalizedPosix = path.posix.normalize(candidatePath);
  if (
    normalizedPosix === "/dev" ||
    normalizedPosix.startsWith("/dev/") ||
    normalizedPosix === "/proc/kcore" ||
    /^\/proc\/[^/]+\/(?:mem|kmem|fd(?:\/|$))/.test(normalizedPosix)
  ) {
    return `POSIX device or kernel memory path "${candidatePath}" is not permitted`;
  }

  return undefined;
}

export function normalizeCanonicalPath(
  inputPath: string,
  platform: NodeJS.Platform = process.platform,
): string {
  const win = isWindowsPlatform(platform);
  const pathLib = getPathLib(platform);

  const normalizedInput = win ? stripWindowsExtendedPrefix(inputPath) : inputPath;
  let resolved = pathLib.resolve(normalizedInput);

  if (win && /^[A-Za-z]:/.test(resolved)) {
    resolved = resolved[0]!.toLowerCase() + resolved.slice(1);
  }

  const parsedRoot = pathLib.parse(resolved).root;
  while (resolved.length > parsedRoot.length && (resolved.endsWith("\\") || resolved.endsWith("/"))) {
    resolved = resolved.slice(0, -1);
  }

  return resolved;
}

export function canonicalPathKey(
  targetPath: string,
  platform: NodeJS.Platform = process.platform,
): string {
  const norm = normalizeCanonicalPath(targetPath, platform);
  return isWindowsPlatform(platform) ? norm.toLowerCase() : norm;
}

export function sameCanonicalPath(
  a: string,
  b: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  return canonicalPathKey(a, platform) === canonicalPathKey(b, platform);
}

export function isPathWithinRoot(
  targetPath: string,
  rootPath: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  const pathLib = getPathLib(platform);
  const cmpTarget = canonicalPathKey(targetPath, platform);
  const cmpRoot = canonicalPathKey(rootPath, platform);

  if (cmpTarget === cmpRoot) {
    return true;
  }

  const rootWithSep = cmpRoot.endsWith(pathLib.sep) ? cmpRoot : `${cmpRoot}${pathLib.sep}`;
  return cmpTarget.startsWith(rootWithSep);
}

export function isEnoent(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { code?: unknown }).code === "ENOENT"
  );
}

async function assertNotDanglingSymlink(targetPath: string, fsPort: FileSystemPort): Promise<void> {
  try {
    const stat = await fsPort.lstat(targetPath);
    if (stat.isSymbolicLink) {
      throw new Error(`dangling symbolic link at "${targetPath}"`);
    }
  } catch (error) {
    if (isEnoent(error)) {
      return;
    }
    throw error;
  }
}

/**
 * Resolves an absolute path to its canonical real path.
 */
export async function resolveCanonicalPath(
  absolutePath: string,
  fsPort: FileSystemPort,
  platform: NodeJS.Platform = process.platform,
): Promise<string> {
  return resolveTargetPath(absolutePath, undefined, fsPort, platform);
}

/**
 * Resolves a target path (optionally relative to cwd) to its canonical real path.
 * If the target does not exist yet, verifies it is not a dangling symbolic link,
 * resolves the nearest existing ancestor via realpath, and rejoins remaining segments.
 */
export async function resolveTargetPath(
  rawPath: string,
  cwd: string | undefined,
  fsPort: FileSystemPort,
  platform: NodeJS.Platform = process.platform,
): Promise<string> {
  const pathLib = getPathLib(platform);
  const absolutePath = cwd ? pathLib.resolve(cwd, rawPath) : pathLib.resolve(rawPath);

  try {
    const real = await fsPort.realpath(absolutePath);
    return normalizeCanonicalPath(real, platform);
  } catch (error) {
    if (!isEnoent(error)) {
      throw error;
    }
  }

  // Fail closed if the missing target itself is a dangling symlink
  await assertNotDanglingSymlink(absolutePath, fsPort);

  const pendingSegments: string[] = [];
  let cursor = absolutePath;

  while (true) {
    const parent = pathLib.dirname(cursor);
    if (parent === cursor) {
      throw Object.assign(
        new Error(
          `Unable to resolve target path "${absolutePath}": no existing ancestor directory found.`,
        ),
        { code: "ENOENT" },
      );
    }
    pendingSegments.unshift(pathLib.basename(cursor));
    cursor = parent;

    try {
      const realAncestor = await fsPort.realpath(cursor);
      const joined = pathLib.join(realAncestor, ...pendingSegments);
      return normalizeCanonicalPath(joined, platform);
    } catch (error) {
      if (!isEnoent(error)) {
        throw error;
      }
      await assertNotDanglingSymlink(cursor, fsPort);
    }
  }
}

export type ExistingDirectoryResolution =
  | {
      readonly ok: true;
      readonly canonicalPath: string;
      readonly resolvedViaLink: boolean;
    }
  | {
      readonly ok: false;
      readonly kind: "dangerous-device" | "not-found" | "not-directory" | "unresolvable";
      readonly detail: string;
      readonly canonicalPath?: string;
    };

/**
 * Resolves and validates that a candidate directory root is a real, existing, non-device directory.
 * Shared by WorkspaceManager (/workspace add) and PermissionManager (Shell writeRoots) so both
 * enforce identical device-path, symlink/junction, and lstat invariants.
 */
export async function resolveExistingDirectoryRoot(
  rawPath: string,
  cwd: string,
  fsPort: FileSystemPort,
  platform: NodeJS.Platform = process.platform,
): Promise<ExistingDirectoryResolution> {
  const rawDeviceReason = getDangerousDevicePathReason(rawPath, platform);
  if (rawDeviceReason) {
    return {
      ok: false,
      kind: "dangerous-device",
      detail: rawDeviceReason,
    };
  }

  const pathLib = getPathLib(platform);
  const logicalAbsolute = normalizeCanonicalPath(pathLib.resolve(cwd, rawPath), platform);

  let canonicalPath: string;
  try {
    const real = await fsPort.realpath(logicalAbsolute);
    canonicalPath = normalizeCanonicalPath(real, platform);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    if (isEnoent(error)) {
      try {
        await assertNotDanglingSymlink(logicalAbsolute, fsPort);
      } catch (symlinkError) {
        return {
          ok: false,
          kind: "unresolvable",
          detail: symlinkError instanceof Error ? symlinkError.message : String(symlinkError),
        };
      }
      return {
        ok: false,
        kind: "not-found",
        detail,
        canonicalPath: logicalAbsolute,
      };
    }
    return {
      ok: false,
      kind: "unresolvable",
      detail,
    };
  }

  const canonicalDeviceReason = getDangerousDevicePathReason(canonicalPath, platform);
  if (canonicalDeviceReason) {
    return {
      ok: false,
      kind: "dangerous-device",
      detail: canonicalDeviceReason,
      canonicalPath,
    };
  }

  try {
    const stat = await fsPort.lstat(canonicalPath);
    if (!stat.isDirectory || stat.isSpecialDevice) {
      return {
        ok: false,
        kind: "not-directory",
        detail: "not an existing directory",
        canonicalPath,
      };
    }
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return {
      ok: false,
      kind: isEnoent(error) ? "not-found" : "unresolvable",
      detail,
      canonicalPath,
    };
  }

  return {
    ok: true,
    canonicalPath,
    resolvedViaLink: !sameCanonicalPath(logicalAbsolute, canonicalPath, platform),
  };
}
