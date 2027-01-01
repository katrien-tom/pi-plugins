import { getPathLib, isEnoent, sameCanonicalPath } from "./path-utils.ts";
import type { PermissionManager } from "./permission-manager.ts";
import { type FileStatInfo, type FileSystemPort, PermissionDeniedError } from "./types.ts";

export const DEFAULT_GREP_LIMIT = 100;

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function globToRegExpSource(glob: string): string {
  let out = "";
  let i = 0;
  while (i < glob.length) {
    const ch = glob[i]!;
    if (ch === "*") {
      if (glob[i + 1] === "*") {
        if (glob[i + 2] === "/") {
          out += "(?:.*/)?";
          i += 3;
          continue;
        }
        out += ".*";
        i += 2;
        continue;
      }
      out += "[^/]*";
      i += 1;
      continue;
    }
    if (ch === "?") {
      out += "[^/]";
      i += 1;
      continue;
    }
    if (ch === "[") {
      const closeIdx = glob.indexOf("]", i + 1);
      if (closeIdx > i + 1) {
        let content = glob.slice(i + 1, closeIdx);
        if (content.startsWith("!")) {
          content = `^${content.slice(1)}`;
        }
        out += `[${content}]`;
        i = closeIdx + 1;
        continue;
      }
    }
    if (ch === "{") {
      const closeIdx = glob.indexOf("}", i + 1);
      if (closeIdx > i) {
        const alternatives = glob
          .slice(i + 1, closeIdx)
          .split(",")
          .map((alt) => globToRegExpSource(alt));
        out += `(?:${alternatives.join("|")})`;
        i = closeIdx + 1;
        continue;
      }
    }
    out += escapeRegExp(ch);
    i += 1;
  }
  return out;
}

export function matchGlobPattern(relativePosixPath: string, rawPattern: string): boolean {
  const normalizedPattern = rawPattern.replaceAll("\\", "/");
  const negated = normalizedPattern.startsWith("!");
  const cleaned = (negated ? normalizedPattern.slice(1) : normalizedPattern).replace(/^(?:\.\/)+/, "");
  if (!cleaned) {
    return !negated;
  }

  const hasSlash = cleaned.includes("/");
  const target = hasSlash
    ? relativePosixPath
    : relativePosixPath.slice(relativePosixPath.lastIndexOf("/") + 1);
  const regex = new RegExp(`^${globToRegExpSource(cleaned)}$`);
  const matched = regex.test(target);
  return negated ? !matched : matched;
}

function shouldIgnoreDirName(dirName: string, ignorePatterns: readonly string[]): boolean {
  if (ignorePatterns.length === 0) {
    return false;
  }
  const probe = `${dirName}/x`;
  return ignorePatterns.some((pattern) => {
    if (pattern.startsWith("!")) {
      return false;
    }
    return matchGlobPattern(probe, pattern) || matchGlobPattern(dirName, pattern);
  });
}

function isBinaryBuffer(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 8192);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) {
      return true;
    }
  }
  return false;
}

function splitContentLines(content: string): string[] {
  if (content.length === 0) {
    return [];
  }
  const lines = content.split(/\r?\n/);
  // Drop the single trailing empty element produced when a file ends with a newline
  if (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }
  return lines;
}

export interface SafeGrepLine {
  readonly relativePath: string;
  readonly lineNumber: number;
  readonly lineText: string;
  readonly isMatch: boolean;
}

export interface SafeGrepResult {
  readonly lines: readonly SafeGrepLine[];
  readonly matchCount: number;
  readonly matchLimitReached: boolean;
  readonly effectiveLimit: number;
}

export interface SafeSearchServiceOptions {
  readonly permissionManager: PermissionManager;
  readonly fsPort: FileSystemPort;
  readonly platform?: NodeJS.Platform;
}

export class SafeSearchService {
  private readonly permissionManager: PermissionManager;
  private readonly fsPort: FileSystemPort;
  private readonly platform: NodeJS.Platform;

  constructor(options: SafeSearchServiceOptions) {
    this.permissionManager = options.permissionManager;
    this.fsPort = options.fsPort;
    this.platform = options.platform ?? process.platform;
  }

  private async assertReadable(targetPath: string, cwd: string) {
    const decision = await this.permissionManager.evaluateFileOperation("read", targetPath, cwd);
    if (decision.effect !== "allow") {
      throw new PermissionDeniedError(decision);
    }
    return decision;
  }

  async pathExists(targetPath: string, cwd: string): Promise<boolean> {
    const decision = await this.assertReadable(targetPath, cwd);
    try {
      await this.fsPort.lstat(decision.canonicalTarget);
      return true;
    } catch (error) {
      if (isEnoent(error)) {
        return false;
      }
      throw error;
    }
  }

  async statEntry(targetPath: string, cwd: string): Promise<FileStatInfo> {
    const decision = await this.assertReadable(targetPath, cwd);
    return this.fsPort.lstat(decision.canonicalTarget);
  }

  async listVisibleEntryNames(dirPath: string, cwd: string): Promise<string[]> {
    const pathLib = getPathLib(this.platform);
    const dirDecision = await this.assertReadable(dirPath, cwd);
    const entries = await this.fsPort.readdirWithTypes(dirDecision.canonicalTarget);

    const visible: string[] = [];
    for (const entry of entries) {
      const entryFullPath = pathLib.join(dirDecision.canonicalTarget, entry.name);
      const entryDecision = await this.permissionManager.evaluateFileOperation(
        "read",
        entryFullPath,
        cwd,
      );
      if (entryDecision.effect === "allow") {
        visible.push(entry.name);
      }
    }
    return visible;
  }

  async findFiles(
    searchPath: string,
    cwd: string,
    pattern: string,
    options: {
      readonly ignore: readonly string[];
      readonly limit: number;
      readonly signal?: AbortSignal;
    },
  ): Promise<string[]> {
    const pathLib = getPathLib(this.platform);
    const rootDecision = await this.assertReadable(searchPath, cwd);
    const rootCanonical = rootDecision.canonicalTarget;

    const results: string[] = [];
    const stack: Array<{ absDir: string; relPrefix: string }> = [
      { absDir: rootCanonical, relPrefix: "" },
    ];

    while (stack.length > 0 && results.length < options.limit) {
      if (options.signal?.aborted) {
        throw new Error("Operation aborted");
      }

      const current = stack.pop()!;
      let entries;
      try {
        entries = await this.fsPort.readdirWithTypes(current.absDir);
      } catch {
        continue;
      }

      const sorted = [...entries].sort((a, b) => a.name.localeCompare(b.name));
      const subdirs: Array<{ absDir: string; relPrefix: string }> = [];

      for (const entry of sorted) {
        if (results.length >= options.limit) {
          break;
        }
        if (options.signal?.aborted) {
          throw new Error("Operation aborted");
        }

        const fullPath = pathLib.join(current.absDir, entry.name);

        // ADR-0004: lstat every entry so DT_UNKNOWN filesystems work and symlinks/junctions are never followed
        let entryStat: FileStatInfo;
        try {
          entryStat = await this.fsPort.lstat(fullPath);
        } catch {
          continue;
        }

        if (entryStat.isSymbolicLink || entryStat.isSpecialDevice) {
          continue;
        }

        const relPosix = current.relPrefix ? `${current.relPrefix}/${entry.name}` : entry.name;

        if (entryStat.isDirectory) {
          if (shouldIgnoreDirName(entry.name, options.ignore)) {
            continue;
          }
          const dirDecision = await this.permissionManager.evaluateFileOperation(
            "read",
            fullPath,
            cwd,
          );
          if (dirDecision.effect !== "allow") {
            continue;
          }
          // Guard against a race replacing the directory with a symlink between lstat and realpath
          if (!sameCanonicalPath(dirDecision.canonicalTarget, fullPath, this.platform)) {
            continue;
          }
          subdirs.push({ absDir: dirDecision.canonicalTarget, relPrefix: relPosix });
          continue;
        }

        if (!entryStat.isFile) {
          continue;
        }

        const fileDecision = await this.permissionManager.evaluateFileOperation(
          "read",
          fullPath,
          cwd,
        );
        if (fileDecision.effect !== "allow") {
          continue;
        }

        if (matchGlobPattern(relPosix, pattern)) {
          results.push(relPosix);
        }
      }

      for (let i = subdirs.length - 1; i >= 0; i--) {
        stack.push(subdirs[i]!);
      }
    }

    return results;
  }

  async grepFiles(
    searchPath: string,
    cwd: string,
    params: {
      readonly pattern: string;
      readonly glob?: string;
      readonly ignoreCase?: boolean;
      readonly literal?: boolean;
      readonly context?: number;
      readonly limit?: number;
    },
    signal?: AbortSignal,
  ): Promise<SafeGrepResult> {
    const pathLib = getPathLib(this.platform);
    const rootDecision = await this.assertReadable(searchPath, cwd);
    const rootCanonical = rootDecision.canonicalTarget;

    let rootStat: FileStatInfo;
    try {
      rootStat = await this.fsPort.lstat(rootCanonical);
    } catch (error) {
      if (isEnoent(error)) {
        throw new Error(`Path not found: ${searchPath}`);
      }
      throw error;
    }

    const regexSource = params.literal ? escapeRegExp(params.pattern) : params.pattern;
    const matcher = new RegExp(regexSource, params.ignoreCase ? "i" : "");
    const effectiveLimit = Math.max(1, Math.floor(params.limit ?? DEFAULT_GREP_LIMIT));
    const contextLines = params.context && params.context > 0 ? Math.floor(params.context) : 0;

    const filesToScan: Array<{ absPath: string; relPath: string }> = [];

    if (rootStat.isFile) {
      filesToScan.push({
        absPath: rootCanonical,
        relPath: pathLib.basename(rootCanonical),
      });
    } else if (rootStat.isDirectory) {
      const defaultIgnore = ["**/node_modules/**", "**/.git/**"];
      const relFiles = await this.findFiles(rootCanonical, cwd, params.glob ?? "**/*", {
        ignore: defaultIgnore,
        limit: Number.MAX_SAFE_INTEGER,
        ...(signal ? { signal } : {}),
      });
      for (const relPosix of relFiles) {
        filesToScan.push({
          absPath: pathLib.join(rootCanonical, ...relPosix.split("/")),
          relPath: relPosix,
        });
      }
    } else {
      throw new Error(`Unsupported grep target: ${searchPath}`);
    }

    const output: SafeGrepLine[] = [];
    let matchCount = 0;
    let matchLimitReached = false;

    for (const file of filesToScan) {
      if (signal?.aborted) {
        throw new Error("Operation aborted");
      }

      const fileDecision = await this.permissionManager.evaluateFileOperation(
        "read",
        file.absPath,
        cwd,
      );
      if (fileDecision.effect !== "allow") {
        continue;
      }

      let buffer: Buffer;
      try {
        buffer = await this.fsPort.readFileSafe(
          fileDecision.canonicalTarget,
          fileDecision.expectedIdentity,
        );
      } catch {
        continue;
      }

      if (isBinaryBuffer(buffer)) {
        continue;
      }

      const textLines = splitContentLines(buffer.toString("utf-8"));
      const matchedIndices: number[] = [];

      for (let idx = 0; idx < textLines.length; idx++) {
        if (matcher.test(textLines[idx]!)) {
          matchedIndices.push(idx);
        }
      }

      if (matchedIndices.length === 0) {
        continue;
      }

      const selectedMatches: number[] = [];
      for (const idx of matchedIndices) {
        if (matchCount >= effectiveLimit) {
          matchLimitReached = true;
          break;
        }
        selectedMatches.push(idx);
        matchCount += 1;
      }

      if (selectedMatches.length === 0) {
        break;
      }

      const selectedSet = new Set(selectedMatches);
      const emitted = new Set<number>();

      for (const matchIdx of selectedMatches) {
        const start = Math.max(0, matchIdx - contextLines);
        const end = Math.min(textLines.length - 1, matchIdx + contextLines);
        for (let lineIdx = start; lineIdx <= end; lineIdx++) {
          if (emitted.has(lineIdx)) {
            continue;
          }
          emitted.add(lineIdx);
          output.push({
            relativePath: file.relPath,
            lineNumber: lineIdx + 1,
            lineText: textLines[lineIdx]!,
            isMatch: selectedSet.has(lineIdx),
          });
        }
      }

      if (matchLimitReached) {
        break;
      }
    }

    return {
      lines: output,
      matchCount,
      matchLimitReached,
      effectiveLimit,
    };
  }
}
