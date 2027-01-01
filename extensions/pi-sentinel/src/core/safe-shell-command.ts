import { expandHomePath, getPathLib, normalizeWindowsShellPath } from "./path-utils.ts";

export interface SafeReadOnlyCommandCheck {
  readonly safe: boolean;
  readonly reason: string;
  readonly commandName?: string;
  readonly args?: readonly string[];
  /** True when non-flag arguments may refer to filesystem paths (even bare filenames without slashes). */
  readonly inspectsFiles?: boolean;
  /** True when the command may recursively descend directories (e.g. rg, grep -r, tree, ls -R). */
  readonly recursiveInspection?: boolean;
}

// Reject any shell chaining, pipes, redirections, subshells, substitutions, or multiline input
// so a safe command prefix can never smuggle a second command or file redirection.
const UNSAFE_SHELL_SYNTAX_RE = /[\r\n\0|;&><`{}()]|\$\(|\$\{/;

const SIMPLE_READONLY_COMMANDS = new Set([
  "pwd",
  "get-location",
  "gl",
  "whoami",
  "hostname",
  "uname",
  "date",
  "get-date",
  "which",
  "where",
  "echo",
  "write-output",
  "true",
  "id",
  "printenv",
]);

const FILE_INSPECTION_COMMANDS = new Set([
  "ls",
  "dir",
  "get-childitem",
  "gci",
  "stat",
  "file",
  "wc",
  "head",
  "tail",
  "cat",
  "type",
  "get-content",
  "gc",
  "tree",
  "rg",
  "grep",
  "select-string",
]);

const VERSION_ONLY_COMMANDS = new Set([
  "node",
  "npm",
  "pnpm",
  "yarn",
  "npx",
  "python",
  "python3",
  "py",
  "pip",
  "pip3",
  "git",
  "gh",
  "cargo",
  "rustc",
  "go",
  "dotnet",
  "java",
  "javac",
  "tsc",
  "vitest",
  "docker",
  "wsl",
  "pwsh",
  "powershell",
  "bash",
  "curl",
]);

const SAFE_GIT_READONLY_SUBCOMMANDS = new Set([
  "status",
  "log",
  "show",
  "rev-parse",
  "describe",
  "ls-files",
  "ls-tree",
  "blame",
  "shortlog",
  "merge-base",
  "cat-file",
  "rev-list",
  "diff-index",
  "diff-files",
  "diff-tree",
  "name-rev",
]);

const GIT_DANGEROUS_LONG_FLAGS = new Set([
  "--config-env",
  "--exec-path",
  "--ext-diff",
  "--upload-pack",
  "--receive-pack",
  "--output",
  "--textconv",
]);

const GIT_BRANCH_READONLY_FLAGS = new Set([
  "-a",
  "--all",
  "-r",
  "--remotes",
  "-v",
  "-vv",
  "--verbose",
  "--list",
  "-l",
  "--show-current",
  "--contains",
  "--no-contains",
  "--merged",
  "--no-merged",
  "--sort",
  "--format",
  "--color",
  "--no-color",
]);

const GIT_TAG_READONLY_FLAGS = new Set([
  "-l",
  "--list",
  "-n",
  "--contains",
  "--no-contains",
  "--merged",
  "--no-merged",
  "--sort",
  "--format",
  "--points-at",
]);

const FILE_INSPECTION_BLOCKED_FLAGS = new Set([
  "-i",
  "--in-place",
  "-o",
  "--output",
  "--pre",
  "--pre-glob",
]);

/**
 * Splits a single simple shell command into argv tokens without executing a shell.
 * Returns `undefined` if quotes are unbalanced or unsafe shell metacharacters are present.
 */
export function tokenizeSimpleShellCommand(rawCommand: string): string[] | undefined {
  const trimmed = rawCommand.trim();
  if (!trimmed) {
    return undefined;
  }
  if (UNSAFE_SHELL_SYNTAX_RE.test(trimmed)) {
    return undefined;
  }

  const tokens: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let hasToken = false;

  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i]!;
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        current += ch;
      }
      continue;
    }
    if (inDouble) {
      if (ch === '"') {
        inDouble = false;
      } else if (ch === "$" && i + 1 < trimmed.length && /[A-Za-z_{@(]/.test(trimmed[i + 1]!)) {
        // Variable or subexpression interpolation inside double quotes cannot be statically verified
        return undefined;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      hasToken = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      hasToken = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(current);
        current = "";
        hasToken = false;
      }
      continue;
    }
    if (ch === "$" && i + 1 < trimmed.length && /[A-Za-z_{@(]/.test(trimmed[i + 1]!)) {
      return undefined;
    }
    current += ch;
    hasToken = true;
  }

  if (inSingle || inDouble) {
    return undefined;
  }
  if (hasToken) {
    tokens.push(current);
  }
  return tokens.length > 0 ? tokens : undefined;
}

function normalizeCommandBasename(rawToken: string): string {
  const base = rawToken.replace(/^.*[\\/]/, "").toLowerCase();
  return base.endsWith(".exe") || base.endsWith(".cmd") || base.endsWith(".bat")
    ? base.slice(0, -4)
    : base;
}

function isDangerousGitFlag(arg: string): boolean {
  // `-c` (config override) is case-sensitive in git; `-C` (chdir) is handled separately.
  if (arg === "-c" || (arg.startsWith("-c") && arg.length > 2 && !arg.startsWith("--")) || arg === "-o") {
    return true;
  }
  const lower = arg.toLowerCase();
  if (GIT_DANGEROUS_LONG_FLAGS.has(lower)) {
    return true;
  }
  return (
    lower.startsWith("--output=") ||
    lower.startsWith("--exec-path=") ||
    lower.startsWith("--config-env=")
  );
}

function isSafeGitCommand(args: readonly string[]): SafeReadOnlyCommandCheck {
  let idx = 0;
  while (idx < args.length) {
    const arg = args[idx]!;
    if (isDangerousGitFlag(arg)) {
      return { safe: false, reason: `git flag "${arg}" requires approval` };
    }
    if (arg === "-C") {
      if (idx + 1 >= args.length) {
        return { safe: false, reason: "git -C missing directory argument" };
      }
      idx += 2;
      continue;
    }
    if (arg === "--no-pager" || arg === "--bare" || arg === "--literal-pathspecs") {
      idx += 1;
      continue;
    }
    if (arg === "--version" || arg === "-v") {
      return idx === 0 && args.length === 1
        ? { safe: true, reason: "read-only git version check", commandName: "git", args }
        : { safe: false, reason: "unexpected arguments alongside git --version" };
    }
    if (arg.startsWith("-")) {
      return { safe: false, reason: `git global option "${arg}" requires approval` };
    }
    break;
  }

  const sub = args[idx]?.toLowerCase();
  if (!sub) {
    return { safe: false, reason: "git invocation without subcommand requires approval" };
  }
  const rest = args.slice(idx + 1);
  if (rest.some(isDangerousGitFlag)) {
    return { safe: false, reason: "git subcommand contains restricted option" };
  }

  if (SAFE_GIT_READONLY_SUBCOMMANDS.has(sub)) {
    return { safe: true, reason: `read-only git ${sub}`, commandName: "git", args };
  }

  if (sub === "diff") {
    return { safe: true, reason: "read-only git diff", commandName: "git", args };
  }

  if (sub === "branch") {
    for (const token of rest) {
      const flag = token.split("=")[0]!.toLowerCase();
      if (!token.startsWith("-") || !GIT_BRANCH_READONLY_FLAGS.has(flag)) {
        return { safe: false, reason: `git branch argument "${token}" may mutate branches` };
      }
    }
    return { safe: true, reason: "read-only git branch listing", commandName: "git", args };
  }

  if (sub === "tag") {
    if (rest.length === 0) {
      return { safe: true, reason: "read-only git tag listing", commandName: "git", args };
    }
    const firstFlag = rest[0]!.split("=")[0]!.toLowerCase();
    if (firstFlag === "-l" || firstFlag === "--list") {
      for (let i = 1; i < rest.length; i += 1) {
        const token = rest[i]!;
        if (token.startsWith("-") && !GIT_TAG_READONLY_FLAGS.has(token.split("=")[0]!.toLowerCase())) {
          return { safe: false, reason: `git tag option "${token}" requires approval` };
        }
      }
      return { safe: true, reason: "read-only git tag listing", commandName: "git", args };
    }
    return { safe: false, reason: "git tag without --list requires approval" };
  }

  if (sub === "remote") {
    if (
      rest.length === 0 ||
      (rest.length === 1 && (rest[0] === "-v" || rest[0] === "--verbose")) ||
      rest[0] === "get-url" ||
      rest[0] === "show"
    ) {
      return { safe: true, reason: "read-only git remote inspection", commandName: "git", args };
    }
    return { safe: false, reason: "git remote mutation requires approval" };
  }

  return { safe: false, reason: `git subcommand "${sub}" requires approval` };
}

/**
 * Classifies whether a shell command is strictly a single, side-effect-free read-only command.
 * Any chaining, piping, redirection, substitution, mutation flag, or unknown command fails closed.
 */
export function classifySafeReadOnlyShellCommand(rawCommand: string): SafeReadOnlyCommandCheck {
  const tokens = tokenizeSimpleShellCommand(rawCommand);
  if (!tokens || tokens.length === 0) {
    return {
      safe: false,
      reason: "command uses compound shell syntax, substitution, redirection, or unbalanced quotes",
    };
  }

  const cmd = normalizeCommandBasename(tokens[0]!);
  const args = tokens.slice(1);

  if (
    args.length === 1 &&
    (args[0] === "--version" || args[0] === "-v" || args[0] === "-V") &&
    VERSION_ONLY_COMMANDS.has(cmd)
  ) {
    return { safe: true, reason: `read-only version check (${cmd})`, commandName: cmd, args };
  }

  if (cmd === "git") {
    const gitCheck = isSafeGitCommand(args);
    return gitCheck.safe ? { ...gitCheck, inspectsFiles: true } : gitCheck;
  }

  if (SIMPLE_READONLY_COMMANDS.has(cmd)) {
    return { safe: true, reason: `read-only command (${cmd})`, commandName: cmd, args };
  }

  if (FILE_INSPECTION_COMMANDS.has(cmd)) {
    let recursiveInspection = cmd === "rg" || cmd === "tree";
    for (const arg of args) {
      const lower = arg.toLowerCase();
      const flag = lower.split("=")[0]!;
      if (FILE_INSPECTION_BLOCKED_FLAGS.has(flag)) {
        return { safe: false, reason: `option "${arg}" is not allowed for auto-allow` };
      }
      // Wildcards in file-inspection commands can expand onto symlinks pointing into protected dirs
      if (/[*?[\]]/.test(arg) && !arg.startsWith("-")) {
        return { safe: false, reason: `glob argument "${arg}" requires approval` };
      }
      if (
        flag === "-r" ||
        flag === "--recursive" ||
        flag === "-recurse" ||
        flag === "/s" ||
        (cmd === "grep" && /^-[a-z]*r[a-z]*$/i.test(flag)) ||
        (cmd === "ls" && /^-[a-z]*R[a-z]*$/.test(arg))
      ) {
        recursiveInspection = true;
      }
    }
    return {
      safe: true,
      reason: `read-only inspection command (${cmd})`,
      commandName: cmd,
      args,
      inspectsFiles: true,
      recursiveInspection,
    };
  }

  return { safe: false, reason: `command "${cmd}" is not in the read-only safe allowlist` };
}

/**
 * Extracts candidate filesystem path tokens from an already-tokenized simple command so callers
 * can verify no read-only auto-allowed command targets a Hard-Protected Path or denyRead rule.
 */
export function extractCandidatePathsFromArgs(
  args: readonly string[],
  cwd: string,
  homeDir: string,
  platform: NodeJS.Platform,
  options?: { readonly includeBareArgs?: boolean },
): string[] {
  const pathLib = getPathLib(platform);
  const candidates: string[] = [];
  const includeBareArgs = options?.includeBareArgs ?? false;

  for (const rawArg of args) {
    if (!rawArg || rawArg === "-") {
      continue;
    }
    // Extract value side of `--flag=value` if it looks path-like
    let value = rawArg;
    if (rawArg.startsWith("-")) {
      const eqIdx = rawArg.indexOf("=");
      if (eqIdx === -1) {
        continue;
      }
      value = rawArg.slice(eqIdx + 1);
      if (!value) {
        continue;
      }
    }

    const normalizedShell = platform === "win32" ? normalizeWindowsShellPath(value) : value;
    const expanded = expandHomePath(normalizedShell, homeDir, platform);
    const looksLikePath =
      includeBareArgs ||
      expanded !== value ||
      pathLib.isAbsolute(expanded) ||
      value.includes("/") ||
      value.includes("\\") ||
      value.startsWith(".") ||
      value.startsWith("~");

    if (looksLikePath) {
      candidates.push(pathLib.resolve(cwd, expanded));
    }
  }

  return candidates;
}
