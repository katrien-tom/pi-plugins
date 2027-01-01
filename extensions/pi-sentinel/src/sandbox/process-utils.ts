import { spawn } from "node:child_process";

export interface KillableProcessLike {
  readonly pid?: number | undefined;
  kill(signal?: NodeJS.Signals | number): boolean;
}

export interface KillProcessTreeOptions {
  readonly platform?: NodeJS.Platform;
  /**
   * When `true` (default), terminates immediately (`taskkill /T /F` on Windows, `SIGKILL` on POSIX).
   * When `false`, sends `SIGTERM` to the POSIX process group first and escalates to `SIGKILL` after `escalationMs`.
   */
  readonly forceImmediate?: boolean;
  readonly escalationMs?: number;
}

function safeKill(proc: KillableProcessLike, signal?: NodeJS.Signals): void {
  try {
    proc.kill(signal);
  } catch {
    // Ignore already-exited process
  }
}

export function killProcessTreeBestEffort(
  proc: KillableProcessLike,
  options: KillProcessTreeOptions = {},
): void {
  const platform = options.platform ?? process.platform;
  const forceImmediate = options.forceImmediate ?? true;
  const pid = proc.pid;

  if (!pid) {
    safeKill(proc, forceImmediate ? "SIGKILL" : undefined);
    return;
  }

  if (platform === "win32") {
    try {
      const killer = spawn("taskkill", ["/PID", String(pid), "/T", "/F"], {
        stdio: "ignore",
        windowsHide: true,
      });
      killer.on("error", () => safeKill(proc, "SIGKILL"));
    } catch {
      safeKill(proc, "SIGKILL");
    }
    return;
  }

  if (forceImmediate) {
    try {
      process.kill(-pid, "SIGKILL");
    } catch {
      safeKill(proc, "SIGKILL");
    }
    return;
  }

  try {
    process.kill(-pid, "SIGTERM");
  } catch {
    safeKill(proc, "SIGTERM");
  }

  const escalationMs = options.escalationMs ?? 1_500;
  const escalation = setTimeout(() => {
    try {
      process.kill(-pid, "SIGKILL");
    } catch {
      safeKill(proc, "SIGKILL");
    }
  }, escalationMs);
  escalation.unref();
}
