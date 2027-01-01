import { access } from "node:fs/promises";
import { createPiSentinelExtension, type PiSentinelOptions } from "../../src/pi/extension.ts";
import {
  createTempTestEnvironment,
  FakeExtensionHost,
  type FakeHostOptions,
  type TestTempEnvironment,
} from "./fake-extension-host.ts";

export async function fileExists(targetPath: string): Promise<boolean> {
  try {
    await access(targetPath);
    return true;
  } catch {
    return false;
  }
}

export function buildBashNodeCommand(script: string): string {
  const b64 = Buffer.from(script, "utf-8").toString("base64");
  const nodeExe = process.execPath.replace(/\\/g, "/");
  return `'${nodeExe}' -e "eval(Buffer.from('${b64}','base64').toString('utf8'))"`;
}

export interface TestEnvTracker {
  createEnv(): Promise<TestTempEnvironment>;
  loadHost(
    env: TestTempEnvironment,
    options?: {
      readonly host?: Partial<Omit<FakeHostOptions, "cwd">> & { readonly cwd?: string };
      readonly sentinel?: Partial<PiSentinelOptions>;
      readonly omitStartupCwd?: boolean;
      readonly omitSentinelHomeDir?: boolean;
    },
  ): Promise<FakeExtensionHost>;
  cleanupAll(): Promise<void>;
}

/**
 * Shared test harness managing temporary workspace lifecycle and Pi Sentinel host bootstrap.
 */
export function createTestEnvTracker(): TestEnvTracker {
  const envs: TestTempEnvironment[] = [];

  return {
    async createEnv(): Promise<TestTempEnvironment> {
      const env = await createTempTestEnvironment();
      envs.push(env);
      return env;
    },

    async loadHost(env, options) {
      const cwd = options?.host?.cwd ?? env.workspaceDir;
      const host = new FakeExtensionHost({
        ...options?.host,
        cwd,
      });
      await host.load(
        createPiSentinelExtension({
          ...(options?.omitStartupCwd ? {} : { startupCwd: cwd }),
          homeDir: env.homeDir,
          ...(options?.omitSentinelHomeDir ? {} : { sentinelHomeDir: env.sentinelHomeDir }),
          pluginRootDir: env.pluginRootDir,
          ...options?.sentinel,
        }),
      );
      return host;
    },

    async cleanupAll(): Promise<void> {
      while (envs.length > 0) {
        const env = envs.pop();
        if (env) {
          await env.cleanup();
        }
      }
    },
  };
}
