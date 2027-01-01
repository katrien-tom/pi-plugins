import { constants as fsConstants } from "node:fs";
import {
  createEditToolDefinition,
  createFindToolDefinition,
  createGrepToolDefinition,
  createLsToolDefinition,
  createReadToolDefinition,
  createWriteToolDefinition,
  DEFAULT_MAX_BYTES,
  formatSize,
  truncateHead,
  truncateLine,
  type EditOperations,
  type ExtensionAPI,
  type ExtensionContext,
  type FindOperations,
  type GrepToolDetails,
  type LsOperations,
  type ReadOperations,
  type WriteOperations,
} from "@earendil-works/pi-coding-agent";
import type { ApprovalManager, AuthorizedFileWrite } from "../core/approval-manager.ts";
import type { AuditRecorder } from "../core/audit-log.ts";
import type { GuardedFileIo } from "../core/guarded-file-io.ts";
import { normalizePiInputPath } from "../core/path-utils.ts";
import type { PermissionManager } from "../core/permission-manager.ts";
import type { SafeGrepResult, SafeSearchService } from "../core/safe-search.ts";
import {
  type ApprovalUiPort,
  type FileSystemPort,
  PermissionDeniedError,
} from "../core/types.ts";

export interface DefaultSearchToolsOverride {
  readonly ls?: ReturnType<typeof createLsToolDefinition>;
  readonly find?: ReturnType<typeof createFindToolDefinition>;
  readonly grep?: ReturnType<typeof createGrepToolDefinition>;
}

export interface FileAndSearchToolsContext {
  readonly registerManagedTool: ExtensionAPI["registerTool"];
  readonly permissionManager: PermissionManager;
  readonly approvalManager: ApprovalManager;
  readonly auditRecorder: AuditRecorder;
  readonly guardedFileIo: GuardedFileIo;
  readonly searchService: SafeSearchService;
  readonly fsPort: FileSystemPort;
  readonly homeDir: string;
  readonly platform: NodeJS.Platform;
  readonly getCurrentCwd: () => string;
  readonly normalizeCtx: (ctx: any) => { readonly effectiveCwd: string; readonly effectiveCtx: any };
  readonly createUiPort: (ctx: ExtensionContext | undefined) => ApprovalUiPort;
  readonly onContextSeen: (ctx: ExtensionContext | undefined) => void;
  readonly withApprovalsStatusRefresh: <T>(
    ctx: ExtensionContext | undefined,
    task: () => Promise<T>,
  ) => Promise<T>;
  readonly defaultSearchTools?: DefaultSearchToolsOverride;
}

function detectImageMimeFromMagicBytes(buf: Buffer): string | undefined {
  if (buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) {
    return "image/png";
  }
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return "image/jpeg";
  }
  if (
    buf.length >= 6 &&
    buf[0] === 0x47 &&
    buf[1] === 0x49 &&
    buf[2] === 0x46 &&
    buf[3] === 0x38 &&
    (buf[4] === 0x37 || buf[4] === 0x39) &&
    buf[5] === 0x61
  ) {
    return "image/gif";
  }
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return "image/webp";
  }
  return undefined;
}

function formatGrepToolResult(grepResult: SafeGrepResult) {
  if (grepResult.lines.length === 0) {
    return {
      content: [{ type: "text" as const, text: "No matches found" }],
      details: undefined,
    };
  }

  let linesTruncated = false;
  const formatted = grepResult.lines.map((entry) => {
    const { text, wasTruncated } = truncateLine(entry.lineText);
    if (wasTruncated) {
      linesTruncated = true;
    }
    return entry.isMatch
      ? `${entry.relativePath}:${entry.lineNumber}: ${text}`
      : `${entry.relativePath}-${entry.lineNumber}- ${text}`;
  });

  const truncation = truncateHead(formatted.join("\n"), { maxLines: Number.MAX_SAFE_INTEGER });
  let output = truncation.content;
  const details: GrepToolDetails = {};
  const notices: string[] = [];

  if (grepResult.matchLimitReached) {
    notices.push(
      `${grepResult.effectiveLimit} matches limit reached. Use limit=${grepResult.effectiveLimit * 2} for more`,
    );
    details.matchLimitReached = grepResult.effectiveLimit;
  }
  if (truncation.truncated) {
    notices.push(`${formatSize(DEFAULT_MAX_BYTES)} limit reached`);
    details.truncation = truncation;
  }
  if (linesTruncated) {
    notices.push("Some lines truncated to 500 chars. Use read tool to see full lines");
    details.linesTruncated = true;
  }
  if (notices.length > 0) {
    output += `\n\n[${notices.join(". ")}]`;
  }

  return {
    content: [{ type: "text" as const, text: output }],
    details: Object.keys(details).length > 0 ? details : undefined,
  };
}

export function registerFileAndSearchTools(deps: FileAndSearchToolsContext): void {
  const {
    registerManagedTool,
    permissionManager,
    approvalManager,
    auditRecorder,
    guardedFileIo,
    searchService,
    fsPort,
    homeDir,
    platform,
    getCurrentCwd,
    normalizeCtx,
    createUiPort,
    onContextSeen,
    withApprovalsStatusRefresh,
    defaultSearchTools,
  } = deps;

  const initialCwd = getCurrentCwd();

  const createRestrictedReadOperations = (effectiveCwd: string): ReadOperations => ({
    access: async (absolutePath) => {
      const decision = await permissionManager.evaluateFileOperation(
        "read",
        absolutePath,
        effectiveCwd,
      );
      if (decision.effect !== "allow") {
        throw new PermissionDeniedError(decision);
      }
      await fsPort.access(decision.canonicalTarget, fsConstants.R_OK);
    },
    readFile: async (absolutePath) =>
      (await guardedFileIo.readGuardedFile(absolutePath, effectiveCwd)).buffer,
    detectImageMimeType: async (absolutePath) => {
      const { buffer } = await guardedFileIo.readGuardedFile(absolutePath, effectiveCwd);
      return detectImageMimeFromMagicBytes(buffer);
    },
  });

  const createPerCallWriteOperations = (
    effectiveCwd: string,
    auth: AuthorizedFileWrite,
  ): WriteOperations => ({
    mkdir: (dirPath) => guardedFileIo.ensureAuthorizedParentDir(dirPath, effectiveCwd, auth),
    writeFile: (absolutePath, content) =>
      guardedFileIo.writeAuthorizedFile(absolutePath, content, effectiveCwd, auth),
  });

  const createPerCallEditOperations = (
    effectiveCwd: string,
    auth: AuthorizedFileWrite,
  ): EditOperations => {
    let pinnedIdentity = auth.expectedIdentity;
    return {
      access: async (absolutePath) => {
        const canonical = await guardedFileIo.resolveAuthorizedTarget(
          absolutePath,
          effectiveCwd,
          auth,
        );
        await fsPort.access(canonical, fsConstants.R_OK | fsConstants.W_OK);
      },
      readFile: async (absolutePath) => {
        const { buffer, identity } = await guardedFileIo.readAuthorizedFile(
          absolutePath,
          effectiveCwd,
          auth,
        );
        if (identity) {
          pinnedIdentity = identity;
        }
        return buffer;
      },
      writeFile: (absolutePath, content) =>
        guardedFileIo.writeAuthorizedFile(
          absolutePath,
          content,
          effectiveCwd,
          auth,
          pinnedIdentity,
        ),
    };
  };

  const restrictedLsOperations: LsOperations = {
    exists: (absolutePath) => searchService.pathExists(absolutePath, getCurrentCwd()),
    stat: async (absolutePath) => {
      const stat = await searchService.statEntry(absolutePath, getCurrentCwd());
      return { isDirectory: () => stat.isDirectory };
    },
    readdir: (absolutePath) => searchService.listVisibleEntryNames(absolutePath, getCurrentCwd()),
  };

  const restrictedFindOperations: FindOperations = {
    exists: (absolutePath) => searchService.pathExists(absolutePath, getCurrentCwd()),
    glob: (pattern, searchCwd, opts) =>
      searchService.findFiles(searchCwd, getCurrentCwd(), pattern, opts),
  };

  const defaultReadTool = createReadToolDefinition(initialCwd);
  const baseWriteTool = createWriteToolDefinition(initialCwd);
  const baseEditTool = createEditToolDefinition(initialCwd);

  const defaultLsTool = defaultSearchTools?.ls ?? createLsToolDefinition(initialCwd);
  const restrictedLsTool = createLsToolDefinition(initialCwd, {
    operations: restrictedLsOperations,
  });

  const defaultFindTool = defaultSearchTools?.find ?? createFindToolDefinition(initialCwd);
  const restrictedFindTool = createFindToolDefinition(initialCwd, {
    operations: restrictedFindOperations,
  });

  const defaultGrepTool = defaultSearchTools?.grep ?? createGrepToolDefinition(initialCwd);

  const registerModeSwitchedSearchTool = <T extends { name: string; execute: (...args: any[]) => any }>(
    defaultTool: T,
    restrictedTool: T,
  ) => {
    registerManagedTool({
      ...(defaultTool as any),
      defaultActive: false,
      async execute(toolCallId: any, params: any, signal: any, onUpdate: any, ctx: any) {
        const { effectiveCwd, effectiveCtx } = normalizeCtx(ctx);
        const searchDecision = permissionManager.evaluateSearchExecution();
        const delegate =
          searchDecision.effect === "allow-unrestricted" ? defaultTool : restrictedTool;
        try {
          return await delegate.execute(toolCallId, params, signal, onUpdate, effectiveCtx);
        } catch (error) {
          if (error instanceof PermissionDeniedError) {
            await auditRecorder.emit({
              event: "file.read",
              outcome: "deny",
              tool: defaultTool.name,
              target: error.decision.canonicalTarget ?? (typeof params?.path === "string" ? params.path : effectiveCwd),
              cwd: effectiveCwd,
              decisionSource: "policy",
              reason: error.decision.reason,
            });
          }
          throw error;
        }
      },
    });
  };

  const registerGuardedFileWriteTool = (
    toolName: "write" | "edit",
    defaultTool: any,
    createPerCallTool: (effectiveCwd: string, auth: AuthorizedFileWrite) => any,
    validateParams?: (params: any) => void,
  ) => {
    registerManagedTool({
      ...defaultTool,
      defaultActive: false,
      async execute(toolCallId: any, params: any, signal: any, onUpdate: any, ctx: any) {
        onContextSeen(ctx);
        const { effectiveCwd, effectiveCtx } = normalizeCtx(ctx);
        if (permissionManager.evaluateFileToolExecution(toolName).effect === "allow-unrestricted") {
          await auditRecorder.emit({
            event: "file.write",
            outcome: "allow",
            tool: toolName,
            target: typeof params?.path === "string" ? params.path : "",
            cwd: effectiveCwd,
            decisionSource: "full-access",
            reason: `File tool "${toolName}" allowed without plugin restrictions in full-access mode.`,
          });
          return defaultTool.execute(toolCallId, params, signal, onUpdate, effectiveCtx);
        }

        validateParams?.(params);
        const normalizedTarget = normalizePiInputPath(params.path, homeDir, platform);
        const auth = await withApprovalsStatusRefresh(effectiveCtx, () =>
          approvalManager.authorizeFileWrite({
            toolName,
            requestedPath: params.path,
            normalizedTargetPath: normalizedTarget,
            cwd: effectiveCwd,
            uiPort: createUiPort(ctx),
            ...(signal ? { signal } : {}),
          }),
        );
        const perCallTool = createPerCallTool(effectiveCwd, auth);
        try {
          return await perCallTool.execute(toolCallId, params, signal, onUpdate, effectiveCtx);
        } catch (error) {
          if (error instanceof PermissionDeniedError) {
            await auditRecorder.emit({
              event: "file.write",
              outcome: "deny",
              tool: toolName,
              target: error.decision.canonicalTarget ?? auth.canonicalTarget,
              cwd: effectiveCwd,
              decisionSource: "execution-toctou",
              reason: error.decision.reason,
            });
          }
          throw error;
        }
      },
    });
  };

  // defaultActive: false ensures overriding built-in tools never activates tools
  // that the user did not enable in their Pi session configuration.
  registerManagedTool({
    ...defaultReadTool,
    defaultActive: false,
    async execute(toolCallId, params, signal, onUpdate, ctx) {
      const { effectiveCwd, effectiveCtx } = normalizeCtx(ctx);
      if (permissionManager.evaluateFileToolExecution("read").effect === "allow-unrestricted") {
        return defaultReadTool.execute(toolCallId, params, signal, onUpdate, effectiveCtx);
      }

      const normalizedTarget = normalizePiInputPath(params.path, homeDir, platform);
      const decision = await permissionManager.evaluateFileOperation(
        "read",
        normalizedTarget,
        effectiveCwd,
      );
      if (decision.effect !== "allow") {
        await auditRecorder.emit({
          event: "file.read",
          outcome: "deny",
          tool: "read",
          target: decision.canonicalTarget ?? params.path,
          cwd: effectiveCwd,
          decisionSource: "policy",
          reason: decision.reason,
        });
        throw new PermissionDeniedError(decision);
      }
      const perCallReadTool = createReadToolDefinition(effectiveCwd, {
        operations: createRestrictedReadOperations(effectiveCwd),
      });
      try {
        return await perCallReadTool.execute(toolCallId, params, signal, onUpdate, effectiveCtx);
      } catch (error) {
        if (error instanceof PermissionDeniedError) {
          await auditRecorder.emit({
            event: "file.read",
            outcome: "deny",
            tool: "read",
            target: error.decision.canonicalTarget ?? decision.canonicalTarget,
            cwd: effectiveCwd,
            decisionSource: "execution-toctou",
            reason: error.decision.reason,
          });
        }
        throw error;
      }
    },
  });

  registerGuardedFileWriteTool("write", baseWriteTool, (effectiveCwd, auth) =>
    createWriteToolDefinition(effectiveCwd, {
      operations: createPerCallWriteOperations(effectiveCwd, auth),
    }),
  );

  registerGuardedFileWriteTool(
    "edit",
    baseEditTool,
    (effectiveCwd, auth) =>
      createEditToolDefinition(effectiveCwd, {
        operations: createPerCallEditOperations(effectiveCwd, auth),
      }),
    (params) => {
      if (!Array.isArray(params?.edits) || params.edits.length === 0) {
        throw new Error("Edit tool input is invalid. edits must contain at least one replacement.");
      }
    },
  );

  registerModeSwitchedSearchTool(defaultLsTool, restrictedLsTool);
  registerModeSwitchedSearchTool(defaultFindTool, restrictedFindTool);

  registerManagedTool({
    ...defaultGrepTool,
    defaultActive: false,
    async execute(toolCallId, params, signal, onUpdate, ctx) {
      const { effectiveCwd, effectiveCtx } = normalizeCtx(ctx);
      if (permissionManager.evaluateSearchExecution().effect === "allow-unrestricted") {
        return defaultGrepTool.execute(toolCallId, params, signal, onUpdate, effectiveCtx);
      }

      const normalizedTarget = normalizePiInputPath(params.path || ".", homeDir, platform);
      try {
        const grepResult = await searchService.grepFiles(
          normalizedTarget,
          effectiveCwd,
          {
            pattern: params.pattern,
            ...(params.glob !== undefined ? { glob: params.glob } : {}),
            ...(params.ignoreCase !== undefined ? { ignoreCase: params.ignoreCase } : {}),
            ...(params.literal !== undefined ? { literal: params.literal } : {}),
            ...(params.context !== undefined ? { context: params.context } : {}),
            ...(params.limit !== undefined ? { limit: params.limit } : {}),
          },
          signal,
        );
        return formatGrepToolResult(grepResult);
      } catch (error) {
        if (error instanceof PermissionDeniedError) {
          await auditRecorder.emit({
            event: "file.read",
            outcome: "deny",
            tool: "grep",
            target: error.decision.canonicalTarget ?? (params.path || "."),
            cwd: effectiveCwd,
            decisionSource: "policy",
            reason: error.decision.reason,
          });
        }
        throw error;
      }
    },
  });
}
