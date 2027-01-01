import { createPiSentinelExtension } from "./pi/extension.ts";

export {
  JsonlAuditLogger,
  type AuditEventKind,
  type AuditLogEntry,
  type AuditLogInput,
  type AuditLoggerPort,
  type AuditOutcome,
} from "./core/audit-log.ts";
export { createPiSentinelExtension, type PiSentinelOptions } from "./pi/extension.ts";

const piSentinelExtension = createPiSentinelExtension();

export default piSentinelExtension;
