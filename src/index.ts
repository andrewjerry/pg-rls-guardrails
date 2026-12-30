export { RlsConfigurationError, type RlsErrorCode } from './errors.js';
export { checkRateLimit } from './rate-limit.js';
export {
  assertNonSuperuserRlsRole,
  DEFAULT_TENANT_SETTING,
  DEFAULT_USER_SETTING,
  validateSettingName,
  withTenantContext,
} from './tenant-context.js';
export type {
  PgClient,
  PgPool,
  PgQueryResult,
  RateLimitConfig,
  RateLimitOptions,
  RateLimitResult,
  RateLimitWindow,
  RlsRoleStatus,
  TenantContextOptions,
} from './types.js';
