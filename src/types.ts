export interface PgQueryResult<TRow = Record<string, unknown>> {
  rows: TRow[];
  rowCount?: number | null;
}

export interface PgClient {
  query<TRow = Record<string, unknown>>(
    text: string,
    values?: readonly unknown[],
  ): Promise<PgQueryResult<TRow>>;
  release?: (err?: Error | boolean) => void;
}

export interface PgPool<TClient extends PgClient = PgClient> {
  connect(): Promise<TClient>;
}

export interface TenantContextOptions {
  /** Custom PostgreSQL GUC name in `namespace.key` format. Defaults to `app.current_tenant_id`. */
  settingName?: string;
  /** Optional user ID to set transaction-locally for audit triggers. */
  userId?: string | null;
  /** Custom PostgreSQL GUC name for `userId`. Defaults to `app.current_user_id`. */
  userSettingName?: string;
  /** When true, throws `RlsConfigurationError` instead of running with an empty (fail-closed) tenant context. */
  requireTenant?: boolean;
}

export interface RlsRoleStatus {
  roleName: string;
  isSuperuser: boolean;
  bypassesRls: boolean;
}

export type RateLimitWindow = 'minute' | 'hour';

export interface RateLimitConfig {
  action: string;
  limit: number;
  window: RateLimitWindow;
}

export interface RateLimitOptions {
  /** If true (default), DB errors or malformed responses block the request. */
  failClosed?: boolean;
  /** Optional clock override for deterministic tests. */
  now?: Date;
  /** Optional RPC schema/function override (validated against SQL identifier pattern). */
  functionName?: string;
}

export interface RateLimitResult {
  limited: boolean;
  count: number | null;
  limit: number;
  windowStart: Date;
  degraded: boolean;
}
