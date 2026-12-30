import { RlsConfigurationError } from './errors.js';
import type { PgClient, PgPool, RlsRoleStatus, TenantContextOptions } from './types.js';

export const DEFAULT_TENANT_SETTING = 'app.current_tenant_id';
export const DEFAULT_USER_SETTING = 'app.current_user_id';

// PostgreSQL custom GUCs must be a two-part lowercase identifier (`prefix.name`).
const SETTING_NAME_PATTERN = /^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$/;

export function validateSettingName(settingName: string): string {
  if (typeof settingName !== 'string' || !SETTING_NAME_PATTERN.test(settingName)) {
    throw new RlsConfigurationError(
      'INVALID_SETTING_NAME',
      `Invalid PostgreSQL GUC setting name: must match ${SETTING_NAME_PATTERN.source}`,
    );
  }
  return settingName;
}

function isPgPool<TClient extends PgClient>(
  poolOrClient: PgPool<TClient> | TClient,
): poolOrClient is PgPool<TClient> {
  return typeof (poolOrClient as PgPool<TClient>).connect === 'function';
}

function normalizeContextValue(value: string | null | undefined): string {
  if (typeof value !== 'string') {
    return '';
  }
  return value.trim();
}

/**
 * Executes `fn` inside a transaction with transaction-local (`is_local = true`)
 * PostgreSQL GUC settings via parameterized `set_config($1, $2, true)`.
 *
 * Using `set_config(..., true)` instead of session-scoped `SET` prevents
 * cross-tenant context leakage behind PgBouncer transaction pooling and
 * eliminates SQL string interpolation.
 */
export async function withTenantContext<T, TClient extends PgClient>(
  poolOrClient: PgPool<TClient> | TClient,
  tenantId: string | null | undefined,
  fn: (client: TClient) => Promise<T>,
  options: TenantContextOptions = {},
): Promise<T> {
  const settingName = validateSettingName(options.settingName ?? DEFAULT_TENANT_SETTING);
  const normalizedTenantId = normalizeContextValue(tenantId);

  if (options.requireTenant && normalizedTenantId === '') {
    throw new RlsConfigurationError(
      'MISSING_TENANT_ID',
      'Tenant ID is required when requireTenant is enabled',
    );
  }

  const hasUserOption = options.userId !== undefined;
  const userSettingName = hasUserOption
    ? validateSettingName(options.userSettingName ?? DEFAULT_USER_SETTING)
    : undefined;
  const normalizedUserId = normalizeContextValue(options.userId);

  const acquiredFromPool = isPgPool(poolOrClient);
  const client = acquiredFromPool ? await poolOrClient.connect() : poolOrClient;

  let transactionOpen = false;
  let releaseError: Error | undefined;
  try {
    await client.query('BEGIN');
    transactionOpen = true;

    // Always call set_config with is_local = true (even with '') so pooled
    // connections cannot retain a stale value from a prior statement in the tx.
    await client.query('SELECT set_config($1, $2, true)', [settingName, normalizedTenantId]);

    if (userSettingName !== undefined) {
      await client.query('SELECT set_config($1, $2, true)', [userSettingName, normalizedUserId]);
    }

    const result = await fn(client);
    await client.query('COMMIT');
    transactionOpen = false;
    return result;
  } catch (err) {
    if (transactionOpen) {
      try {
        await client.query('ROLLBACK');
      } catch (rollbackErr) {
        // Destroy the broken pooled connection while preserving the original error.
        releaseError = rollbackErr instanceof Error ? rollbackErr : new Error(String(rollbackErr));
      }
    }
    throw err;
  } finally {
    if (acquiredFromPool && typeof client.release === 'function') {
      if (releaseError !== undefined) {
        client.release(releaseError);
      } else {
        client.release();
      }
    }
  }
}

interface PgRoleRow {
  role_name: string;
  rolsuper: boolean;
  rolbypassrls: boolean;
}

/**
 * Verifies the connected database role cannot bypass Row Level Security.
 * Checks both `rolsuper` and `rolbypassrls` on `pg_catalog.pg_roles` because
 * a non-superuser granted `BYPASSRLS` silently disables RLS enforcement.
 */
export async function assertNonSuperuserRlsRole(client: PgClient): Promise<RlsRoleStatus> {
  const result = await client.query<PgRoleRow>(
    `SELECT r.rolname AS role_name, r.rolsuper, r.rolbypassrls
     FROM pg_catalog.pg_roles AS r
     WHERE r.rolname = current_user`,
  );

  const row = result.rows[0];
  if (!row) {
    throw new RlsConfigurationError(
      'ROLE_CHECK_FAILED',
      'Unable to inspect current_user in pg_catalog.pg_roles',
    );
  }

  const status: RlsRoleStatus = {
    roleName: row.role_name,
    isSuperuser: Boolean(row.rolsuper),
    bypassesRls: Boolean(row.rolbypassrls),
  };

  if (status.isSuperuser || status.bypassesRls) {
    const reasons: string[] = [];
    if (status.isSuperuser) reasons.push('SUPERUSER');
    if (status.bypassesRls) reasons.push('BYPASSRLS');
    throw new RlsConfigurationError(
      'UNSAFE_DATABASE_ROLE',
      `Database role "${status.roleName}" has ${reasons.join(' and ')} privileges and bypasses RLS`,
    );
  }

  return status;
}
