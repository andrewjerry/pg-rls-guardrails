import { describe, expect, it, vi } from 'vitest';
import {
  assertNonSuperuserRlsRole,
  checkRateLimit,
  DEFAULT_TENANT_SETTING,
  DEFAULT_USER_SETTING,
  RlsConfigurationError,
  validateSettingName,
  withTenantContext,
} from '../src/index.js';
import { getSqlFilePath, loadAllSql, loadSqlFile, SQL_FILES } from '../src/sql.js';
import type { PgClient, PgPool } from '../src/index.js';

interface RecordedQuery {
  text: string;
  values: readonly unknown[] | undefined;
}

function createMockClient(
  handler?: (text: string, values?: readonly unknown[]) => Promise<{ rows: Record<string, unknown>[] }>,
) {
  const queries: RecordedQuery[] = [];
  const release = vi.fn();
  const client: PgClient = {
    async query<TRow = Record<string, unknown>>(text: string, values?: readonly unknown[]) {
      queries.push({ text, values });
      if (handler) {
        const res = await handler(text, values);
        return { rows: res.rows as TRow[] };
      }
      return { rows: [] as TRow[] };
    },
    release,
  };
  return { client, queries, release };
}

function createMockPool(client: PgClient): { pool: PgPool; connect: ReturnType<typeof vi.fn> } {
  const connect = vi.fn(async () => client);
  return { pool: { connect }, connect };
}

describe('validateSettingName', () => {
  it('accepts valid two-part lowercase GUC names', () => {
    expect(validateSettingName('app.current_tenant_id')).toBe('app.current_tenant_id');
    expect(validateSettingName('my_app.tenant_2')).toBe('my_app.tenant_2');
    expect(validateSettingName('_priv._key')).toBe('_priv._key');
  });

  it.each([
    '',
    'tenant_id',
    'app.tenant.id',
    'App.tenant_id',
    'app.tenant_id; DROP TABLE tenants;--',
    "app.tenant_id'",
    'app.tenant id',
    '1app.tenant',
    'app.1tenant',
    'app."tenant"',
  ])('rejects invalid or unsafe setting name: %s', (bad) => {
    expect(() => validateSettingName(bad)).toThrowError(RlsConfigurationError);
    try {
      validateSettingName(bad);
    } catch (err) {
      expect(err).toBeInstanceOf(RlsConfigurationError);
      expect((err as RlsConfigurationError).code).toBe('INVALID_SETTING_NAME');
    }
  });
});

describe('withTenantContext', () => {
  it('uses parameterized transaction-local set_config instead of interpolated SET', async () => {
    const { client, queries, release } = createMockClient();
    const { pool } = createMockPool(client);
    const tenantId = '00000000-0000-4000-8000-000000000001';

    const result = await withTenantContext(pool, tenantId, async (tx) => {
      await tx.query('SELECT * FROM public.tenant_resources');
      return 'ok';
    });

    expect(result).toBe('ok');
    expect(queries).toEqual([
      { text: 'BEGIN', values: undefined },
      { text: 'SELECT set_config($1, $2, true)', values: [DEFAULT_TENANT_SETTING, tenantId] },
      { text: 'SELECT * FROM public.tenant_resources', values: undefined },
      { text: 'COMMIT', values: undefined },
    ]);
    expect(release).toHaveBeenCalledTimes(1);
  });

  it('binds SQL injection payloads as query parameters without interpolation', async () => {
    const payloads = ["' OR '1'='1", "'; DROP TABLE tenant_resources; --"];
    for (const payload of payloads) {
      const { client, queries } = createMockClient();
      await withTenantContext(client, payload, async () => undefined);

      const setConfigQuery = queries[1];
      expect(setConfigQuery?.text).toBe('SELECT set_config($1, $2, true)');
      expect(setConfigQuery?.text).not.toContain(payload);
      expect(setConfigQuery?.values).toEqual([DEFAULT_TENANT_SETTING, payload]);
    }
  });

  it('sets optional userId transaction-locally with validated setting name', async () => {
    const { client, queries } = createMockClient();
    await withTenantContext(
      client,
      '00000000-0000-4000-8000-000000000001',
      async () => undefined,
      {
        settingName: 'custom.tenant_id',
        userId: '00000000-0000-4000-8000-000000000099',
        userSettingName: 'custom.user_id',
      },
    );

    expect(queries[1]).toEqual({
      text: 'SELECT set_config($1, $2, true)',
      values: ['custom.tenant_id', '00000000-0000-4000-8000-000000000001'],
    });
    expect(queries[2]).toEqual({
      text: 'SELECT set_config($1, $2, true)',
      values: ['custom.user_id', '00000000-0000-4000-8000-000000000099'],
    });
  });

  it('clears the context to empty string when tenantId is null/undefined/whitespace', async () => {
    for (const emptyValue of [null, undefined, '', '   ']) {
      const { client, queries } = createMockClient();
      await withTenantContext(client, emptyValue, async () => 'done');
      expect(queries[1]).toEqual({
        text: 'SELECT set_config($1, $2, true)',
        values: [DEFAULT_TENANT_SETTING, ''],
      });
    }
  });

  it('supports default userSettingName when userId is null', async () => {
    const { client, queries } = createMockClient();
    await withTenantContext(client, '00000000-0000-4000-8000-000000000001', async () => undefined, {
      userId: null,
    });
    expect(queries[2]).toEqual({
      text: 'SELECT set_config($1, $2, true)',
      values: [DEFAULT_USER_SETTING, ''],
    });
  });

  it('throws MISSING_TENANT_ID when requireTenant is true and tenantId is missing', async () => {
    const { client, release } = createMockClient();
    const { pool, connect } = createMockPool(client);

    await expect(
      withTenantContext(pool, null, async () => 'never', { requireTenant: true }),
    ).rejects.toMatchObject({ code: 'MISSING_TENANT_ID' });

    expect(connect).not.toHaveBeenCalled();
    expect(release).not.toHaveBeenCalled();
  });

  it('rejects invalid settingName before acquiring a pooled connection', async () => {
    const { client } = createMockClient();
    const { pool, connect } = createMockPool(client);

    await expect(
      withTenantContext(pool, 'abc', async () => undefined, { settingName: 'bad;name' }),
    ).rejects.toMatchObject({ code: 'INVALID_SETTING_NAME' });

    expect(connect).not.toHaveBeenCalled();
  });

  it('rolls back and releases pooled client when callback throws', async () => {
    const { client, queries, release } = createMockClient();
    const { pool } = createMockPool(client);

    await expect(
      withTenantContext(pool, '00000000-0000-4000-8000-000000000001', async () => {
        throw new Error('boom');
      }),
    ).rejects.toThrow('boom');

    expect(queries.map((q) => q.text)).toEqual([
      'BEGIN',
      'SELECT set_config($1, $2, true)',
      'ROLLBACK',
    ]);
    expect(release).toHaveBeenCalledTimes(1);
  });

  it('preserves the original error and passes rollback error to release if ROLLBACK fails', async () => {
    const rollbackErr = new Error('rollback failed');
    const { client, release } = createMockClient(async (text) => {
      if (text === 'ROLLBACK') {
        throw rollbackErr;
      }
      return { rows: [] };
    });
    const { pool } = createMockPool(client);

    await expect(
      withTenantContext(pool, '00000000-0000-4000-8000-000000000001', async () => {
        throw new Error('original failure');
      }),
    ).rejects.toThrow('original failure');
    expect(release).toHaveBeenCalledTimes(1);
    expect(release).toHaveBeenCalledWith(rollbackErr);
  });

  it('does not call release when invoked with a direct client', async () => {
    const { client, release } = createMockClient();
    await withTenantContext(client, '00000000-0000-4000-8000-000000000001', async () => undefined);
    expect(release).not.toHaveBeenCalled();
  });
});

describe('assertNonSuperuserRlsRole', () => {
  it('succeeds for a non-superuser role without BYPASSRLS', async () => {
    const { client } = createMockClient(async () => ({
      rows: [{ role_name: 'app_user', rolsuper: false, rolbypassrls: false }],
    }));
    await expect(assertNonSuperuserRlsRole(client)).resolves.toEqual({
      roleName: 'app_user',
      isSuperuser: false,
      bypassesRls: false,
    });
  });

  it('throws UNSAFE_DATABASE_ROLE for SUPERUSER', async () => {
    const { client } = createMockClient(async () => ({
      rows: [{ role_name: 'postgres', rolsuper: true, rolbypassrls: false }],
    }));
    await expect(assertNonSuperuserRlsRole(client)).rejects.toMatchObject({
      code: 'UNSAFE_DATABASE_ROLE',
    });
  });

  it('throws UNSAFE_DATABASE_ROLE for non-superuser with BYPASSRLS', async () => {
    const { client } = createMockClient(async () => ({
      rows: [{ role_name: 'service_admin', rolsuper: false, rolbypassrls: true }],
    }));
    await expect(assertNonSuperuserRlsRole(client)).rejects.toMatchObject({
      code: 'UNSAFE_DATABASE_ROLE',
    });
  });

  it('throws ROLE_CHECK_FAILED when current_user is not returned', async () => {
    const { client } = createMockClient(async () => ({ rows: [] }));
    await expect(assertNonSuperuserRlsRole(client)).rejects.toMatchObject({
      code: 'ROLE_CHECK_FAILED',
    });
  });
});

describe('checkRateLimit', () => {
  const tenantId = '00000000-0000-4000-8000-000000000001';
  const now = new Date('2026-06-15T12:34:56.789Z');

  it('increments atomically and allows requests within limit', async () => {
    const { client, queries } = createMockClient(async () => ({ rows: [{ count: 3 }] }));
    const res = await checkRateLimit(
      client,
      tenantId,
      'user-1',
      { action: 'write', limit: 3, window: 'minute' },
      { now },
    );

    expect(res).toEqual({
      limited: false,
      count: 3,
      limit: 3,
      windowStart: new Date('2026-06-15T12:34:00.000Z'),
      degraded: false,
    });
    expect(queries[0]?.values).toEqual([tenantId, 'user-1', 'write', '2026-06-15T12:34:00.000Z']);
  });

  it('blocks requests above limit and parses string counts', async () => {
    const { client } = createMockClient(async () => ({ rows: [{ count: '6' }] }));
    const res = await checkRateLimit(
      client,
      tenantId,
      'user-1',
      { action: 'export', limit: 5, window: 'hour' },
      { now },
    );

    expect(res.limited).toBe(true);
    expect(res.count).toBe(6);
    expect(res.windowStart.toISOString()).toBe('2026-06-15T12:00:00.000Z');
  });

  it('fails closed on DB errors by default and respects failClosed: false', async () => {
    const { client } = createMockClient(async () => {
      throw new Error('connection reset');
    });

    const closed = await checkRateLimit(
      client,
      tenantId,
      'user-1',
      { action: 'auth', limit: 5, window: 'minute' },
      { now },
    );
    expect(closed).toEqual({
      limited: true,
      count: null,
      limit: 5,
      windowStart: new Date('2026-06-15T12:34:00.000Z'),
      degraded: true,
    });

    const open = await checkRateLimit(
      client,
      tenantId,
      'user-1',
      { action: 'auth', limit: 5, window: 'minute' },
      { now, failClosed: false },
    );
    expect(open.limited).toBe(false);
    expect(open.degraded).toBe(true);
  });

  it('rejects invalid config and function names', async () => {
    const { client } = createMockClient();
    await expect(
      checkRateLimit(client, tenantId, 'u1', { action: 'a', limit: 0, window: 'minute' }),
    ).rejects.toMatchObject({ code: 'INVALID_RATE_LIMIT_CONFIG' });
    await expect(
      checkRateLimit(client, '', 'u1', { action: 'a', limit: 5, window: 'minute' }),
    ).rejects.toMatchObject({ code: 'MISSING_TENANT_ID' });
    await expect(
      checkRateLimit(
        client,
        tenantId,
        'u1',
        { action: 'a', limit: 5, window: 'minute' },
        { functionName: 'public.fn; DROP TABLE tenants;--' },
      ),
    ).rejects.toMatchObject({ code: 'INVALID_FUNCTION_NAME' });
  });
});

describe('sql loaders', () => {
  it('loads all SQL guardrail files with required hardening directives', async () => {
    expect(SQL_FILES).toEqual([
      '001_roles_and_schema.sql',
      '002_rls_policies.sql',
      '003_audit_and_rate_limit.sql',
    ]);
    expect(getSqlFilePath('002_rls_policies.sql')).toContain('002_rls_policies.sql');

    const policies = await loadSqlFile('002_rls_policies.sql');
    expect(policies).toContain('ALTER TABLE public.tenants             FORCE ROW LEVEL SECURITY;');
    expect(policies).toContain('ALTER TABLE public.tenant_memberships  FORCE ROW LEVEL SECURITY;');
    expect(policies).toContain('ALTER TABLE public.tenant_resources    FORCE ROW LEVEL SECURITY;');
    expect(policies).not.toContain('ALTER TABLE public.audit_log           FORCE ROW LEVEL SECURITY;');
    expect(policies).not.toContain('ALTER TABLE public.rate_limit_counters FORCE ROW LEVEL SECURITY;');
    expect(policies).toContain("(SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)");
    expect(policies).toContain('SET search_path = pg_catalog, public, pg_temp');

    const all = await loadAllSql();
    expect(Object.keys(all)).toEqual([...SQL_FILES]);
    expect(all['003_audit_and_rate_limit.sql']).toContain('SET search_path = pg_catalog, public, pg_temp');
  });
});
