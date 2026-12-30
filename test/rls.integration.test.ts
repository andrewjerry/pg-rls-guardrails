import { randomBytes } from 'node:crypto';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  assertNonSuperuserRlsRole,
  checkRateLimit,
  RlsConfigurationError,
  withTenantContext,
} from '../src/index.js';
import { loadAllSql } from '../src/sql.js';

const hasDbConfig = Boolean(
  process.env.DATABASE_URL || (process.env.PGHOST && process.env.PGUSER && process.env.PGPASSWORD),
);

const TENANT_A = '00000000-0000-4000-8000-0000000000a1';
const TENANT_B = '00000000-0000-4000-8000-0000000000b2';
const USER_A = '00000000-0000-4000-8000-0000000001a1';
const USER_B = '00000000-0000-4000-8000-0000000001b2';

function buildAdminConfig(): pg.PoolConfig {
  if (process.env.DATABASE_URL) {
    return { connectionString: process.env.DATABASE_URL };
  }
  return {
    host: process.env.PGHOST,
    port: process.env.PGPORT ? Number.parseInt(process.env.PGPORT, 10) : 5432,
    user: process.env.PGUSER,
    password: process.env.PGPASSWORD,
    database: process.env.PGDATABASE ?? 'rls_test',
  };
}

function buildRoleConfig(base: pg.PoolConfig, user: string, password: string): pg.PoolConfig {
  if (base.connectionString) {
    const url = new URL(base.connectionString);
    url.username = user;
    url.password = password;
    return { connectionString: url.toString(), max: 1 };
  }
  return { ...base, user, password, max: 1 };
}

describe.skipIf(!hasDbConfig)('PostgreSQL RLS integration (non-superuser)', () => {
  let adminPool: pg.Pool;
  let appPool: pg.Pool;
  let auditorPool: pg.Pool;

  let resourceAId = '';
  let resourceBId = '';

  beforeAll(async () => {
    const adminConfig = buildAdminConfig();
    adminPool = new pg.Pool({ ...adminConfig, max: 2 });

    const appPassword = randomBytes(24).toString('hex');
    const auditorPassword = randomBytes(24).toString('hex');

    // Apply SQL migrations in order and reset state for idempotent local reruns.
    await adminPool.query('DROP TABLE IF EXISTS public.rate_limit_counters CASCADE');
    await adminPool.query('DROP TABLE IF EXISTS public.audit_log CASCADE');
    await adminPool.query('DROP TABLE IF EXISTS public.tenant_resources CASCADE');
    await adminPool.query('DROP TABLE IF EXISTS public.tenant_memberships CASCADE');
    await adminPool.query('DROP TABLE IF EXISTS public.tenants CASCADE');

    const sqlFiles = await loadAllSql();
    await adminPool.query(sqlFiles['001_roles_and_schema.sql']);
    await adminPool.query(sqlFiles['002_rls_policies.sql']);
    await adminPool.query(sqlFiles['003_audit_and_rate_limit.sql']);

    // Hex-only random passwords generated at runtime avoid static literals.
    await adminPool.query(`ALTER ROLE app_user WITH LOGIN PASSWORD '${appPassword}'`);
    await adminPool.query(`ALTER ROLE readonly_auditor WITH LOGIN PASSWORD '${auditorPassword}'`);

    await adminPool.query(
      `INSERT INTO public.tenants (id, slug, name) VALUES ($1, 'tenant-a', 'Tenant A'), ($2, 'tenant-b', 'Tenant B')`,
      [TENANT_A, TENANT_B],
    );
    await adminPool.query(
      `INSERT INTO public.tenant_memberships (tenant_id, user_id, role, status)
       VALUES ($1, $3, 'owner', 'active'), ($2, $4, 'owner', 'active')`,
      [TENANT_A, TENANT_B, USER_A, USER_B],
    );

    const resA = await adminPool.query<{ id: string }>(
      `INSERT INTO public.tenant_resources (tenant_id, owner_id, name, payload)
       VALUES ($1, $2, 'alpha-secret', '{"tier":"pro"}'::jsonb) RETURNING id`,
      [TENANT_A, USER_A],
    );
    const resB = await adminPool.query<{ id: string }>(
      `INSERT INTO public.tenant_resources (tenant_id, owner_id, name, payload)
       VALUES ($1, $2, 'beta-secret', '{"tier":"std"}'::jsonb) RETURNING id`,
      [TENANT_B, USER_B],
    );
    resourceAId = resA.rows[0]?.id ?? '';
    resourceBId = resB.rows[0]?.id ?? '';

    appPool = new pg.Pool(buildRoleConfig(adminConfig, 'app_user', appPassword));
    auditorPool = new pg.Pool(buildRoleConfig(adminConfig, 'readonly_auditor', auditorPassword));
  });

  afterAll(async () => {
    await appPool?.end();
    await auditorPool?.end();
    await adminPool?.end();
  });

  it('rejects superuser role and accepts non-superuser NOBYPASSRLS role', async () => {
    const adminClient = await adminPool.connect();
    try {
      await expect(assertNonSuperuserRlsRole(adminClient)).rejects.toBeInstanceOf(
        RlsConfigurationError,
      );
    } finally {
      adminClient.release();
    }

    const appClient = await appPool.connect();
    try {
      const status = await assertNonSuperuserRlsRole(appClient);
      expect(status).toEqual({
        roleName: 'app_user',
        isSuperuser: false,
        bypassesRls: false,
      });
    } finally {
      appClient.release();
    }
  });

  it('fails closed with 0 rows when tenant context is unset, null, or empty', async () => {
    const direct = await appPool.query('SELECT id FROM public.tenant_resources');
    expect(direct.rows).toHaveLength(0);

    const nullRes = await withTenantContext(appPool, null, (tx) =>
      tx.query('SELECT id FROM public.tenant_resources'),
    );
    expect(nullRes.rows).toHaveLength(0);

    const emptyRes = await withTenantContext(appPool, '', (tx) =>
      tx.query('SELECT id FROM public.tenants'),
    );
    expect(emptyRes.rows).toHaveLength(0);
  });

  it('isolates SELECT, INSERT, UPDATE, and DELETE across tenants', async () => {
    const rowsA = await withTenantContext(appPool, TENANT_A, (tx) =>
      tx.query<{ id: string; tenant_id: string }>('SELECT id, tenant_id FROM public.tenant_resources'),
    );
    expect(rowsA.rows).toHaveLength(1);
    expect(rowsA.rows[0]?.tenant_id).toBe(TENANT_A);

    const rowsB = await withTenantContext(appPool, TENANT_B, (tx) =>
      tx.query<{ id: string; tenant_id: string }>('SELECT id, tenant_id FROM public.tenant_resources'),
    );
    expect(rowsB.rows).toHaveLength(1);
    expect(rowsB.rows[0]?.tenant_id).toBe(TENANT_B);

    // Cross-tenant INSERT must fail RLS WITH CHECK (SQLSTATE 42501).
    await expect(
      withTenantContext(appPool, TENANT_A, (tx) =>
        tx.query(
          `INSERT INTO public.tenant_resources (tenant_id, owner_id, name)
           VALUES ($1, $2, 'forged')`,
          [TENANT_B, USER_A],
        ),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    // Cross-tenant UPDATE and DELETE affect 0 rows.
    const updateRes = await withTenantContext(appPool, TENANT_A, (tx) =>
      tx.query(`UPDATE public.tenant_resources SET name = 'tampered' WHERE id = $1`, [resourceBId]),
    );
    expect(updateRes.rowCount).toBe(0);

    const deleteRes = await withTenantContext(appPool, TENANT_A, (tx) =>
      tx.query(`DELETE FROM public.tenant_resources WHERE id = $1`, [resourceBId]),
    );
    expect(deleteRes.rowCount).toBe(0);

    // Confirm Tenant B row is untouched.
    const checkB = await withTenantContext(appPool, TENANT_B, (tx) =>
      tx.query<{ name: string }>(`SELECT name FROM public.tenant_resources WHERE id = $1`, [
        resourceBId,
      ]),
    );
    expect(checkB.rows[0]?.name).toBe('beta-secret');
  });

  it('prevents context leakage on a single pooled connection across COMMIT and ROLLBACK', async () => {
    // appPool has max: 1, guaranteeing the exact same backend session is reused.
    await withTenantContext(appPool, TENANT_A, async (tx) => {
      const res = await tx.query('SELECT id FROM public.tenant_resources');
      expect(res.rows).toHaveLength(1);
    });

    // After COMMIT, a transaction without context must see 0 rows.
    await withTenantContext(appPool, null, async (tx) => {
      const res = await tx.query('SELECT id FROM public.tenant_resources');
      expect(res.rows).toHaveLength(0);
    });

    // Simulate an aborted transaction under Tenant A.
    await expect(
      withTenantContext(appPool, TENANT_A, async (tx) => {
        await tx.query('SELECT id FROM public.tenant_resources');
        throw new Error('forced rollback');
      }),
    ).rejects.toThrow('forced rollback');

    // Next transaction with null context must still fail closed.
    const afterRollback = await withTenantContext(appPool, null, (tx) =>
      tx.query('SELECT id FROM public.tenant_resources'),
    );
    expect(afterRollback.rows).toHaveLength(0);

    // Next transaction for Tenant B must see only Tenant B.
    const tenantBOnly = await withTenantContext(appPool, TENANT_B, (tx) =>
      tx.query<{ tenant_id: string }>('SELECT tenant_id FROM public.tenant_resources'),
    );
    expect(tenantBOnly.rows).toEqual([{ tenant_id: TENANT_B }]);
  });

  it('fails closed on SQL injection payloads passed as tenantId', async () => {
    const payloads = ["' OR '1'='1", "'; DROP TABLE public.tenant_resources; --"];
    for (const payload of payloads) {
      await expect(
        withTenantContext(appPool, payload, (tx) =>
          tx.query('SELECT id FROM public.tenant_resources'),
        ),
      ).rejects.toMatchObject({ code: '22P02' });
    }

    // Verify table and seeded rows remain intact.
    const intact = await adminPool.query('SELECT id FROM public.tenant_resources');
    expect(intact.rows).toHaveLength(2);
  });

  it('records append-only audit logs and prevents tampering', async () => {
    await withTenantContext(
      appPool,
      TENANT_A,
      async (tx) => {
        await tx.query(`UPDATE public.tenant_resources SET name = 'alpha-v2' WHERE id = $1`, [
          resourceAId,
        ]);
      },
      { userId: USER_A },
    );

    const logsA = await withTenantContext(appPool, TENANT_A, (tx) =>
      tx.query<{ action: string; tenant_id: string; metadata: Record<string, unknown> }>(
        'SELECT action, tenant_id, metadata FROM public.audit_log ORDER BY id',
      ),
    );
    expect(logsA.rows.length).toBeGreaterThanOrEqual(2);
    expect(logsA.rows.every((r) => r.tenant_id === TENANT_A)).toBe(true);
    expect(logsA.rows.some((r) => r.action === 'resource.updated')).toBe(true);
    // Ensure payload contents are not copied into audit metadata.
    expect(JSON.stringify(logsA.rows)).not.toContain('alpha-v2');

    // app_user cannot UPDATE or DELETE audit_log entries.
    await expect(
      withTenantContext(appPool, TENANT_A, (tx) =>
        tx.query(`DELETE FROM public.audit_log WHERE tenant_id = $1`, [TENANT_A]),
      ),
    ).rejects.toMatchObject({ code: '42501' });

    // Even table owner / superuser is blocked by the append-only trigger.
    await expect(
      adminPool.query(`DELETE FROM public.audit_log WHERE tenant_id = $1`, [TENANT_A]),
    ).rejects.toMatchObject({ code: '42501' });
  });

  it('enforces atomic tenant-scoped rate limiting and blocks direct table access', async () => {
    await expect(appPool.query('SELECT * FROM public.rate_limit_counters')).rejects.toMatchObject({
      code: '42501',
    });

    const now = new Date('2026-06-15T12:00:05Z');
    const results = await withTenantContext(appPool, TENANT_A, async (tx) => {
      const r1 = await checkRateLimit(
        tx,
        TENANT_A,
        USER_A,
        { action: 'api_write', limit: 2, window: 'minute' },
        { now },
      );
      const r2 = await checkRateLimit(
        tx,
        TENANT_A,
        USER_A,
        { action: 'api_write', limit: 2, window: 'minute' },
        { now },
      );
      const r3 = await checkRateLimit(
        tx,
        TENANT_A,
        USER_A,
        { action: 'api_write', limit: 2, window: 'minute' },
        { now },
      );
      return [r1, r2, r3];
    });

    expect(results.map((r) => [r.count, r.limited])).toEqual([
      [1, false],
      [2, false],
      [3, true],
    ]);

    // Tenant A cannot increment Tenant B's rate-limit counter (fail closed).
    const crossTenant = await withTenantContext(appPool, TENANT_A, (tx) =>
      checkRateLimit(
        tx,
        TENANT_B,
        USER_B,
        { action: 'api_write', limit: 2, window: 'minute' },
        { now },
      ),
    );
    expect(crossTenant.limited).toBe(true);
    expect(crossTenant.degraded).toBe(true);
  });

  it('allows readonly_auditor SELECT access while blocking writes', async () => {
    const read = await auditorPool.query('SELECT id FROM public.tenant_resources');
    expect(read.rows).toHaveLength(2);

    await expect(
      auditorPool.query(
        `INSERT INTO public.tenant_resources (tenant_id, owner_id, name)
         VALUES ($1, $2, 'should-fail')`,
        [TENANT_A, USER_A],
      ),
    ).rejects.toMatchObject({ code: '42501' });
  });

  it('evaluates has_active_membership without RLS recursion', async () => {
    const res = await withTenantContext(appPool, TENANT_A, (tx) =>
      tx.query<{ ok: boolean }>('SELECT public.has_active_membership($1, $2) AS ok', [
        TENANT_A,
        USER_A,
      ]),
    );
    expect(res.rows[0]?.ok).toBe(true);

    const wrong = await withTenantContext(appPool, TENANT_A, (tx) =>
      tx.query<{ ok: boolean }>('SELECT public.has_active_membership($1, $2) AS ok', [
        TENANT_A,
        USER_B,
      ]),
    );
    expect(wrong.rows[0]?.ok).toBe(false);
  });

  it('keeps audit triggers and rate limits working under a non-superuser table owner', async () => {
    const ownerRole = 'rls_managed_owner';
    await adminPool.query(`DROP ROLE IF EXISTS ${ownerRole}`);
    await adminPool.query(`CREATE ROLE ${ownerRole} NOLOGIN NOSUPERUSER NOBYPASSRLS`);
    await adminPool.query(`GRANT USAGE ON SCHEMA public TO ${ownerRole}`);

    try {
      await adminPool.query(`ALTER TABLE public.tenants OWNER TO ${ownerRole}`);
      await adminPool.query(`ALTER TABLE public.tenant_memberships OWNER TO ${ownerRole}`);
      await adminPool.query(`ALTER TABLE public.tenant_resources OWNER TO ${ownerRole}`);
      await adminPool.query(`ALTER TABLE public.audit_log OWNER TO ${ownerRole}`);
      await adminPool.query(`ALTER TABLE public.rate_limit_counters OWNER TO ${ownerRole}`);
      await adminPool.query(`ALTER FUNCTION public.prevent_audit_log_mutation() OWNER TO ${ownerRole}`);
      await adminPool.query(`ALTER FUNCTION public.audit_tenant_resource_change() OWNER TO ${ownerRole}`);
      await adminPool.query(
        `ALTER FUNCTION public.increment_rate_limit_counter(UUID, TEXT, TEXT, TIMESTAMPTZ) OWNER TO ${ownerRole}`,
      );
      await adminPool.query(
        `ALTER FUNCTION public.has_active_membership(UUID, UUID, TEXT[]) OWNER TO ${ownerRole}`,
      );

      // Update a tenant resource so the audit_tenant_resource_change SECURITY DEFINER trigger inserts into audit_log.
      await withTenantContext(
        appPool,
        TENANT_A,
        async (tx) => {
          await tx.query(`UPDATE public.tenant_resources SET name = 'alpha-v3' WHERE id = $1`, [
            resourceAId,
          ]);
        },
        { userId: USER_A },
      );

      // Increment rate_limit_counters via SECURITY DEFINER RPC.
      const now = new Date('2026-06-15T13:00:05Z');
      const rate = await withTenantContext(appPool, TENANT_A, (tx) =>
        checkRateLimit(
          tx,
          TENANT_A,
          USER_A,
          { action: 'owner_check', limit: 5, window: 'minute' },
          { now },
        ),
      );
      expect(rate.limited).toBe(false);
      expect(rate.count).toBe(1);
      expect(rate.degraded).toBe(false);

      // Direct table access remains blocked for app_user.
      await expect(appPool.query('SELECT * FROM public.rate_limit_counters')).rejects.toMatchObject({
        code: '42501',
      });
    } finally {
      await adminPool.query(`ALTER TABLE public.tenants OWNER TO CURRENT_USER`);
      await adminPool.query(`ALTER TABLE public.tenant_memberships OWNER TO CURRENT_USER`);
      await adminPool.query(`ALTER TABLE public.tenant_resources OWNER TO CURRENT_USER`);
      await adminPool.query(`ALTER TABLE public.audit_log OWNER TO CURRENT_USER`);
      await adminPool.query(`ALTER TABLE public.rate_limit_counters OWNER TO CURRENT_USER`);
      await adminPool.query(`ALTER FUNCTION public.prevent_audit_log_mutation() OWNER TO CURRENT_USER`);
      await adminPool.query(`ALTER FUNCTION public.audit_tenant_resource_change() OWNER TO CURRENT_USER`);
      await adminPool.query(
        `ALTER FUNCTION public.increment_rate_limit_counter(UUID, TEXT, TEXT, TIMESTAMPTZ) OWNER TO CURRENT_USER`,
      );
      await adminPool.query(
        `ALTER FUNCTION public.has_active_membership(UUID, UUID, TEXT[]) OWNER TO CURRENT_USER`,
      );
      await adminPool.query(`REVOKE USAGE ON SCHEMA public FROM ${ownerRole}`);
      await adminPool.query(`DROP ROLE IF EXISTS ${ownerRole}`);
    }
  });
});
