import { assertNonSuperuserRlsRole, checkRateLimit, withTenantContext } from '../dist/index.js';
import { SQL_FILES } from '../dist/sql.js';

const queries = [];
const fakeClient = {
  async query(text, values = []) {
    queries.push({ text: text.trim().replace(/\s+/g, ' '), values });
    if (text.includes('pg_catalog.pg_roles')) {
      return {
        rows: [{ role_name: 'app_user', rolsuper: false, rolbypassrls: false }],
      };
    }
    if (text.includes('increment_rate_limit_counter')) {
      return { rows: [{ count: 1 }] };
    }
    return { rows: [{ id: '11111111-1111-4111-8111-111111111111' }] };
  },
  release() {},
};

const fakePool = {
  async connect() {
    return fakeClient;
  },
};

const role = await assertNonSuperuserRlsRole(fakeClient);
const tenantId = '00000000-0000-4000-8000-000000000001';

const outcome = await withTenantContext(fakePool, tenantId, async (tx) => {
  const rate = await checkRateLimit(
    tx,
    tenantId,
    'user-1',
    { action: 'resource_write', limit: 10, window: 'minute' },
    { now: new Date('2026-01-01T00:00:30Z') },
  );
  const res = await tx.query('SELECT id FROM public.tenant_resources');
  return { count: rate.count, limited: rate.limited, rows: res.rows.length };
});

console.log(JSON.stringify({ sqlFiles: SQL_FILES, role, outcome, queryCount: queries.length }, null, 2));
