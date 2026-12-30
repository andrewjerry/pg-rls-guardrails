# pg-rls-guardrails

[![CI](https://github.com/andrewjerry/pg-rls-guardrails/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/pg-rls-guardrails/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/andrewjerry/pg-rls-guardrails?include_prereleases&sort=semver)](https://github.com/andrewjerry/pg-rls-guardrails/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-22%2B-339933.svg)](https://nodejs.org/)

Multi-tenant PostgreSQL Row-Level Security (RLS) SQL templates, zero-dependency parameterized context helpers, and a non-superuser Docker integration harness that prevents silent tenant isolation bypasses behind transaction poolers.

## Quickstart

```bash
npm install pg-rls-guardrails
```

```js
import { assertNonSuperuserRlsRole, checkRateLimit, withTenantContext } from 'pg-rls-guardrails';
import { loadAllSql } from 'pg-rls-guardrails/sql';

await assertNonSuperuserRlsRole(appClient);
const rows = await withTenantContext(pool, tenantId, async (tx) => {
  const rate = await checkRateLimit(tx, tenantId, userId, { action: 'write', limit: 60, window: 'minute' });
  if (rate.limited) throw new Error('rate limited');
  return (await tx.query('SELECT id, name FROM public.tenant_resources')).rows;
});
```

Run the included self-contained example or the real PostgreSQL 16 test suite:

```bash
npm run quickstart
# With Docker running:
docker compose up -d --wait
PGHOST=127.0.0.1 PGPORT=5432 PGUSER=postgres PGPASSWORD=rls_local_dev PGDATABASE=rls_test npm run test:integration
docker compose down -v
```

Verified `npm run quickstart` output:

```json
{
  "sqlFiles": [
    "001_roles_and_schema.sql",
    "002_rls_policies.sql",
    "003_audit_and_rate_limit.sql"
  ],
  "role": {
    "roleName": "app_user",
    "isSuperuser": false,
    "bypassesRls": false
  },
  "outcome": {
    "count": 1,
    "limited": false,
    "rows": 1
  },
  "queryCount": 6
}
```

## Scope & Non-Goals

**Does:**
- Ships hardened SQL templates (`001_roles_and_schema.sql`, `002_rls_policies.sql`, `003_audit_and_rate_limit.sql`) with `FORCE ROW LEVEL SECURITY`, scalar-subquery `current_setting(...)` initPlan wrappers, append-only audit triggers, and atomic tenant-scoped rate limiting.
- Provides a zero-runtime-dependency TypeScript helper (`withTenantContext`, `assertNonSuperuserRlsRole`, `checkRateLimit`, `validateSettingName`, `RlsConfigurationError`) compatible with any `pg`-like client or pool via structural typing.
- Verifies real non-superuser (`NOSUPERUSER NOBYPASSRLS`) isolation, pooler safety across `COMMIT`/`ROLLBACK`, SQL injection resistance, audit immutability, and rate-limit enforcement against `postgres:16-alpine` in CI.

**Does not:**
- Replace an ORM, schema migration runner, or connection pooler (PgBouncer/Hyperdrive/RDS Proxy).
- Manage cloud IAM, credential rotation, TLS certificates, or PostgreSQL HA/backup operations.
- Implement application-level RBAC/ABAC policy engines or user authentication.

## Design Notes

- **Pooler-safe parameterization:** `withTenantContext` validates custom GUC names against `/^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$/` and executes `SELECT set_config($1, $2, true)` inside `BEGIN` ... `COMMIT`/`ROLLBACK`. Setting `is_local = true` binds the tenant context to the transaction instead of the backend session, preventing cross-tenant leakage under transaction pooling and eliminating SQL string interpolation.
- **Fail-closed defaults:** Policies wrap `NULLIF(current_setting('app.current_tenant_id', true), '')::uuid` in a scalar subquery so PostgreSQL evaluates it once per statement (initPlan) and returns zero rows when unset or empty. `assertNonSuperuserRlsRole` checks both `rolsuper` and `rolbypassrls` on `pg_catalog.pg_roles`, and `checkRateLimit` blocks requests (`limited: true, degraded: true`) when database calls fail unless `failClosed: false` is explicitly opted into.
- **Pinned `SECURITY DEFINER` surface:** Every `SECURITY DEFINER` helper and trigger pins `SET search_path = pg_catalog, public`, revokes `PUBLIC` execute grants, and restricts `rate_limit_counters` updates to the active `app.current_tenant_id`.

## Status

Active v0.x — APIs and SQL templates may shift before v1.0.

## License

Licensed under the [Apache License 2.0](LICENSE).
