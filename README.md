# pg-rls-guardrails

[![CI](https://github.com/andrewjerry/pg-rls-guardrails/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/pg-rls-guardrails/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/pg-rls-guardrails)](https://www.npmjs.com/package/pg-rls-guardrails)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-22%2B-339933.svg)](package.json)

SQL templates and parameterized context helpers for multi-tenant PostgreSQL Row-Level Security (RLS). Built to stop silent tenant isolation bypasses behind transaction poolers.

## Quickstart

```bash
npm install pg-rls-guardrails
```

```js
import { assertNonSuperuserRlsRole, checkRateLimit, withTenantContext } from 'pg-rls-guardrails';

await assertNonSuperuserRlsRole(appClient);
const rows = await withTenantContext(pool, tenantId, async (tx) => {
  const rate = await checkRateLimit(tx, tenantId, userId, { action: 'write', limit: 60, window: 'minute' });
  if (rate.limited) throw new Error('rate limited');
  return (await tx.query('SELECT id, name FROM public.tenant_resources')).rows;
});
```

Run the self-contained example or the PostgreSQL 16 integration suite:

```bash
npm run quickstart
# With Docker running:
docker compose up -d --wait
PGHOST=127.0.0.1 PGPORT=5432 PGUSER=postgres PGPASSWORD=rls_local_dev PGDATABASE=rls_test npm run test:integration
docker compose down -v
```

`npm run quickstart` output:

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

## What's included

- SQL templates (`001_roles_and_schema.sql`, `002_rls_policies.sql`, `003_audit_and_rate_limit.sql`) with `FORCE ROW LEVEL SECURITY` on tenant tables, scalar-subquery `current_setting(...)` initPlan wrappers, append-only audit triggers, and atomic tenant-scoped rate limiting.
- Zero-dependency TypeScript helpers (`withTenantContext`, `assertNonSuperuserRlsRole`, `checkRateLimit`, `validateSettingName`, `RlsConfigurationError`) compatible with any `pg`-like client or pool via structural typing.
- A Docker integration suite covering non-superuser (`NOSUPERUSER NOBYPASSRLS`) isolation, pooler safety across `COMMIT`/`ROLLBACK`, non-superuser table owners, SQL injection payloads, audit immutability, and rate-limit enforcement on `postgres:16-alpine`.

This stays focused on the RLS layer. ORMs, migration runners, connection poolers, cloud IAM, TLS, backups, and application-level RBAC belong elsewhere.

## Design notes

```mermaid
flowchart LR
  App["App Request"] --> Pool["PgBouncer Transaction Pool"]
  Pool --> Tx["BEGIN + set_config(tenant, true)"]
  Tx --> Data["Tenant Tables (FORCE RLS)"]
  Tx --> SecDef["SECURITY DEFINER (pinned search_path)"]
  SecDef --> Internal["audit_log / rate_limit_counters (ENABLE RLS + REVOKE ALL)"]
```

- **Pooler-safe parameterization:** `withTenantContext` validates custom GUC names against `/^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$/` and runs `SELECT set_config($1, $2, true)` inside `BEGIN` / `COMMIT` or `ROLLBACK`. Setting `is_local = true` binds tenant context to the transaction instead of the session, avoiding cross-tenant leakage behind PgBouncer transaction pooling and removing SQL string interpolation. When `ROLLBACK` fails, the rollback error is passed to `client.release(err)` so `pg` destroys the broken connection.
- **Fail-closed defaults:** Policies wrap `NULLIF(current_setting('app.current_tenant_id', true), '')::uuid` in a scalar subquery so PostgreSQL evaluates it once per statement (initPlan) and returns zero rows when unset or empty. `assertNonSuperuserRlsRole` checks both `rolsuper` and `rolbypassrls` on `pg_catalog.pg_roles`, and `checkRateLimit` blocks requests (`limited: true, degraded: true`) on database errors unless `failClosed: false` is set.
- **Pinned `SECURITY DEFINER` surface:** Every `SECURITY DEFINER` function pins `SET search_path = pg_catalog, public, pg_temp`, revokes `PUBLIC` execute grants, and restricts `rate_limit_counters` updates to the active `app.current_tenant_id`. Internal trigger/RPC-only tables (`audit_log`, `rate_limit_counters`) use `ENABLE ROW LEVEL SECURITY` + `REVOKE ALL` rather than `FORCE ROW LEVEL SECURITY` so non-superuser table owners on managed Postgres still work cleanly.

## Status

Pre-1.0 (`v0.x`). APIs may change before `v1.0`.

## License

Licensed under the [Apache License 2.0](LICENSE).
