# pg-rls-guardrails

Production multi-tenant PostgreSQL Row-Level Security patterns, pooler-safe helpers, and non-superuser CI verification.

**Target format:** SQL migrations, TypeScript helpers, and Docker Postgres CI test suite

## Planned Capabilities

- `FORCE ROW LEVEL SECURITY` templates with recursion-safe `SECURITY DEFINER STABLE` helpers
- Transaction-scoped `set_config(..., $1, true)` wrappers safe behind PgBouncer/Hyperdrive
- `(SELECT auth.uid())` initplan optimizations and allowlisted `SECURITY DEFINER` RPCs
- Atomic fail-closed Postgres rate-limit counters and PII-free audit triggers
- Non-superuser CI verifier that aborts if tests accidentally run as a superuser

## Status

Repository scaffolded. Code extraction, test suites, and initial `v0.1.0` release are in progress.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Andrew Jerry.
