-- 001_roles_and_schema.sql
-- Least-privilege roles and generalized multi-tenant schema.
-- Compatible with PostgreSQL 15+ (gen_random_uuid() is built-in).

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'app_user') THEN
    -- Keep NOLOGIN in migrations so credentials are provisioned out-of-band.
    CREATE ROLE app_user NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'readonly_auditor') THEN
    CREATE ROLE readonly_auditor NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END;
$$;

-- Hardening: ensure unprivileged roles cannot create objects in public.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- Core multi-tenant tables
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS public.tenants (
  id         UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  slug       TEXT        NOT NULL UNIQUE,
  name       TEXT        NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.tenant_memberships (
  id         UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id  UUID        NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
  user_id    UUID        NOT NULL,
  role       TEXT        NOT NULL CHECK (role IN ('owner', 'admin', 'editor', 'viewer')),
  status     TEXT        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'invited', 'suspended')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, user_id)
);

CREATE INDEX IF NOT EXISTS tenant_memberships_user_idx
  ON public.tenant_memberships (user_id, tenant_id);

CREATE TABLE IF NOT EXISTS public.tenant_resources (
  id         UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id  UUID        NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
  owner_id   UUID        NOT NULL,
  name       TEXT        NOT NULL,
  payload    JSONB       NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS tenant_resources_tenant_created_idx
  ON public.tenant_resources (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS public.audit_log (
  id            BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id     UUID        NOT NULL,
  actor_id      UUID,
  action        TEXT        NOT NULL,
  resource_type TEXT        NOT NULL,
  resource_id   UUID,
  metadata      JSONB       NOT NULL DEFAULT '{}'::jsonb,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS audit_log_tenant_created_idx
  ON public.audit_log (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS public.rate_limit_counters (
  tenant_id    UUID        NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
  subject_id   TEXT        NOT NULL,
  action       TEXT        NOT NULL,
  window_start TIMESTAMPTZ NOT NULL,
  count        INTEGER     NOT NULL DEFAULT 1 CHECK (count > 0),
  PRIMARY KEY (tenant_id, subject_id, action, window_start)
);

-- ---------------------------------------------------------------------------
-- Grants (defense in depth alongside RLS)
-- ---------------------------------------------------------------------------

GRANT USAGE ON SCHEMA public TO app_user, readonly_auditor;

GRANT SELECT, INSERT, UPDATE, DELETE
  ON public.tenants, public.tenant_memberships, public.tenant_resources
  TO app_user;

-- app_user can read its tenant's audit log but cannot insert/update/delete directly.
GRANT SELECT ON public.audit_log TO app_user;

-- rate_limit_counters is accessed exclusively through SECURITY DEFINER RPCs.
REVOKE ALL ON public.rate_limit_counters FROM app_user, readonly_auditor, PUBLIC;

-- readonly_auditor gets SELECT only; explicit RLS policies restrict write operations.
GRANT SELECT
  ON public.tenants, public.tenant_memberships, public.tenant_resources, public.audit_log
  TO readonly_auditor;
