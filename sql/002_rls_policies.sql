-- 002_rls_policies.sql
-- Enables and forces Row Level Security on every tenant-scoped table.
-- Uses scalar-subquery wrapping for current_setting(...) so PostgreSQL
-- evaluates the GUC once per statement (initPlan) instead of per row.
-- Every policy fails closed (0 rows / write denied) when app.current_tenant_id
-- is unset or empty.

-- ---------------------------------------------------------------------------
-- Force RLS on all tenant tables (prevents table-owner bypass)
-- ---------------------------------------------------------------------------

-- Keep FORCE ROW LEVEL SECURITY on tenant data tables so table owners cannot
-- bypass isolation. Internal trigger/RPC-only tables (audit_log,
-- rate_limit_counters) use ENABLE ROW LEVEL SECURITY + REVOKE ALL so
-- SECURITY DEFINER functions still work under non-superuser table owners on
-- managed Postgres.

ALTER TABLE public.tenants             ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenants             FORCE ROW LEVEL SECURITY;

ALTER TABLE public.tenant_memberships  ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_memberships  FORCE ROW LEVEL SECURITY;

ALTER TABLE public.tenant_resources    ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_resources    FORCE ROW LEVEL SECURITY;

ALTER TABLE public.audit_log           ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.rate_limit_counters ENABLE ROW LEVEL SECURITY;

-- ---------------------------------------------------------------------------
-- Recursion-safe helper (pinned search_path to prevent hijacking)
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.has_active_membership(
  p_tenant_id UUID,
  p_user_id   UUID,
  p_roles     TEXT[] DEFAULT ARRAY['owner', 'admin', 'editor', 'viewer']
)
RETURNS BOOLEAN
LANGUAGE sql
SECURITY DEFINER
STABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.tenant_memberships AS m
    WHERE m.tenant_id = p_tenant_id
      AND m.user_id = p_user_id
      AND m.status = 'active'
      AND m.role = ANY (p_roles)
  );
$$;

REVOKE ALL ON FUNCTION public.has_active_membership(UUID, UUID, TEXT[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.has_active_membership(UUID, UUID, TEXT[]) TO app_user, readonly_auditor;

-- ---------------------------------------------------------------------------
-- tenants
-- ---------------------------------------------------------------------------

DROP POLICY IF EXISTS tenants_select_tenant ON public.tenants;
CREATE POLICY tenants_select_tenant
  ON public.tenants FOR SELECT TO app_user
  USING (id = (SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid));

DROP POLICY IF EXISTS tenants_insert_tenant ON public.tenants;
CREATE POLICY tenants_insert_tenant
  ON public.tenants FOR INSERT TO app_user
  WITH CHECK (id = (SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid));

DROP POLICY IF EXISTS tenants_update_tenant ON public.tenants;
CREATE POLICY tenants_update_tenant
  ON public.tenants FOR UPDATE TO app_user
  USING (id = (SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid))
  WITH CHECK (id = (SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid));

DROP POLICY IF EXISTS tenants_delete_tenant ON public.tenants;
CREATE POLICY tenants_delete_tenant
  ON public.tenants FOR DELETE TO app_user
  USING (id = (SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid));

DROP POLICY IF EXISTS tenants_auditor_select ON public.tenants;
CREATE POLICY tenants_auditor_select
  ON public.tenants FOR SELECT TO readonly_auditor
  USING (true);

-- ---------------------------------------------------------------------------
-- tenant_memberships
-- ---------------------------------------------------------------------------

DROP POLICY IF EXISTS memberships_select_tenant ON public.tenant_memberships;
CREATE POLICY memberships_select_tenant
  ON public.tenant_memberships FOR SELECT TO app_user
  USING (tenant_id = (SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid));

DROP POLICY IF EXISTS memberships_insert_tenant ON public.tenant_memberships;
CREATE POLICY memberships_insert_tenant
  ON public.tenant_memberships FOR INSERT TO app_user
  WITH CHECK (tenant_id = (SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid));

DROP POLICY IF EXISTS memberships_update_tenant ON public.tenant_memberships;
CREATE POLICY memberships_update_tenant
  ON public.tenant_memberships FOR UPDATE TO app_user
  USING (tenant_id = (SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid))
  WITH CHECK (tenant_id = (SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid));

DROP POLICY IF EXISTS memberships_delete_tenant ON public.tenant_memberships;
CREATE POLICY memberships_delete_tenant
  ON public.tenant_memberships FOR DELETE TO app_user
  USING (tenant_id = (SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid));

DROP POLICY IF EXISTS memberships_auditor_select ON public.tenant_memberships;
CREATE POLICY memberships_auditor_select
  ON public.tenant_memberships FOR SELECT TO readonly_auditor
  USING (true);

-- ---------------------------------------------------------------------------
-- tenant_resources
-- ---------------------------------------------------------------------------

DROP POLICY IF EXISTS resources_select_tenant ON public.tenant_resources;
CREATE POLICY resources_select_tenant
  ON public.tenant_resources FOR SELECT TO app_user
  USING (tenant_id = (SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid));

DROP POLICY IF EXISTS resources_insert_tenant ON public.tenant_resources;
CREATE POLICY resources_insert_tenant
  ON public.tenant_resources FOR INSERT TO app_user
  WITH CHECK (tenant_id = (SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid));

DROP POLICY IF EXISTS resources_update_tenant ON public.tenant_resources;
CREATE POLICY resources_update_tenant
  ON public.tenant_resources FOR UPDATE TO app_user
  USING (tenant_id = (SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid))
  WITH CHECK (tenant_id = (SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid));

DROP POLICY IF EXISTS resources_delete_tenant ON public.tenant_resources;
CREATE POLICY resources_delete_tenant
  ON public.tenant_resources FOR DELETE TO app_user
  USING (tenant_id = (SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid));

DROP POLICY IF EXISTS resources_auditor_select ON public.tenant_resources;
CREATE POLICY resources_auditor_select
  ON public.tenant_resources FOR SELECT TO readonly_auditor
  USING (true);

-- ---------------------------------------------------------------------------
-- audit_log (read-scoped per tenant; writes exclusively via trigger)
-- ---------------------------------------------------------------------------

DROP POLICY IF EXISTS audit_log_select_tenant ON public.audit_log;
CREATE POLICY audit_log_select_tenant
  ON public.audit_log FOR SELECT TO app_user
  USING (tenant_id = (SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid));

DROP POLICY IF EXISTS audit_log_auditor_select ON public.audit_log;
CREATE POLICY audit_log_auditor_select
  ON public.audit_log FOR SELECT TO readonly_auditor
  USING (true);

-- ---------------------------------------------------------------------------
-- rate_limit_counters: no direct policies for app_user or readonly_auditor.
-- All updates occur inside public.increment_rate_limit_counter().
-- ---------------------------------------------------------------------------
