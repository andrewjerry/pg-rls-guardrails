-- 003_audit_and_rate_limit.sql
-- Append-only audit triggers and atomic sliding-window rate-limit counter.
-- All SECURITY DEFINER functions pin search_path to pg_catalog, public, pg_temp.

-- ---------------------------------------------------------------------------
-- Append-only enforcement on audit_log
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.prevent_audit_log_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  RAISE EXCEPTION 'public.audit_log is append-only; % is not permitted', TG_OP
    USING ERRCODE = '42501';
END;
$$;

REVOKE ALL ON FUNCTION public.prevent_audit_log_mutation() FROM PUBLIC;

DROP TRIGGER IF EXISTS audit_log_append_only ON public.audit_log;
CREATE TRIGGER audit_log_append_only
  BEFORE UPDATE OR DELETE ON public.audit_log
  FOR EACH ROW
  EXECUTE FUNCTION public.prevent_audit_log_mutation();

-- ---------------------------------------------------------------------------
-- PII-free resource audit trigger
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.audit_tenant_resource_change()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_row      public.tenant_resources;
  v_action   TEXT;
  v_actor_id UUID;
BEGIN
  v_row := CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
  v_action := CASE TG_OP
    WHEN 'INSERT' THEN 'resource.created'
    WHEN 'UPDATE' THEN 'resource.updated'
    WHEN 'DELETE' THEN 'resource.deleted'
  END;

  v_actor_id := NULLIF(current_setting('app.current_user_id', true), '')::uuid;

  INSERT INTO public.audit_log (
    tenant_id,
    actor_id,
    action,
    resource_type,
    resource_id,
    metadata
  )
  VALUES (
    v_row.tenant_id,
    COALESCE(v_actor_id, v_row.owner_id),
    v_action,
    'tenant_resource',
    v_row.id,
    pg_catalog.jsonb_build_object(
      'op', TG_OP,
      'has_payload', v_row.payload <> '{}'::jsonb
    )
  );

  RETURN COALESCE(NEW, OLD);
END;
$$;

REVOKE ALL ON FUNCTION public.audit_tenant_resource_change() FROM PUBLIC;

DROP TRIGGER IF EXISTS tenant_resources_audit ON public.tenant_resources;
CREATE TRIGGER tenant_resources_audit
  AFTER INSERT OR UPDATE OR DELETE ON public.tenant_resources
  FOR EACH ROW
  EXECUTE FUNCTION public.audit_tenant_resource_change();

-- ---------------------------------------------------------------------------
-- Atomic rate-limit counter upsert (tenant-isolated, fail-closed)
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.increment_rate_limit_counter(
  p_tenant_id    UUID,
  p_subject_id   TEXT,
  p_action       TEXT,
  p_window_start TIMESTAMPTZ
)
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_active_tenant UUID;
  v_count         INTEGER;
BEGIN
  IF p_tenant_id IS NULL THEN
    RAISE EXCEPTION 'p_tenant_id must not be null' USING ERRCODE = '22004';
  END IF;

  IF p_subject_id IS NULL OR pg_catalog.btrim(p_subject_id) = '' THEN
    RAISE EXCEPTION 'p_subject_id must be a non-empty string' USING ERRCODE = '22023';
  END IF;

  IF p_action IS NULL OR pg_catalog.btrim(p_action) = '' THEN
    RAISE EXCEPTION 'p_action must be a non-empty string' USING ERRCODE = '22023';
  END IF;

  IF p_window_start IS NULL THEN
    RAISE EXCEPTION 'p_window_start must not be null' USING ERRCODE = '22004';
  END IF;

  -- Bind counter updates to the transaction's active tenant context so one
  -- tenant cannot exhaust another tenant's rate-limit budget.
  v_active_tenant := NULLIF(current_setting('app.current_tenant_id', true), '')::uuid;
  IF v_active_tenant IS NULL OR v_active_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'rate-limit tenant_id does not match active app.current_tenant_id'
      USING ERRCODE = '42501';
  END IF;

  INSERT INTO public.rate_limit_counters (tenant_id, subject_id, action, window_start, count)
  VALUES (p_tenant_id, p_subject_id, p_action, p_window_start, 1)
  ON CONFLICT (tenant_id, subject_id, action, window_start)
  DO UPDATE SET count = public.rate_limit_counters.count + 1
  RETURNING count INTO v_count;

  RETURN v_count;
END;
$$;

REVOKE ALL ON FUNCTION public.increment_rate_limit_counter(UUID, TEXT, TEXT, TIMESTAMPTZ) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.increment_rate_limit_counter(UUID, TEXT, TEXT, TIMESTAMPTZ) TO app_user;
