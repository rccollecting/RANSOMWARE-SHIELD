-- +goose Up
-- +goose StatementBegin

-- Design notes
-- * Every table with tenant_id gets ENABLE + FORCE ROW LEVEL SECURITY and the
--   tenant_isolation policy. The tenant comes from the transaction-local
--   setting app.tenant_id (set_config(..., true)); NULLIF turns "" into NULL,
--   so with no tenant set the policy matches nothing (fail closed).
-- * shield_owner is the bootstrap superuser: superusers bypass RLS, which is
--   why the SECURITY DEFINER function below (owned by it) can see all tenants.
--   shield_app never has BYPASSRLS and never owns objects.
-- * Partitions are separate relations: queries that name a partition directly
--   skip the parent's policies, so each partition gets RLS and the policy too.
-- * tenants itself has no tenant_id column and is not covered here.

CREATE FUNCTION shield_apply_tenant_rls(rel regclass) RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
BEGIN
  EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', rel);
  EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', rel);
  EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %s', rel);
  EXECUTE format(
    'CREATE POLICY tenant_isolation ON %s '
    'USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid) '
    'WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)', rel);
END
$fn$;

-- Creates (idempotently) the monthly partitions of signals and decisions that
-- contain `month`, with RLS applied. Called here and later by the worker.
CREATE FUNCTION shield_ensure_month_partitions(month date) RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
DECLARE
  t       text;
  part    text;
  from_ts timestamptz := date_trunc('month', month::timestamp);
  to_ts   timestamptz := date_trunc('month', month::timestamp) + interval '1 month';
BEGIN
  FOREACH t IN ARRAY ARRAY['signals', 'decisions'] LOOP
    part := format('%s_%s', t, to_char(from_ts, '"y"YYYY"m"MM'));
    IF to_regclass(format('public.%I', part)) IS NULL THEN
      EXECUTE format('CREATE TABLE public.%I PARTITION OF public.%I FOR VALUES FROM (%L) TO (%L)',
                     part, t, from_ts, to_ts);
    END IF;
    PERFORM shield_apply_tenant_rls(format('public.%I', part)::regclass);
  END LOOP;
END
$fn$;

SELECT shield_apply_tenant_rls(r::regclass) FROM unnest(ARRAY[
  'users', 'hosts', 'enrollment_tokens', 'policies', 'allowlist_entries',
  'signals', 'signals_default', 'decisions', 'decisions_default',
  'incidents', 'incident_events'
]) AS r;

SELECT shield_ensure_month_partitions(current_date);
SELECT shield_ensure_month_partitions((current_date + interval '1 month')::date);

-- Cross-tenant jobs (escalations, feed): returns only (tenant_id, id) of
-- incidents awaiting approval. Each item is then processed inside its own
-- tenant context. search_path is pinned to avoid shadowing attacks.
CREATE FUNCTION shield_pending_incidents() RETURNS TABLE (tenant_id uuid, id uuid)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
  SELECT i.tenant_id, i.id FROM public.incidents i WHERE i.state = 'awaiting_approval'
$fn$;

-- Helpers are for the owner/worker only; the app role may run the job query.
REVOKE ALL ON FUNCTION shield_apply_tenant_rls(regclass) FROM PUBLIC;
REVOKE ALL ON FUNCTION shield_ensure_month_partitions(date) FROM PUBLIC;
REVOKE ALL ON FUNCTION shield_pending_incidents() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION shield_pending_incidents() TO shield_app;

-- Guard: the runtime role must never bypass RLS.
ALTER ROLE shield_app NOBYPASSRLS NOSUPERUSER;

-- +goose StatementEnd

-- +goose Down
DROP FUNCTION shield_pending_incidents();
DROP FUNCTION shield_ensure_month_partitions(date);
DROP FUNCTION shield_apply_tenant_rls(regclass);
