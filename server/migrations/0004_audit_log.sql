-- +goose Up
-- +goose StatementBegin

-- Design notes
-- * Append-only and hash chained: prev_hash/hash link the entries of one
--   tenant (tenant_id NULL is the platform chain). seq is per chain.
-- * Immutability in three layers: shield_app has no UPDATE/DELETE privilege,
--   there are no UPDATE/DELETE policies, and a trigger rejects UPDATE, DELETE
--   and TRUNCATE even for the owner (it only stops firing for a superuser who
--   sets session_replication_role=replica; the hash chain detects that).
-- * Platform events (tenant_id NULL) are only readable and writable with the
--   transaction-local setting app.platform_admin = 'on'.
-- * source_ip is text on purpose: inet would normalize it and break the hash.

CREATE TABLE audit_log (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid REFERENCES tenants (id),
  seq             bigint      NOT NULL CHECK (seq > 0),
  actor_id        uuid,
  second_actor_id uuid,
  action          text        NOT NULL,
  target          text        NOT NULL,
  source_ip       text,
  payload         jsonb       NOT NULL DEFAULT '{}',
  prev_hash       bytea       NOT NULL,
  hash            bytea       NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE NULLS NOT DISTINCT (tenant_id, seq)
);

CREATE FUNCTION shield_audit_log_immutable() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only (% rejected)', TG_OP USING ERRCODE = '42501';
END
$fn$;

CREATE TRIGGER audit_log_no_update_delete
  BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION shield_audit_log_immutable();
CREATE TRIGGER audit_log_no_truncate
  BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION shield_audit_log_immutable();

REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM shield_app;

ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON audit_log FOR SELECT
  USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    OR (tenant_id IS NULL AND current_setting('app.platform_admin', true) = 'on')
  );
CREATE POLICY audit_append ON audit_log FOR INSERT
  WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    OR (tenant_id IS NULL AND current_setting('app.platform_admin', true) = 'on')
  );

-- +goose StatementEnd

-- +goose Down
DROP TABLE audit_log;
DROP FUNCTION shield_audit_log_immutable();
