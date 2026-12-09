-- +goose Up
-- +goose StatementBegin

-- Design notes
-- * The enroll endpoint has no session and no tenant yet: the token itself
--   names the tenant. shield_consume_enrollment_token is the only way in. It is
--   one atomic UPDATE (single use, expiry checked in the same statement), runs
--   as the owner (SECURITY DEFINER) and returns only the ids that follow.
--   Unknown, used and expired tokens all return no rows: they are the same case.
-- * The caller consumes the token and creates the host in ONE transaction, so a
--   failure after the consume gives the token back.
-- * tenant_keys holds the sealed (AES-GCM under the master key) tenant signing
--   key and NATS account seed. Plaintext keys never reach the database.
-- * hosts.breakglass_hash keeps only sha256 of the per-host break-glass secret;
--   the secret itself is shown to the agent once.

ALTER TABLE hosts ADD COLUMN breakglass_hash bytea;

CREATE TABLE tenant_keys (
  tenant_id             uuid PRIMARY KEY REFERENCES tenants (id),
  signing_key_enc       bytea       NOT NULL,
  nats_account_jwt      text        NOT NULL,
  nats_account_seed_enc bytea       NOT NULL,
  created_at            timestamptz NOT NULL DEFAULT now()
);
SELECT shield_apply_tenant_rls('tenant_keys');

CREATE FUNCTION shield_consume_enrollment_token(p_token_hash bytea, p_now timestamptz)
RETURNS TABLE (token_id uuid, tenant_id uuid)
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
  UPDATE public.enrollment_tokens t SET used_at = p_now
  WHERE t.token_hash = p_token_hash AND t.used_at IS NULL AND t.expires_at > p_now
  RETURNING t.id, t.tenant_id
$fn$;

REVOKE ALL ON FUNCTION shield_consume_enrollment_token(bytea, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION shield_consume_enrollment_token(bytea, timestamptz) TO shield_app;

-- +goose StatementEnd

-- +goose Down
DROP FUNCTION shield_consume_enrollment_token(bytea, timestamptz);
DROP TABLE tenant_keys;
ALTER TABLE hosts DROP COLUMN breakglass_hash;
