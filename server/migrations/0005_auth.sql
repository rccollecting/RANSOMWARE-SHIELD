-- +goose Up
-- +goose StatementBegin

-- Design notes
-- * Roles follow the design: owner, approver, analyst, viewer, plus
--   platform_admin outside tenant data ("admin" from 0001 becomes "analyst").
-- * tenants has no tenant_id: its RLS compares id with the request tenant. A
--   tenant sees only itself; creating tenants needs the transaction-local
--   app.platform_admin flag (see WithPlatformTx).
-- * Login and session checks happen before the tenant is known, so they go
--   through two SECURITY DEFINER functions that return only what they need.
--   search_path is pinned to avoid shadowing attacks.
-- * Sessions store only sha256(token): a leaked table cannot replay sessions.

UPDATE users SET role = 'analyst' WHERE role = 'admin';
ALTER TABLE users DROP CONSTRAINT users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check
  CHECK (role IN ('platform_admin', 'owner', 'approver', 'analyst', 'viewer'));
ALTER TABLE users ADD COLUMN disabled_at timestamptz;

ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_self_read ON tenants FOR SELECT
  USING (id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
         OR current_setting('app.platform_admin', true) = 'on');
CREATE POLICY tenant_self_update ON tenants FOR UPDATE
  USING (id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY tenant_platform_insert ON tenants FOR INSERT
  WITH CHECK (current_setting('app.platform_admin', true) = 'on');

CREATE TABLE sessions (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id  uuid        NOT NULL REFERENCES tenants (id),
  user_id    uuid        NOT NULL REFERENCES users (id),
  token_hash bytea       NOT NULL UNIQUE,
  csrf_token text        NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz
);
CREATE INDEX sessions_user_idx ON sessions (user_id);
SELECT shield_apply_tenant_rls('sessions');

CREATE FUNCTION shield_login_lookup(p_email text)
RETURNS TABLE (user_id uuid, tenant_id uuid, password_hash text, role text, disabled boolean)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
  SELECT u.id, u.tenant_id, u.password_hash, u.role, u.disabled_at IS NOT NULL
  FROM public.users u WHERE u.email = p_email
$fn$;

-- Only live sessions of enabled users come back: expiry, revocation and
-- deactivation all take effect on the very next request.
CREATE FUNCTION shield_session_lookup(p_token_hash bytea, p_now timestamptz)
RETURNS TABLE (id uuid, user_id uuid, tenant_id uuid, role text, csrf_token text, expires_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
  SELECT s.id, s.user_id, s.tenant_id, u.role, s.csrf_token, s.expires_at
  FROM public.sessions s JOIN public.users u ON u.id = s.user_id
  WHERE s.token_hash = p_token_hash AND s.revoked_at IS NULL AND s.expires_at > p_now AND u.disabled_at IS NULL
$fn$;

REVOKE ALL ON FUNCTION shield_login_lookup(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION shield_session_lookup(bytea, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION shield_login_lookup(text) TO shield_app;
GRANT EXECUTE ON FUNCTION shield_session_lookup(bytea, timestamptz) TO shield_app;

-- +goose StatementEnd

-- +goose Down
DROP FUNCTION shield_session_lookup(bytea, timestamptz);
DROP FUNCTION shield_login_lookup(text);
DROP TABLE sessions;
DROP POLICY tenant_platform_insert ON tenants;
DROP POLICY tenant_self_update ON tenants;
DROP POLICY tenant_self_read ON tenants;
ALTER TABLE tenants NO FORCE ROW LEVEL SECURITY;
ALTER TABLE tenants DISABLE ROW LEVEL SECURITY;
ALTER TABLE users DROP COLUMN disabled_at;
ALTER TABLE users DROP CONSTRAINT users_role_check;
UPDATE users SET role = 'admin' WHERE role IN ('approver', 'analyst');
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('platform_admin', 'owner', 'admin', 'viewer'));
