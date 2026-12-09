-- +goose Up
-- +goose StatementBegin

-- Design notes
-- * platform_admin belongs to no tenant: users.tenant_id and sessions.tenant_id
--   become nullable, and a CHECK ties NULL to that role (and only that role).
-- * Their rows are reachable only with the transaction-local platform flag.
--   That flag unlocks NULL-tenant rows of users, sessions and audit_log plus
--   the tenants table, and nothing else: every other table keeps the strict
--   tenant_id = request tenant policy, so a platform_admin sees no tenant data.
-- * TOTP: totp_pending_enc holds the secret while the user enrolls;
--   totp_last_step makes every code usable once (login and step-up).
-- * sessions.totp_pending marks the restricted session of a user without TOTP.

ALTER TABLE users ALTER COLUMN tenant_id DROP NOT NULL;
ALTER TABLE users ADD CONSTRAINT users_platform_admin_no_tenant
  CHECK ((role = 'platform_admin') = (tenant_id IS NULL));
ALTER TABLE users ADD COLUMN totp_pending_enc bytea;
ALTER TABLE users ADD COLUMN totp_last_step bigint;

ALTER TABLE sessions ALTER COLUMN tenant_id DROP NOT NULL;
ALTER TABLE sessions ADD COLUMN totp_pending boolean NOT NULL DEFAULT false;

DROP POLICY tenant_isolation ON users;
CREATE POLICY tenant_isolation ON users
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
         OR (tenant_id IS NULL AND current_setting('app.platform_admin', true) = 'on'))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
         OR (tenant_id IS NULL AND current_setting('app.platform_admin', true) = 'on'));
DROP POLICY tenant_isolation ON sessions;
CREATE POLICY tenant_isolation ON sessions
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
         OR (tenant_id IS NULL AND current_setting('app.platform_admin', true) = 'on'))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
         OR (tenant_id IS NULL AND current_setting('app.platform_admin', true) = 'on'));

DROP FUNCTION shield_login_lookup(text);
CREATE FUNCTION shield_login_lookup(p_email text)
RETURNS TABLE (user_id uuid, tenant_id uuid, password_hash text, role text, disabled boolean,
               totp_secret_enc bytea, totp_last_step bigint, locked_until timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
  SELECT u.id, u.tenant_id, u.password_hash, u.role, u.disabled_at IS NOT NULL,
         u.totp_secret_enc, u.totp_last_step, u.locked_until
  FROM public.users u WHERE u.email = p_email
$fn$;

DROP FUNCTION shield_session_lookup(bytea, timestamptz);
CREATE FUNCTION shield_session_lookup(p_token_hash bytea, p_now timestamptz)
RETURNS TABLE (id uuid, user_id uuid, tenant_id uuid, role text, csrf_token text, expires_at timestamptz,
               email text, totp_pending boolean)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
  SELECT s.id, s.user_id, s.tenant_id, u.role, s.csrf_token, s.expires_at, u.email, s.totp_pending
  FROM public.sessions s JOIN public.users u ON u.id = s.user_id
  WHERE s.token_hash = p_token_hash AND s.revoked_at IS NULL AND s.expires_at > p_now AND u.disabled_at IS NULL
$fn$;

REVOKE ALL ON FUNCTION shield_login_lookup(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION shield_session_lookup(bytea, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION shield_login_lookup(text) TO shield_app;
GRANT EXECUTE ON FUNCTION shield_session_lookup(bytea, timestamptz) TO shield_app;

-- +goose StatementEnd

-- +goose Down
-- Lossy by design: platform_admin rows and sessions cannot exist without a tenant.
DELETE FROM sessions WHERE tenant_id IS NULL;
DELETE FROM users WHERE tenant_id IS NULL;
DROP FUNCTION shield_session_lookup(bytea, timestamptz);
DROP FUNCTION shield_login_lookup(text);
CREATE FUNCTION shield_login_lookup(p_email text)
RETURNS TABLE (user_id uuid, tenant_id uuid, password_hash text, role text, disabled boolean)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
  SELECT u.id, u.tenant_id, u.password_hash, u.role, u.disabled_at IS NOT NULL
  FROM public.users u WHERE u.email = p_email
$fn$;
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
DROP POLICY tenant_isolation ON sessions;
CREATE POLICY tenant_isolation ON sessions
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
DROP POLICY tenant_isolation ON users;
CREATE POLICY tenant_isolation ON users
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
ALTER TABLE sessions DROP COLUMN totp_pending;
ALTER TABLE sessions ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE users DROP COLUMN totp_last_step;
ALTER TABLE users DROP COLUMN totp_pending_enc;
ALTER TABLE users DROP CONSTRAINT users_platform_admin_no_tenant;
ALTER TABLE users ALTER COLUMN tenant_id SET NOT NULL;
