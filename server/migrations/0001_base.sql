-- +goose Up
-- +goose StatementBegin

-- shield_owner owns the schema and runs migrations. In the compose deployment
-- it is the bootstrap superuser (POSTGRES_USER), so it is created by the image
-- and not here. shield_app is the runtime role: DML only, never BYPASSRLS.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shield_app') THEN
    CREATE ROLE shield_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END
$$;

-- The runtime role never creates objects. Login and password are set by
-- `shieldd migrate` from SHIELD_DB_APP_PASSWORD(_FILE), never from SQL.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO shield_app;

-- Every table (and partition) the owner creates later is usable by the app.
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO shield_app;

CREATE TABLE tenants (
  id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name                  text        NOT NULL,
  llm_optin             boolean     NOT NULL DEFAULT false,
  mode                  text        NOT NULL DEFAULT 'shadow' CHECK (mode IN ('shadow', 'active')),
  auto_response_enabled boolean     NOT NULL DEFAULT false,
  created_at            timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id        uuid        NOT NULL REFERENCES tenants (id),
  email            text        NOT NULL,
  password_hash    text        NOT NULL,
  totp_secret_enc  bytea,
  role             text        NOT NULL CHECK (role IN ('platform_admin', 'owner', 'admin', 'viewer')),
  failed_logins    integer     NOT NULL DEFAULT 0,
  locked_until     timestamptz,
  created_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (email)
);
CREATE INDEX users_tenant_idx ON users (tenant_id);

CREATE TABLE hosts (
  id                     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id              uuid        NOT NULL REFERENCES tenants (id),
  hostname               text        NOT NULL,
  protected              boolean     NOT NULL DEFAULT false,
  mode                   text        NOT NULL DEFAULT 'shadow',
  isolation_state        text        NOT NULL DEFAULT 'none',
  last_seen_at           timestamptz,
  policy_version_applied integer,
  cert_serial            text,
  nats_user_pub          text,
  created_at             timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX hosts_tenant_idx ON hosts (tenant_id);

-- +goose StatementEnd

-- +goose Down
DROP TABLE hosts;
DROP TABLE users;
DROP TABLE tenants;
