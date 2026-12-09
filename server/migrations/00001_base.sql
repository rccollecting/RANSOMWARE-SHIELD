-- Esquema base de la Entrega 1: tenants, usuarios, sesiones, hosts, tokens de
-- enrolamiento, claves de firma por tenant y PKI global.

-- +goose Up
CREATE TABLE tenants (
    id                    uuid PRIMARY KEY,
    name                  text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    is_platform           boolean NOT NULL DEFAULT false,
    mode                  text NOT NULL DEFAULT 'shadow' CHECK (mode IN ('shadow', 'enforce')),
    auto_response_enabled boolean NOT NULL DEFAULT false,
    llm_optin             boolean NOT NULL DEFAULT false,
    envelope_seq          bigint NOT NULL DEFAULT 0,
    created_at            timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX tenants_one_platform ON tenants (is_platform) WHERE is_platform;

CREATE TABLE users (
    id               uuid PRIMARY KEY,
    tenant_id        uuid NOT NULL REFERENCES tenants (id),
    email            text NOT NULL CHECK (email = lower(email) AND length(email) BETWEEN 3 AND 320),
    password_hash    text NOT NULL,
    role             text NOT NULL CHECK (role IN ('platform_admin', 'owner', 'approver', 'analyst', 'viewer')),
    totp_secret_enc  text,
    totp_pending_enc text,
    totp_last_step   bigint NOT NULL DEFAULT 0,
    disabled         boolean NOT NULL DEFAULT false,
    failed_logins    integer NOT NULL DEFAULT 0,
    locked_until     timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    last_login_at    timestamptz
);
-- El login es por email antes de conocer el tenant: el email es único global.
CREATE UNIQUE INDEX users_email_uq ON users (email);
CREATE INDEX users_tenant_idx ON users (tenant_id);

CREATE TABLE sessions (
    id           uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    user_id      uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash   bytea NOT NULL UNIQUE,
    kind         text NOT NULL CHECK (kind IN ('pre', 'full')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    ip           text NOT NULL DEFAULT '',
    user_agent   text NOT NULL DEFAULT ''
);
CREATE INDEX sessions_user_idx ON sessions (tenant_id, user_id);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

CREATE TABLE hosts (
    id                       uuid PRIMARY KEY,
    tenant_id                uuid NOT NULL REFERENCES tenants (id),
    hostname                 text NOT NULL,
    os_version               text NOT NULL DEFAULT '',
    agent_version            text NOT NULL DEFAULT '',
    machine_id               text NOT NULL DEFAULT '',
    protected                boolean NOT NULL DEFAULT false,
    mode                     text NOT NULL DEFAULT 'shadow',
    isolation_state          text NOT NULL DEFAULT 'none',
    score                    integer NOT NULL DEFAULT 0,
    level                    text NOT NULL DEFAULT 'none',
    max_score_24h            integer NOT NULL DEFAULT 0,
    sensors                  jsonb NOT NULL DEFAULT '{}',
    skipped_canary_locations jsonb NOT NULL DEFAULT '[]',
    outbox_pending           integer NOT NULL DEFAULT 0,
    policy_version_applied   bigint NOT NULL DEFAULT 0,
    policy_seq_applied       bigint NOT NULL DEFAULT 0,
    killswitch_epoch_applied bigint NOT NULL DEFAULT 0,
    cert_serial              text NOT NULL,
    prev_cert_serial         text,
    cert_not_after           timestamptz NOT NULL,
    breakglass_secret_enc    text NOT NULL,
    nats_user_pub            text,
    enrolled_at              timestamptz NOT NULL DEFAULT now(),
    last_seen_at             timestamptz,
    heartbeat_lost_at        timestamptz,
    revoked_at               timestamptz
);
CREATE INDEX hosts_tenant_idx ON hosts (tenant_id);
CREATE INDEX hosts_silent_idx ON hosts (last_seen_at) WHERE heartbeat_lost_at IS NULL AND revoked_at IS NULL;

CREATE TABLE enrollment_tokens (
    id           uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    token_hash   bytea NOT NULL UNIQUE,
    label        text NOT NULL DEFAULT '',
    created_by   text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    used_at      timestamptz,
    used_by_host uuid,
    CONSTRAINT enrollment_tokens_ttl CHECK (expires_at <= created_at + interval '72 hours')
);
CREATE INDEX enrollment_tokens_tenant_idx ON enrollment_tokens (tenant_id, created_at DESC);

-- Claves Ed25519 de firma por tenant. La privada va cifrada con la master key.
CREATE TABLE tenant_keys (
    tenant_id       uuid NOT NULL REFERENCES tenants (id),
    kid             text NOT NULL,
    public_key      bytea NOT NULL CHECK (length(public_key) = 32),
    private_key_enc text NOT NULL,
    active          boolean NOT NULL DEFAULT true,
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, kid)
);

-- PKI global (sin tenant_id): CA emisora de agentes con la clave cifrada.
-- La clave de la CA raíz NO se guarda acá (queda fuera de línea).
CREATE TABLE pki (
    name             text PRIMARY KEY,
    root_cert_pem    text NOT NULL,
    issuing_cert_pem text NOT NULL,
    issuing_key_enc  text NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE pki;
DROP TABLE tenant_keys;
DROP TABLE enrollment_tokens;
DROP TABLE hosts;
DROP TABLE sessions;
DROP TABLE users;
DROP TABLE tenants;
