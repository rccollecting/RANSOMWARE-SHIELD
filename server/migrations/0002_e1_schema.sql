-- +goose Up
-- +goose StatementBegin

-- Design notes
-- * Run by shield_owner (the bootstrap superuser in compose); it owns every
--   table. Default privileges from 0001 grant shield_app DML on each one.
-- * signals and decisions are partitioned by month on ts (90 day retention
--   handled by a worker later). Only DEFAULT partitions are created here;
--   0003_rls.sql adds shield_ensure_month_partitions() and the monthly ones.
-- * Primary keys of partitioned tables must include the partition key (ts).
-- * RLS is enabled in 0003_rls.sql.

CREATE TABLE enrollment_tokens (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id  uuid        NOT NULL REFERENCES tenants (id),
  token_hash bytea       NOT NULL UNIQUE,
  expires_at timestamptz NOT NULL,
  used_at    timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX enrollment_tokens_tenant_idx ON enrollment_tokens (tenant_id);

CREATE TABLE policies (
  tenant_id  uuid        NOT NULL REFERENCES tenants (id),
  version    integer     NOT NULL,
  body       jsonb       NOT NULL,
  signature  bytea,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, version)
);

CREATE TABLE allowlist_entries (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id  uuid        NOT NULL REFERENCES tenants (id),
  host_id    uuid        REFERENCES hosts (id),
  scope      text        NOT NULL CHECK (scope IN ('tenant', 'host')),
  kind       text        NOT NULL CHECK (kind IN ('sha256', 'signer')),
  value      text        NOT NULL,
  reason     text        NOT NULL,
  expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK ((scope = 'host') = (host_id IS NOT NULL))
);
CREATE INDEX allowlist_entries_tenant_idx ON allowlist_entries (tenant_id);

CREATE TABLE signals (
  id        uuid        NOT NULL DEFAULT gen_random_uuid(),
  tenant_id uuid        NOT NULL REFERENCES tenants (id),
  host_id   uuid        REFERENCES hosts (id),
  ts        timestamptz NOT NULL,
  kind      text        NOT NULL,
  body      jsonb       NOT NULL DEFAULT '{}',
  PRIMARY KEY (id, ts)
) PARTITION BY RANGE (ts);
CREATE TABLE signals_default PARTITION OF signals DEFAULT;
CREATE INDEX signals_tenant_ts_idx ON signals (tenant_id, ts);

CREATE TABLE decisions (
  id        uuid        NOT NULL DEFAULT gen_random_uuid(),
  tenant_id uuid        NOT NULL REFERENCES tenants (id),
  host_id   uuid        REFERENCES hosts (id),
  ts        timestamptz NOT NULL,
  score     numeric,
  verdict   text,
  body      jsonb       NOT NULL DEFAULT '{}',
  PRIMARY KEY (id, ts)
) PARTITION BY RANGE (ts);
CREATE TABLE decisions_default PARTITION OF decisions DEFAULT;
CREATE INDEX decisions_tenant_ts_idx ON decisions (tenant_id, ts);

CREATE TABLE incidents (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id  uuid        NOT NULL REFERENCES tenants (id),
  host_id    uuid        REFERENCES hosts (id),
  state      text        NOT NULL CHECK (state IN ('open', 'awaiting_approval', 'contained', 'resolved', 'false_positive')),
  opened_at  timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX incidents_tenant_state_idx ON incidents (tenant_id, state);

CREATE TABLE incident_events (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid        NOT NULL REFERENCES tenants (id),
  incident_id uuid        NOT NULL REFERENCES incidents (id),
  ts          timestamptz NOT NULL DEFAULT now(),
  kind        text        NOT NULL,
  body        jsonb       NOT NULL DEFAULT '{}'
);
CREATE INDEX incident_events_incident_idx ON incident_events (incident_id);

-- +goose StatementEnd

-- +goose Down
DROP TABLE incident_events;
DROP TABLE incidents;
DROP TABLE decisions;
DROP TABLE signals;
DROP TABLE allowlist_entries;
DROP TABLE policies;
DROP TABLE enrollment_tokens;
