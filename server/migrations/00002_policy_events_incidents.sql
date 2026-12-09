-- Política firmada, allowlist, eventos del agente (particionados por mes),
-- incidentes, alertas y auditoría subida por los agentes.

-- +goose Up
CREATE TABLE policies (
    tenant_id  uuid NOT NULL REFERENCES tenants (id),
    version    bigint NOT NULL CHECK (version > 0),
    seq        bigint NOT NULL CHECK (seq > 0),
    body       jsonb NOT NULL,
    envelope   jsonb NOT NULL,
    reductions jsonb NOT NULL DEFAULT '[]',
    created_by text,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, version),
    UNIQUE (tenant_id, seq)
);

CREATE TABLE allowlist_entries (
    id          uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    kind        text NOT NULL CHECK (kind IN ('sha256', 'signer')),
    sha256      text,
    signer      text,
    path_prefix text,
    host_id     uuid REFERENCES hosts (id) ON DELETE CASCADE,
    reason      text NOT NULL,
    expires_at  timestamptz,
    created_by  text,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX allowlist_entries_tenant_idx ON allowlist_entries (tenant_id);

-- Deduplicación de AgentEvent.id: el outbox reintenta sin duplicar.
CREATE TABLE event_ids (
    tenant_id   uuid NOT NULL,
    id          uuid NOT NULL,
    host_id     uuid NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX event_ids_received_idx ON event_ids (received_at);

-- signals y decisions: particionadas por mes sobre ts, retención 90 días.
-- Las particiones las crea shield_ensure_partitions (worker y migrate).
CREATE TABLE signals (
    tenant_id    uuid NOT NULL,
    event_id     uuid NOT NULL,
    host_id      uuid NOT NULL,
    incident_id  uuid,
    signal_id    text NOT NULL,
    ts           timestamptz NOT NULL,
    received_at  timestamptz NOT NULL DEFAULT now(),
    type         text NOT NULL,
    severity     double precision NOT NULL,
    confidence   double precision NOT NULL,
    p            double precision NOT NULL,
    pid          bigint,
    image        text,
    image_sha256 text,
    signer       text,
    path         text,
    allowed      boolean NOT NULL,
    detail       jsonb,
    PRIMARY KEY (event_id, ts)
) PARTITION BY RANGE (ts);
CREATE INDEX signals_host_ts_idx ON signals (tenant_id, host_id, ts DESC);
CREATE INDEX signals_incident_idx ON signals (tenant_id, incident_id) WHERE incident_id IS NOT NULL;

CREATE TABLE decisions (
    tenant_id        uuid NOT NULL,
    event_id         uuid NOT NULL,
    host_id          uuid NOT NULL,
    incident_id      uuid,
    decision_id      text NOT NULL,
    ts               timestamptz NOT NULL,
    received_at      timestamptz NOT NULL DEFAULT now(),
    level            text NOT NULL,
    prev_level       text NOT NULL,
    score            integer NOT NULL,
    contributors     jsonb NOT NULL DEFAULT '[]',
    mode             text NOT NULL,
    protected        boolean NOT NULL,
    actions          jsonb NOT NULL DEFAULT '[]',
    attributed_pid   bigint,
    attributed_image text,
    policy_version   bigint NOT NULL,
    PRIMARY KEY (event_id, ts)
) PARTITION BY RANGE (ts);
CREATE INDEX decisions_host_ts_idx ON decisions (tenant_id, host_id, ts DESC);
CREATE INDEX decisions_incident_idx ON decisions (tenant_id, incident_id) WHERE incident_id IS NOT NULL;

CREATE TABLE incidents (
    id         uuid PRIMARY KEY,
    tenant_id  uuid NOT NULL REFERENCES tenants (id),
    host_id    uuid NOT NULL REFERENCES hosts (id),
    status     text NOT NULL CHECK (status IN ('open', 'awaiting_approval', 'contained', 'resolved', 'false_positive')),
    level      text NOT NULL,
    max_score  integer NOT NULL DEFAULT 0,
    title      text NOT NULL,
    shadow     boolean NOT NULL DEFAULT true,
    would_have jsonb NOT NULL DEFAULT '[]',
    opened_at  timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    closed_at  timestamptz
);
-- Un solo incidente abierto por host.
CREATE UNIQUE INDEX incidents_one_active_per_host ON incidents (tenant_id, host_id)
    WHERE status IN ('open', 'awaiting_approval', 'contained');
CREATE INDEX incidents_tenant_updated_idx ON incidents (tenant_id, updated_at DESC);

CREATE TABLE incident_events (
    id          uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    incident_id uuid NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    ts          timestamptz NOT NULL DEFAULT now(),
    kind        text NOT NULL CHECK (kind IN ('created', 'level_changed', 'decision', 'status_changed', 'comment', 'heartbeat_lost')),
    actor_id    uuid,
    actor       text,
    message     text NOT NULL,
    data        jsonb
);
CREATE INDEX incident_events_incident_idx ON incident_events (tenant_id, incident_id, ts);

CREATE TABLE alerts (
    id              uuid PRIMARY KEY,
    tenant_id       uuid NOT NULL REFERENCES tenants (id),
    host_id         uuid REFERENCES hosts (id) ON DELETE SET NULL,
    ts              timestamptz NOT NULL DEFAULT now(),
    kind            text NOT NULL CHECK (kind IN ('policy_rejected_guardrail', 'policy_rejected_signature', 'tamper', 'heartbeat_lost')),
    message         text NOT NULL,
    acknowledged    boolean NOT NULL DEFAULT false,
    acknowledged_by uuid,
    acknowledged_at timestamptz
);
CREATE INDEX alerts_tenant_ts_idx ON alerts (tenant_id, ts DESC);

-- Auditoría local del agente subida por el outbox (design §18.2).
CREATE TABLE agent_audit (
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    event_id    uuid NOT NULL,
    host_id     uuid NOT NULL,
    ts          timestamptz NOT NULL,
    kind        text NOT NULL,
    message     text NOT NULL,
    detail      jsonb,
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, event_id)
);
CREATE INDEX agent_audit_host_idx ON agent_audit (tenant_id, host_id, ts DESC);

-- Comandos firmados (E2). En E1 queda vacía: GET /v1/agent/commands devuelve [].
CREATE TABLE commands (
    id           uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    host_id      uuid NOT NULL REFERENCES hosts (id),
    kind         text NOT NULL,
    seq          bigint NOT NULL,
    envelope     jsonb NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    delivered_at timestamptz,
    acked_at     timestamptz,
    result       text
);
CREATE INDEX commands_host_idx ON commands (tenant_id, host_id) WHERE delivered_at IS NULL;

-- +goose Down
DROP TABLE commands;
DROP TABLE agent_audit;
DROP TABLE alerts;
DROP TABLE incident_events;
DROP TABLE incidents;
DROP TABLE decisions;
DROP TABLE signals;
DROP TABLE event_ids;
DROP TABLE allowlist_entries;
DROP TABLE policies;
