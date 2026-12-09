-- +goose Up
-- +goose StatementBegin

-- Design notes
-- * ingest_dead_letters keeps the messages the ingest gave up on after the
--   last JetStream delivery, so a poison or unlucky message is never dropped
--   silently. Rows are only ever inserted by the ingest.
-- * payload is bounded by the ingest (64 KB) before it gets here.
-- * Rows of signals and decisions use a key derived from tenant, agent and
--   the agent's event id (domain.EventRowID), so a redelivery hits the same
--   primary key and the insert is idempotent.

CREATE TABLE ingest_dead_letters (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id  uuid        NOT NULL REFERENCES tenants (id),
  subject    text        NOT NULL,
  msg_id     text,
  deliveries integer     NOT NULL,
  cause      text        NOT NULL,
  payload    bytea       NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ingest_dead_letters_tenant_idx ON ingest_dead_letters (tenant_id, created_at);

SELECT shield_apply_tenant_rls('ingest_dead_letters'::regclass);

-- +goose StatementEnd

-- +goose Down
DROP TABLE ingest_dead_letters;
