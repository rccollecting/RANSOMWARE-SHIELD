-- +goose Up
-- +goose StatementBegin

-- Design notes
-- * contact_lost_at is set by the worker when a host misses its heartbeats
--   ("sin contacto") and cleared by the next heartbeat. The UPDATE that sets
--   it is conditional on it being NULL, so concurrent workers raise the
--   server-side heartbeat_lost signal once per outage.

ALTER TABLE hosts ADD COLUMN contact_lost_at timestamptz;

-- +goose StatementEnd

-- +goose Down
ALTER TABLE hosts DROP COLUMN contact_lost_at;
