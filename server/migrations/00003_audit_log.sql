-- Auditoría append-only encadenada por hash (design §5.3, tarea 1.11b).
-- Los eventos de plataforma van al tenant de plataforma: tenant_id nunca es nulo.

-- +goose Up
CREATE TABLE audit_log (
    id              bigserial PRIMARY KEY,
    tenant_id       uuid NOT NULL REFERENCES tenants (id),
    seq             bigint NOT NULL,
    ts              timestamptz NOT NULL,
    actor_id        uuid,
    actor           text NOT NULL DEFAULT '',
    second_actor_id uuid,
    action          text NOT NULL,
    target          text NOT NULL DEFAULT '',
    source_ip       text NOT NULL DEFAULT '',
    payload         text NOT NULL DEFAULT '{}',
    prev_hash       text NOT NULL,
    hash            text NOT NULL,
    UNIQUE (tenant_id, seq)
);

-- +goose StatementBegin
CREATE FUNCTION audit_log_reject_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log es solo de agregado: % rechazado', TG_OP
        USING ERRCODE = '42501';
END
$$;
-- +goose StatementEnd

CREATE TRIGGER audit_log_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_reject_change();

CREATE TRIGGER audit_log_no_truncate
    BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_reject_change();

-- +goose Down
DROP TABLE audit_log;
DROP FUNCTION audit_log_reject_change();
