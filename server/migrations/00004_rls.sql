-- RLS forzada en TODAS las tablas con tenant_id (design §5.3). Sin
-- app.tenant_id la política compara contra NULL: cero filas y ninguna
-- escritura (falla cerrada). La app fija app.tenant_id con
-- set_config(..., true) SIEMPRE dentro de una transacción explícita.

-- +goose Up
-- +goose StatementBegin
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'users', 'sessions', 'hosts', 'enrollment_tokens', 'tenant_keys',
        'policies', 'allowlist_entries', 'event_ids', 'signals', 'decisions',
        'incidents', 'incident_events', 'alerts', 'agent_audit', 'commands',
        'audit_log'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I '
            'USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid) '
            'WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)', t);
    END LOOP;
END
$$;
-- +goose StatementEnd

-- tenants no tiene tenant_id: se aísla por su propio id.
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenants
    USING      (id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- +goose Down
-- +goose StatementBegin
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'tenants', 'users', 'sessions', 'hosts', 'enrollment_tokens', 'tenant_keys',
        'policies', 'allowlist_entries', 'event_ids', 'signals', 'decisions',
        'incidents', 'incident_events', 'alerts', 'agent_audit', 'commands',
        'audit_log'
    ] LOOP
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', t);
        EXECUTE format('ALTER TABLE %I NO FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I DISABLE ROW LEVEL SECURITY', t);
    END LOOP;
END
$$;
-- +goose StatementEnd
