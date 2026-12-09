-- Funciones SECURITY DEFINER mínimas para lo que pasa ANTES de conocer el
-- tenant (login por email, sesión por hash de cookie, token de enrolamiento)
-- y para los jobs entre tenants. Devuelven SOLO ids: cada ítem se procesa
-- después dentro del contexto RLS de su tenant. Corren como el rol dueño
-- (que necesita BYPASSRLS o ser superusuario; `shieldd migrate` lo verifica).
-- EXECUTE se revoca a PUBLIC y se otorga a shield_app en `shieldd migrate`.

-- +goose Up
-- +goose StatementBegin
CREATE FUNCTION shield_lookup_user_by_email(p_email text)
RETURNS TABLE (tenant_id uuid, user_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT u.tenant_id, u.id FROM public.users u WHERE u.email = lower(p_email) LIMIT 1
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION shield_lookup_session(p_hash bytea)
RETURNS TABLE (tenant_id uuid, session_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT s.tenant_id, s.id FROM public.sessions s
     WHERE s.token_hash = p_hash AND s.expires_at > now()
     LIMIT 1
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION shield_lookup_enrollment_token(p_hash bytea)
RETURNS TABLE (tenant_id uuid, token_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT e.tenant_id, e.id FROM public.enrollment_tokens e WHERE e.token_hash = p_hash LIMIT 1
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION shield_tenant_ids()
RETURNS TABLE (tenant_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT t.id FROM public.tenants t ORDER BY t.created_at, t.id
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION shield_platform_tenant_id()
RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT t.id FROM public.tenants t WHERE t.is_platform LIMIT 1
$$;
-- +goose StatementEnd

-- Hosts mudos: sin heartbeat desde p_cutoff y todavía sin alertar.
-- +goose StatementBegin
CREATE FUNCTION shield_silent_hosts(p_cutoff timestamptz)
RETURNS TABLE (tenant_id uuid, host_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT h.tenant_id, h.id FROM public.hosts h
     WHERE h.revoked_at IS NULL
       AND h.heartbeat_lost_at IS NULL
       AND h.last_seen_at IS NOT NULL
       AND h.last_seen_at < p_cutoff
     ORDER BY h.tenant_id, h.id
     LIMIT 10000
$$;
-- +goose StatementEnd

-- Particiones mensuales de signals y decisions. shield_app no tiene DDL: el
-- worker llama a estas funciones, que corren como el dueño de las tablas.
-- Cada partición nueva lleva RLS forzada con la misma política.
-- +goose StatementBegin
CREATE FUNCTION shield_ensure_partitions(p_from timestamptz, p_months integer)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    parent   text;
    m        integer;
    base     timestamp;
    start_ts timestamptz;
    end_ts   timestamptz;
    part     text;
    created  integer := 0;
BEGIN
    IF p_months < 0 OR p_months > 24 THEN
        RAISE EXCEPTION 'p_months fuera de rango (0 a 24): %', p_months;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('shield_partitions'));
    base := date_trunc('month', p_from AT TIME ZONE 'UTC');
    FOREACH parent IN ARRAY ARRAY['signals', 'decisions'] LOOP
        FOR m IN 0..p_months LOOP
            start_ts := (base + make_interval(months => m)) AT TIME ZONE 'UTC';
            end_ts   := (base + make_interval(months => m + 1)) AT TIME ZONE 'UTC';
            part := parent || '_p' || to_char(base + make_interval(months => m), 'YYYY_MM');
            IF to_regclass('public.' || quote_ident(part)) IS NULL THEN
                EXECUTE format('CREATE TABLE public.%I PARTITION OF public.%I FOR VALUES FROM (%L) TO (%L)',
                               part, parent, start_ts, end_ts);
                EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', part);
                EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', part);
                EXECUTE format(
                    'CREATE POLICY tenant_isolation ON public.%I '
                    'USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid) '
                    'WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)', part);
                created := created + 1;
            END IF;
        END LOOP;
    END LOOP;
    RETURN created;
END
$$;
-- +goose StatementEnd

-- Borra las particiones cuyo mes termina antes de p_cutoff (retención).
-- +goose StatementBegin
CREATE FUNCTION shield_drop_partitions_before(p_cutoff timestamptz)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    r        record;
    ym       text;
    part_end timestamptz;
    dropped  integer := 0;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('shield_partitions'));
    FOR r IN
        SELECT c.relname AS child
          FROM pg_inherits i
          JOIN pg_class c ON c.oid = i.inhrelid
          JOIN pg_class p ON p.oid = i.inhparent
          JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'public' AND p.relname IN ('signals', 'decisions')
    LOOP
        ym := substring(r.child from '_p([0-9]{4}_[0-9]{2})$');
        CONTINUE WHEN ym IS NULL;
        part_end := ((to_date(ym, 'YYYY_MM')::timestamp) + interval '1 month') AT TIME ZONE 'UTC';
        IF part_end <= p_cutoff THEN
            EXECUTE format('DROP TABLE public.%I', r.child);
            dropped := dropped + 1;
        END IF;
    END LOOP;
    RETURN dropped;
END
$$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION shield_drop_partitions_before(timestamptz);
DROP FUNCTION shield_ensure_partitions(timestamptz, integer);
DROP FUNCTION shield_silent_hosts(timestamptz);
DROP FUNCTION shield_platform_tenant_id();
DROP FUNCTION shield_tenant_ids();
DROP FUNCTION shield_lookup_enrollment_token(bytea);
DROP FUNCTION shield_lookup_session(bytea);
DROP FUNCTION shield_lookup_user_by_email(text);
