-- Lets an existing login role run Sigyll or the portal without owning their tables: it may read and write rows, but
-- not alter a table, switch a trigger off or change the audit trail. Flyway keeps its own role, which owns them.
--
-- Run it once per database, connected to that database as the role Flyway signs in as (which must be allowed to
-- create roles; otherwise have an administrator create role_<schema>_write and grant it first). Before or after
-- the first migration, and again whenever you like. It sets no password: create the login role yourself first.
--
--   psql -h localhost -U postgres -d sigil -v ON_ERROR_STOP=1 -c "SET sigyll.app_role = 'sigil'" -f dist/AlloyDB/app_role.sql
--
-- The schema is the one named like the database; SET sigyll.schema as well when it is not.

DO $$
DECLARE
    v_app TEXT := NULLIF(current_setting('sigyll.app_role', true), '');
    v_schema TEXT := COALESCE(NULLIF(current_setting('sigyll.schema', true), ''), current_database());
    v_write TEXT := 'role_' || v_schema || '_write';
    v_owned TEXT;
    v_table TEXT;
BEGIN
    IF v_app IS NULL THEN
        RAISE EXCEPTION 'Name the app''s login role first: SET sigyll.app_role = ''...''';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = v_app) THEN
        RAISE EXCEPTION 'There is no role %. Create it first, with LOGIN and a password of your own.', v_app;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = v_app AND rolsuper) THEN
        RAISE EXCEPTION 'Role % is a superuser, which no grant or trigger holds back. Use another role for the app.', v_app;
    END IF;

    -- The group role the migrations grant to (V0__schema_privileges.sql).
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = v_write) THEN
        EXECUTE format('CREATE ROLE %I NOLOGIN', v_write);
    END IF;
    IF NOT pg_has_role(v_app, v_write, 'MEMBER') THEN
        EXECUTE format('GRANT %I TO %I', v_write, v_app);
    END IF;

    IF NOT EXISTS (SELECT FROM pg_namespace WHERE nspname = v_schema) THEN
        RAISE NOTICE 'Schema % does not exist yet; the migrations grant % what it needs.', v_schema, v_write;
        RETURN;
    END IF;

    SELECT string_agg(owned.name, ', ') INTO v_owned FROM (
        SELECT 'schema ' || nspname AS name FROM pg_namespace
            WHERE nspname = v_schema AND pg_has_role(v_app, nspowner, 'MEMBER')
        UNION ALL
        SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = v_schema AND c.relkind IN ('r', 'p') AND pg_has_role(v_app, c.relowner, 'MEMBER')
    ) owned;
    IF v_owned IS NOT NULL THEN
        RAISE EXCEPTION 'Role % still owns: %. Hand them to the role Flyway signs in as first: REASSIGN OWNED BY % TO %;',
            v_app, v_owned, quote_ident(v_app), quote_ident(current_user);
    END IF;

    -- A database migrated before the group role existed got none of the migrations' grants.
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', v_schema, v_write);
    FOR v_table IN
        SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = v_schema AND c.relkind IN ('r', 'p') AND c.relname <> 'flyway_schema_history'
    LOOP
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE %I.%I TO %I', v_schema, v_table, v_write);
    END LOOP;
    IF to_regclass(format('%I.%I', v_schema, 'AuditEvents')) IS NOT NULL THEN
        EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON TABLE %I.%I FROM %I', v_schema, 'AuditEvents', v_write);
    END IF;
    EXECUTE format('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA %I TO %I', v_schema, v_write);

    -- And what later migrations create.
    EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I', v_schema, v_write);
    EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I GRANT USAGE, SELECT ON SEQUENCES TO %I', v_schema, v_write);
END
$$;
