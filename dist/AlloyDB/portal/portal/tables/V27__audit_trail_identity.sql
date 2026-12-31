-- The audit trail numbers its own rows: an ordinary INSERT that names an event number is refused, so a row is not
-- slipped in at a chosen place in the record.
-- (V26 is left free: another change may be written side by side with this one, and Flyway takes them in either order.)

ALTER TABLE "AuditEvents" ALTER COLUMN "Id" SET GENERATED ALWAYS;

-- V3 took the changing privileges from the application's write role where that role existed. Do it again for a role
-- made since, and say so when there is none. The triggers of V3 stop everyone but the table's owner, so the portal must
-- sign in as a role that does not own the table: dist/AlloyDB/README.md, "The app's database role".
DO $$
DECLARE
    v_write TEXT := 'role_' || '${flyway:defaultSchema}' || '_write';
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = v_write) THEN
        EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON TABLE %I FROM %I', 'AuditEvents', v_write);
    ELSE
        RAISE WARNING 'There is no role %: run dist/AlloyDB/app_role.sql to give the app a role that does not own its tables.', v_write;
    END IF;
END
$$;
