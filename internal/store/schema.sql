-- Run in a new database as the bootstrap administrator, never the API user.
BEGIN;
-- The login belongs to the whole database server. Another zonectl database, or
-- an earlier one that was removed, may have left it.
DO $$
BEGIN
 IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='zonectl_runtime') THEN
  CREATE ROLE zonectl_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOINHERIT;
 ELSIF EXISTS (SELECT FROM pg_roles WHERE rolname='zonectl_runtime' AND (rolsuper OR rolbypassrls OR rolcreaterole)) THEN
  RAISE EXCEPTION 'the existing role zonectl_runtime has more rights than zonectl may have';
 END IF;
END $$;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA zonectl;
GRANT USAGE ON SCHEMA zonectl TO zonectl_runtime;
CREATE TABLE zonectl.events (
 seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 tenant text NOT NULL, scope text NOT NULL, actor text NOT NULL,
 kind text NOT NULL, request text NOT NULL, body jsonb NOT NULL,
 occurred timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE (tenant,scope,request)
);
CREATE TABLE zonectl.claims (
 tenant text NOT NULL, domain text NOT NULL, scope text NOT NULL,
 address inet NOT NULL, name text NOT NULL, device text NOT NULL, change_id text NOT NULL,
 CHECK(masklen(address)=CASE family(address) WHEN 4 THEN 32 ELSE 128 END),
 PRIMARY KEY(tenant,domain,address), UNIQUE(tenant,scope,name), UNIQUE(tenant,domain,device)
);
CREATE TABLE zonectl.work (
 tenant text NOT NULL, scope text NOT NULL, id text NOT NULL,
 revision text NOT NULL, state text NOT NULL, plan jsonb NOT NULL,
 PRIMARY KEY(tenant,scope,id)
);
DO $$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['events','claims','work'] LOOP
  EXECUTE format('ALTER TABLE zonectl.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE zonectl.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY scope_guard ON zonectl.%I FOR ALL TO zonectl_runtime USING (tenant=current_setting(''zonectl.tenant'',true) AND scope=current_setting(''zonectl.scope'',true))',t);
 END LOOP;
END $$;
GRANT SELECT,INSERT ON zonectl.events TO zonectl_runtime;
GRANT SELECT,INSERT,DELETE ON zonectl.claims TO zonectl_runtime;
GRANT SELECT,INSERT,UPDATE ON zonectl.work TO zonectl_runtime;
COMMIT;
