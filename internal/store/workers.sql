-- Remote site workers. Safe to repeat. Run as the bootstrap administrator. It
-- briefly locks the zonectl tables.
BEGIN;
CREATE TABLE IF NOT EXISTS zonectl.site_lease (
 tenant text NOT NULL, scope text NOT NULL,
 subnet_id bigint NOT NULL DEFAULT nullif(current_setting('zonectl.subnet_id',true),'')::bigint,
 holder text NOT NULL, fence bigint NOT NULL, until timestamptz NOT NULL,
 PRIMARY KEY (tenant,scope,subnet_id)
);
CREATE TABLE IF NOT EXISTS zonectl.jobs (
 seq bigint GENERATED ALWAYS AS IDENTITY,
 tenant text NOT NULL, scope text NOT NULL,
 subnet_id bigint NOT NULL DEFAULT nullif(current_setting('zonectl.subnet_id',true),'')::bigint,
 id text NOT NULL, actor text NOT NULL, role text NOT NULL,
 method text NOT NULL, target text NOT NULL, body bytea NOT NULL,
 created timestamptz NOT NULL DEFAULT clock_timestamp(), expires timestamptz NOT NULL,
 fence bigint, code int, reply bytea, finished timestamptz,
 PRIMARY KEY (tenant,scope,subnet_id,id)
);
CREATE INDEX IF NOT EXISTS jobs_by_age ON zonectl.jobs (tenant,scope,subnet_id,seq);
-- Management logs in as zonectl_runtime. Any other login reaches only the site
-- named beside it here, no matter which scope it asks for. Without a row it
-- reaches nothing.
CREATE TABLE IF NOT EXISTS zonectl.worker_logins (
 login name PRIMARY KEY, tenant text NOT NULL, scope text NOT NULL, subnet_id bigint NOT NULL
);
DO $$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['site_lease','jobs','worker_logins'] LOOP
  EXECUTE format('ALTER TABLE zonectl.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE zonectl.%I FORCE ROW LEVEL SECURITY',t);
 END LOOP;
 DROP POLICY IF EXISTS own_login ON zonectl.worker_logins;
 CREATE POLICY own_login ON zonectl.worker_logins FOR SELECT TO zonectl_runtime USING (login=session_user);
 FOREACH t IN ARRAY ARRAY['site_lease','jobs'] LOOP
  EXECUTE format('DROP POLICY IF EXISTS scope_guard ON zonectl.%I',t);
  EXECUTE format('CREATE POLICY scope_guard ON zonectl.%I FOR ALL TO zonectl_runtime USING (
      tenant=current_setting(''zonectl.tenant'',true) AND scope=current_setting(''zonectl.scope'',true)
      AND subnet_id=nullif(current_setting(''zonectl.subnet_id'',true),'''')::bigint)',t);
 END LOOP;
 FOREACH t IN ARRAY ARRAY['events','claims','work','site_lease','jobs'] LOOP
  EXECUTE format('DROP POLICY IF EXISTS worker_guard ON zonectl.%I',t);
  EXECUTE format('CREATE POLICY worker_guard ON zonectl.%I AS RESTRICTIVE FOR ALL TO zonectl_runtime USING (
      session_user=''zonectl_runtime''
      OR (tenant,scope,subnet_id) IN (SELECT w.tenant,w.scope,w.subnet_id FROM zonectl.worker_logins w))',t);
 END LOOP;
 -- A claim lies inside its own site, so no login can hold or try out the
 -- addresses of another one.
 DROP POLICY IF EXISTS own_space ON zonectl.claims;
 CREATE POLICY own_space ON zonectl.claims AS RESTRICTIVE FOR INSERT TO zonectl_runtime
  WITH CHECK (domain=scope::jsonb->>1 AND address<<=(scope::jsonb->>3)::inet);
END $$;
GRANT SELECT,INSERT,UPDATE ON zonectl.site_lease TO zonectl_runtime;
GRANT SELECT,INSERT,UPDATE,DELETE ON zonectl.jobs TO zonectl_runtime;
GRANT SELECT ON zonectl.worker_logins TO zonectl_runtime;
-- Several sites can share a zone. This function names the devices of the others
-- there, because a change of records must leave them alone. A caller sees no other
-- tenant, view or zone, and a worker login only what belongs to its own site.
CREATE OR REPLACE FUNCTION zonectl.other_devices() RETURNS TABLE(name text, address text, site text)
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 WITH here AS (SELECT current_setting('zonectl.tenant',true) AS tenant, current_setting('zonectl.scope',true) AS scope,
  nullif(current_setting('zonectl.subnet_id',true),'')::bigint AS subnet_id)
 SELECT c.name, host(c.address), c.scope::jsonb->>0 FROM here h JOIN zonectl.claims c ON c.tenant=h.tenant
 WHERE (c.scope,c.subnet_id)<>(h.scope,h.subnet_id) AND c.scope::jsonb->>2=h.scope::jsonb->>2
  AND (c.scope::jsonb->>4=h.scope::jsonb->>4 OR c.scope::jsonb->>5=h.scope::jsonb->>5)
  AND (session_user='zonectl_runtime' OR EXISTS (SELECT FROM zonectl.worker_logins w
   WHERE w.login=session_user AND (w.tenant,w.scope,w.subnet_id)=(h.tenant,h.scope,h.subnet_id)))
$$;
REVOKE ALL ON FUNCTION zonectl.other_devices() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zonectl.other_devices() TO zonectl_runtime;
-- The function reads as its owner. That is whoever created it, and not whoever runs
-- a later update.
DO $$ DECLARE owner text; BEGIN
 SELECT quote_ident(pg_get_userbyid(proowner)) INTO STRICT owner FROM pg_proc WHERE oid='zonectl.other_devices()'::regprocedure;
 DROP POLICY IF EXISTS owner_reads ON zonectl.claims;
 EXECUTE 'CREATE POLICY owner_reads ON zonectl.claims FOR SELECT TO '||owner||' USING (true)';
 DROP POLICY IF EXISTS owner_reads ON zonectl.worker_logins;
 EXECUTE 'CREATE POLICY owner_reads ON zonectl.worker_logins FOR SELECT TO '||owner||' USING (true)';
END $$;
COMMIT;
