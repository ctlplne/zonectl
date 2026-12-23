-- Upgrade preview databases with the management API stopped. Run as the
-- bootstrap administrator. The migration never guesses a missing binding.
BEGIN;
SET LOCAL row_security = off;
LOCK TABLE zonectl.events, zonectl.claims, zonectl.work IN ACCESS EXCLUSIVE MODE;
CREATE TEMP TABLE scope_bindings (
 tenant text NOT NULL, scope text NOT NULL, subnet_id bigint NOT NULL CHECK(subnet_id>0),
 PRIMARY KEY (tenant,scope)
) ON COMMIT DROP;
-- A conflicting pair of IDs for a single legacy scope violates the primary
-- key here. Missing IDs fail the NOT NULL checks. Both roll back all changes.
INSERT INTO scope_bindings
 SELECT tenant, scope, (body #>> '{Scope,SubnetID}')::bigint FROM zonectl.events WHERE kind='refresh'
 UNION
 SELECT tenant, scope, (plan #>> '{Scope,SubnetID}')::bigint FROM zonectl.work
 UNION
 SELECT tenant, scope, (body #>> '{Plan,Scope,SubnetID}')::bigint FROM zonectl.events WHERE body #> '{Plan,Scope}' IS NOT NULL;

DO $$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['events','claims','work'] LOOP
  EXECUTE format('ALTER TABLE zonectl.%I ADD COLUMN subnet_id bigint CHECK(subnet_id>0)',t);
  EXECUTE format('UPDATE zonectl.%I d SET subnet_id=b.subnet_id FROM pg_temp.scope_bindings b
      WHERE d.tenant=b.tenant AND d.scope=b.scope',t);
  EXECUTE format('ALTER TABLE zonectl.%I ALTER COLUMN subnet_id SET NOT NULL,
      ALTER COLUMN subnet_id SET DEFAULT nullif(current_setting(''zonectl.subnet_id'',true),'''')::bigint',t);
  EXECUTE format('ALTER POLICY scope_guard ON zonectl.%I USING (
      tenant=current_setting(''zonectl.tenant'',true) AND scope=current_setting(''zonectl.scope'',true)
      AND subnet_id=nullif(current_setting(''zonectl.subnet_id'',true),'''')::bigint)',t);
 END LOOP;
END $$;
ALTER TABLE zonectl.events DROP CONSTRAINT events_tenant_scope_request_key, ADD UNIQUE(tenant,scope,subnet_id,request);
ALTER TABLE zonectl.work DROP CONSTRAINT work_pkey, ADD PRIMARY KEY(tenant,scope,subnet_id,id);
-- Keep address and device uniqueness across the entire routing domain.
-- Also keep name uniqueness across all subnet IDs in the same DNS scope.
COMMIT;
