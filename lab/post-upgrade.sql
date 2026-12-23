BEGIN;
SET LOCAL ROLE zonectl_runtime;
DO $$
BEGIN
 PERFORM set_config('zonectl.tenant','existing',true);
 PERFORM set_config('zonectl.scope','legacy',true);
 PERFORM set_config('zonectl.subnet_id','7',true);
 IF (SELECT count(*) FROM zonectl.events)<>2 OR (SELECT count(*) FROM zonectl.claims)<>1 OR (SELECT count(*) FROM zonectl.work)<>1
   OR NOT EXISTS(SELECT FROM zonectl.events WHERE request='one' AND body='{"Scope":{"SubnetID":7},"Plan":[]}'::jsonb)
   THEN RAISE EXCEPTION 'migration lost existing data'; END IF;
 PERFORM set_config('zonectl.subnet_id','8',true);
 IF EXISTS(SELECT FROM zonectl.events) OR EXISTS(SELECT FROM zonectl.claims) OR EXISTS(SELECT FROM zonectl.work)
   THEN RAISE EXCEPTION 'legacy data leaked'; END IF;
 INSERT INTO zonectl.work VALUES('existing','legacy','one','rev','proposed','{"Scope":{"SubnetID":8}}');
 INSERT INTO zonectl.events(tenant,scope,actor,kind,request,body) VALUES('existing','legacy','operator','refresh','one','{"Scope":{"SubnetID":8}}');
 BEGIN
  INSERT INTO zonectl.claims VALUES('existing','default','legacy','192.0.2.48','another.lab.test.','device2','one');
  RAISE EXCEPTION 'address collision across subnets';
 EXCEPTION WHEN unique_violation THEN NULL;
 END;
END $$;
ROLLBACK;
SELECT 'PASS migration preserved legacy ownership, idempotency, work and history and retained domain protection';
