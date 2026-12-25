\set ON_ERROR_STOP on
BEGIN;
SET LOCAL ROLE zonectl_runtime;
DO $$
DECLARE
 s text;
 here text := '["bench","default","internal","192.0.2.0/24","lab.test.","2.0.192.in-addr.arpa."]';
BEGIN
 PERFORM set_config('zonectl.scope',here,true);
 PERFORM set_config('zonectl.subnet_id','7',true);
 FOREACH s IN ARRAY ARRAY['red','blue'] LOOP
  PERFORM set_config('zonectl.tenant',s,true);
  INSERT INTO zonectl.events(tenant,scope,actor,kind,request,body)
  VALUES(s,here,'operator','refresh','same','{}');
  INSERT INTO zonectl.claims VALUES(s,'default',here,'192.0.2.42','same.lab.test.','same','change');
  INSERT INTO zonectl.work VALUES(s,here,'same','r','proposed','{}');
  IF (SELECT count(*) FROM zonectl.events)<>1 OR (SELECT count(*) FROM zonectl.claims)<>1
     OR (SELECT count(*) FROM zonectl.work)<>1 THEN RAISE EXCEPTION 'cross-tenant read'; END IF;
 END LOOP;
 BEGIN
  INSERT INTO zonectl.claims VALUES('red','default',here,'192.0.2.43','other.lab.test.','other','other');
  RAISE EXCEPTION 'cross-tenant insert accepted';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
  INSERT INTO zonectl.claims VALUES('blue','default',here,'192.0.2.42','other.lab.test.','other','other');
  RAISE EXCEPTION 'duplicate address accepted';
 EXCEPTION WHEN unique_violation THEN NULL;
 END;
 BEGIN
  UPDATE zonectl.events SET actor='changed';
  RAISE EXCEPTION 'mutation accepted';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 PERFORM set_config('zonectl.subnet_id','8',true);
 IF EXISTS(SELECT FROM zonectl.events) OR EXISTS(SELECT FROM zonectl.claims) OR EXISTS(SELECT FROM zonectl.work) THEN RAISE EXCEPTION 'subnet leak'; END IF;
 BEGIN
  INSERT INTO zonectl.work VALUES('blue',here,'fake','r','proposed','{}',7);
  RAISE EXCEPTION 'cross-subnet insert accepted';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 PERFORM set_config('zonectl.subnet_id','7',true);
 PERFORM set_config('zonectl.scope','other',true);
 IF EXISTS(SELECT FROM zonectl.events) OR EXISTS(SELECT FROM zonectl.claims) OR EXISTS(SELECT FROM zonectl.work) THEN RAISE EXCEPTION 'scope leak'; END IF;
END $$;
ROLLBACK;
SELECT 'PASS overlapping networks, forced scope, immutable events and claim collision';
