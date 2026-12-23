INSERT INTO zonectl.events(tenant,scope,actor,kind,request,body) VALUES
 ('existing','legacy','operator','refresh','one','{"Scope":{"SubnetID":7},"Plan":[]}'),
 ('existing','legacy','operator','refresh','ambiguous','{"Scope":{"SubnetID":8},"Plan":[]}'),
 ('existing','legacy','requester','proposed','two','{"Plan":{"Scope":{"SubnetID":7}}}');
INSERT INTO zonectl.work VALUES('existing','legacy','one','rev','proposed','{"Scope":{"SubnetID":7}}');
INSERT INTO zonectl.claims VALUES('existing','default','legacy','192.0.2.48','one.lab.test.','device','one');
