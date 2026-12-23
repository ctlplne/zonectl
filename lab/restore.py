"""Rebuild only the supported synthetic profile in a fresh isolated service."""
import csv
import http.client
import json
from pathlib import Path
import time

bundle=json.loads(Path('/run/exit.json').read_text())
inv=bundle['Inventory']
scope=inv['Scope']
assert bundle['Format']=='zonectl.local/v1'
assert scope==json.loads(Path('/run/zc/config').read_text())['Provider']['Scope']
assert not Path('/run/kea/leases.csv').exists()
assert bundle['Exceptions'] and bundle['History']
network=inv['Network']
assert not network.get('DDNS'), 'dynamic DNS requires separate lease and update policy reconciliation'
assert not network.get('HA') and not inv.get('Peer'), 'rebuild HA peers separately'
assert not network.get('Relays') and not network.get('Classes'), 'relay and class policy requires manual migration'
assert network['Prefix']==scope['Prefix']=='192.0.2.0/24'
assert network['Options']=={'domain-name':'lab.test','domain-name-servers':'192.0.2.10'}
assert all(x['Device'] and x['Address'] for x in network['Reservations'])
conf=Path('/run/kea/kea.conf')
settings=json.loads(conf.read_text())
settings['Dhcp4'].update({
 'valid-lifetime':network['Lifetime'],'renew-timer':network['Renew'],'rebind-timer':network['Rebind'],
 'subnet4':[{
 'id':scope['SubnetID'],'subnet':network['Prefix'],
 'pools':[{'pool':pool} for pool in network['Pools']],
 'option-data':[{'name':name,'data':data} for name,data in network['Options'].items()],
 'reservations':[{'hw-address':entry['Device'],'ip-address':entry['Address'],'hostname':entry['Name']} for entry in network['Reservations']]}]})
conf.write_text(json.dumps(settings))
with open('/lab/plan.csv','w') as output:
 writer=csv.writer(output)
 tagged=any(a.get('Tags') for a in inv['Plan'])
 writer.writerow(['address','name','device','owner']+(['tags'] if tagged else []))
 for a in inv['Plan']:
  writer.writerow([a[x] for x in ('Address','Name','Device','Owner')]+([a.get('Tags','')] if tagged else []))
key=Path('/run/zc/key').read_text()
for zone in [scope['Zone'],scope['Reverse']]:
 records=[]
 for r in inv['Records']:
  if r['Zone']!=zone:
   continue
  assert r['Type'] in ['A','PTR','NS','SOA','TXT'] and not r['HasComments'] and not r['Disabled']
  assert r['Name']==zone or r['Name'].endswith('.'+zone)
  records.append(dict(name=r['Name'],type=r['Type'],ttl=r['TTL'],changetype='REPLACE',
                      records=[dict(content=v,disabled=False) for v in r['Values']]))
 assert records and any(r['type']=='SOA' for r in records)
 for i in range(10):
  try:
   conn=http.client.HTTPConnection('127.0.0.1',8081,timeout=3)
   conn.request('PATCH','/api/v1/servers/localhost/zones/'+zone,json.dumps(dict(rrsets=records)),
                headers={'X-API-Key':key,'Content-Type':'application/json'})
   response=conn.getresponse()
   assert response.status==204,response.status
   break
  except ConnectionRefusedError:
   if i==9:raise
   time.sleep(1)
print('Imported plan, zones and scoped reservations. Archived history and ownership remain in the original export.')
for note in bundle['Exceptions']:
 print('Review:',note)
