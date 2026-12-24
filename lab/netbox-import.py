# Runs inside an empty, disposable NetBox guest. Loads the files that
# zonectl unpack wrote through the same import pages a person would use.
import re
import secrets
import sys
from pathlib import Path
from core.models import ObjectType
from dcim.models import Device, Interface
from django.test import Client
from extras.models import CustomField
from ipam.models import IPAddress, IPRange, Prefix, VRF
from tenancy.models import Tenant
from users.models import ObjectPermission, Token, User

log = open('/tmp/import.log', 'w')
assert not IPAddress.objects.exists() and not Device.objects.exists() and not Tenant.objects.exists()
# REVIEW.txt asks for the custom fields first.
field = CustomField.objects.create(name='room', type='text')
field.object_types.set([ObjectType.objects.get_for_model(IPAddress)])
admin = User.objects.create_superuser('importer')
page = Client(HTTP_HOST='127.0.0.1')
page.force_login(admin)
place = {'tags': 'extras', 'tenants': 'tenancy', 'vrfs': 'ipam', 'prefixes': 'ipam', 'ip-ranges': 'ipam', 'ip-addresses': 'ipam'}
files = sorted(Path('/tmp/leaving/netbox').glob('*.csv'))
assert files
for path in files:
    name = path.stem.split('-', 1)[1]
    reply = page.post(f'/{place.get(name, "dcim")}/{name}/import/', {'data': path.read_text(), 'format': 'csv', 'csv_delimiter': ','})
    if reply.status_code != 302:
        # Every page that shows a form error marks it. Keep the text only.
        body = re.sub(r'<[^>]+>', ' ', reply.content.decode())
        found = [' '.join(x.split())[:200] for x in body.splitlines() if re.search(r'Record \d+|required|not found|Invalid|already exists', x)]
        print('FAILED', path.name, reply.status_code, found[:8], file=log, flush=True)
        sys.exit(1)
    print('imported', path.name, len(path.read_text().splitlines()) - 1, file=log, flush=True)

reader = User.objects.create_user('zonectl-reader')
allowed = ObjectPermission.objects.create(name='zonectl view', actions=['view'])
allowed.object_types.set([ObjectType.objects.get_for_model(m) for m in (Prefix, IPRange, IPAddress, VRF, Interface, Device, Tenant)])
allowed.users.add(reader)
token = Token(user=reader, key=secrets.token_hex(20), write_enabled=False)
token.save()
with open('/tmp/reader.token', 'w') as out:
    out.write(token.key + '\n')
