# Runs inside the disposable NetBox guest. Synthetic records only.
import secrets
from netaddr import IPNetwork
from core.models import ObjectType
from dcim.models import Device, DeviceRole, DeviceType, Interface, MACAddress, Manufacturer, Site
from ipam.models import IPAddress, IPRange, Prefix, VRF
from tenancy.models import Tenant
from users.models import ObjectPermission, Token, User

owner = Tenant.objects.create(name='Facilities', slug='facilities')
site = Site.objects.create(name='Bench', slug='bench')
maker = Manufacturer.objects.create(name='Synthetic', slug='synthetic')
model = DeviceType.objects.create(manufacturer=maker, model='Printer', slug='printer')
role = DeviceRole.objects.create(name='Printer', slug='printer')
other = VRF.objects.create(name='other-tenant')
for vrf in (None, other):
    Prefix.objects.create(prefix='192.0.2.0/24', vrf=vrf, status='active')


def device(name, mac):
    node = Device.objects.create(name=name, device_type=model, role=role, site=site)
    port = Interface.objects.create(device=node, name='eth0', type='1000base-t')
    if mac:
        address = MACAddress.objects.create(mac_address=mac, assigned_object=port)
        port.primary_mac_address = address
        port.save()
    return port


IPAddress.objects.create(address='192.0.2.45/24', tenant=owner, dns_name='plotter.lab.test', status='active', description='Kept in NetBox', assigned_object=device('plotter', '02:00:00:00:00:45'))
IPAddress.objects.create(address='192.0.2.50/24', tenant=owner, dns_name='camera.lab.test', status='active', assigned_object=device('camera', None))
IPAddress.objects.create(address='192.0.2.51/24', tenant=owner, dns_name='spare.lab.test', status='reserved')
IPRange.objects.create(start_address=IPNetwork('192.0.2.52/24'), end_address=IPNetwork('192.0.2.53/24'), status='reserved')
IPRange.objects.create(start_address=IPNetwork('192.0.2.100/24'), end_address=IPNetwork('192.0.2.149/24'), status='active')
# NetBox does not list this one below the prefix, because it begins outside.
IPRange.objects.create(start_address=IPNetwork('192.0.1.250/16'), end_address=IPNetwork('192.0.2.5/16'), status='active')
# The same addresses in another VRF are a different network.
IPAddress.objects.create(address='192.0.2.54/24', vrf=other, dns_name='printer-07.lab.test', status='active')
# Enough records for three result pages of 50.
for n in range(150, 255):
    IPAddress.objects.create(address=f'192.0.2.{n}/24', status='active')

reader = User.objects.create_user('zonectl-reader')
allowed = ObjectPermission.objects.create(name='zonectl view', actions=['view'])
allowed.object_types.set([ObjectType.objects.get_for_model(m) for m in (Prefix, IPRange, IPAddress, VRF, Interface, Device, Tenant)])
allowed.users.add(reader)
token = Token(user=reader, key=secrets.token_hex(20), write_enabled=False)
token.save()
with open('/tmp/reader.token', 'w') as out:
    out.write(token.key + '\n')
