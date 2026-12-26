A DNS and DHCP server for one site
==================================

zonectl stack wrote this folder. It turns one new Debian 12 server into the DNS and
DHCP server of your site:

- PowerDNS Authoritative keeps the names of the site. It answers only on the server
  itself.
- PowerDNS Recursor answers the clients. It asks PowerDNS for the names of the site,
  and other servers for all other names. It checks signatures.
- Kea gives out addresses, for IPv4 and, if you asked for it, for IPv6.
- zonectl manages all three. They go on serving without it.

This is one server without a standby. While it is away, names have no answer, and
devices keep their address until their lease ends.

The folder holds credentials. Keep it private, and delete it when you are done.

Set up
------
1. Install Debian 12, give the server its fixed address, and set its clock with NTP.
2. Install the packages from Debian, and the package of zonectl:

     apt-get install pdns-server pdns-backend-sqlite3 pdns-recursor \
       kea-dhcp4-server kea-dhcp6-server postgresql sqlite3
     dpkg -i zonectl.deb

   kea-dhcp6-server is only needed for IPv6. Debian maintains these versions with
   security updates. For a server without internet access, download them on another
   Debian 12 computer with "apt-get download" and copy them.
3. Look through the folder files. It mirrors the folders of the server.
4. Use setup only for a new site with no outstanding leases or assignments.
   Stopping a DHCP server does not end its clients' leases. To replace a
   server created with this tool, follow "Bring it back on a new server".
   For any other migration, keep the new server isolated until you account
   for every active lease, delegated prefix and static assignment. On a new site run:

     ./server setup

   The script checks the server first and changes nothing if something does not fit.
   It never touches a server on which these services already have data. If it stops
   later, it says why. Correct that and start again with a newly installed server.
5. Give each token in the folder tokens to one person through a private channel.
   Delete that folder. Follow /usr/share/zonectl/packaging/LINUX.md to sign in
   and read "Request and review" in /usr/share/zonectl/README.md.

Open UDP and TCP port 53 and UDP port 67 (and 547 for IPv6) for the clients in your
firewall, and nothing else. For IPv6, your router must announce that addresses come from
DHCPv6 (the M flag).

Look after it
-------------
- zonectl watches the site every 15 minutes and shows problems under "Needs attention".
  Prometheus can read them too. "zonectl check /etc/zonectl/sites" asks every service
  once. systemd starts a service again if it fails.
- Save it every night, and before every change of the server:

     zonectl-server backup /var/backups/zonectl-$(date -u +%Y%m%dT%H%M%S%NZ).tar

  The file holds credentials and signing keys. Copy it to another computer. The command
  reads the saved data again, and ends with an error and without a file if a part is
  missing or unreadable. Make sure that a person learns of such an error at night.
  Keep a separate off-machine record of the longest valid lease and prefix
  lifetimes, every configuration and assignment change, and when each server
  was last able to answer. Include manual changes and static assignments.
  A restore after hardware loss needs records that survive loss of the server.
- Everything that you change through zonectl is saved by the services themselves: names,
  devices, address pools and options, who may ask the resolver, and which servers it asks
  for a zone. If you change a file by hand, restart its service and run "zonectl check".
- The resolver checks signatures. If you let it ask certain servers for a zone that
  exists only in your network, add a line such as
  addNTA("corp.example.com", "exists only here") to /etc/powerdns/zonectl.lua and
  restart pdns-recursor.

Update the services
-------------------
1. Make a backup.
2. Install the updates of Debian with apt-get, one service at a time: pdns-recursor,
   pdns-server, kea-dhcp4-server and kea-dhcp6-server. A name lookup can fail for the
   moment of the restart, and clients ask again. Leases stay. If Debian asks about a file
   that zonectl or this setup wrote, keep yours.
3. Run "zonectl check /etc/zonectl/sites" after each one.
To go back, install the earlier version with "apt-get install PACKAGE=VERSION". If that
does not help, use the backup on a new server.
Another version than that of Debian 12 needs other configuration files. This setup was
not tested with one.

Bring it back on a new server
-----------------------------
1. Disconnect the old server and keep it from returning, including after a reboot.
   Stop any remote writers. Keep the replacement isolated from clients and relays.
   Install the same packages on a new Debian 12 server with the same addresses
   and interface name. Synchronize its clock. Use a private copy of a trusted
   backup and the matching recovery script supplied with the verified package.
   Run these commands as root. Replace the example file names and times.

2. Choose one way to account for leases issued or renewed since the backup.
   A missing reply from a client does not mean that its lease has ended.

   If the old server is available, run the following there. Omit kea-dhcp6-server
   for an IPv4-only installation. These commands take the old server out of service.

     systemctl mask --now zonectl kea-dhcp4-server kea-dhcp6-server
     zonectl-server backup /root/final.tar
     zonectl-server lease-checkpoint

   Use a new filename for every attempt. Copy final.tar privately.
   Record the printed digest separately. It describes
   the stopped server's Kea settings, lease files and IPv6 identity. If the
   server starts again, start this procedure over. On the replacement, use
   that digest in place of DIGEST. Never derive the digest from the backup.

     sh /usr/share/zonectl/stack/server restore /root/final.tar --match-leases DIGEST

   If the old server is lost, establish when every source stopped answering
   from independent shutdown or isolation records. Confirm the longest possible
   valid lifetime in seconds from the configuration history, including extensions,
   IPv6 and delegated prefixes. Include any clock uncertainty. A preferred
   lifetime or renewal timer is too short. Wait longer than that maximum after
   the last possible reply. For example, for an eight-hour maximum and a server
   isolated at 16:05 UTC, wait until after 00:05 UTC the next day, then run:

     sh /usr/share/zonectl/stack/server restore /root/nightly.tar \
       --expired 2027-01-31T16:05:00Z 28800

   The script checks those bounds against the saved settings, saved leases
   and local clock. It cannot detect changes made on the lost server since
   backup. If a lifetime is unlimited or the time or maximum is unknown,
   keep service off and obtain current lease authority. Do not guess.

3. Still isolated, run "zonectl check /etc/zonectl/sites". Compare reservations,
   pools, delegated prefixes, records and changes against independent records
   since the backup. Check static assignments separately. In "Restored database"
   review and resolve every difference before approving writes. Confirm a
   device can renew and resolve its names on the isolated link. Reconnect
   clients and relays only when there is one authority and no unresolved conflict.
Logins for zonectl workers at other sites are not in the backup. Create them again.

Take it out
-----------
zonectl can be removed on its own, and the services keep working. "zonectl export" and
"zonectl unpack" give you zone files and a Kea configuration for other servers.
