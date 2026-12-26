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
4. A network must have only one DHCP server. Turn the old one off, and then run:

     ./server setup

   The script checks the server first and changes nothing if something does not fit.
   It never touches a server on which these services already have data. If it stops
   later, it says why. Correct that and start again with a newly installed server.
5. Give each token in the folder tokens to one person, and delete that folder. Sign in
   as LINUX.md in the package of zonectl describes, and read "Request and review".

Open UDP and TCP port 53 and UDP port 67 (and 547 for IPv6) for the clients in your
firewall, and nothing else. For IPv6, your router must announce that addresses come from
DHCPv6 (the M flag).

Look after it
-------------
- zonectl watches the site every 15 minutes and shows problems under "Needs attention".
  Prometheus can read them too. "zonectl check /etc/zonectl/sites" asks every service
  once. systemd starts a service again if it fails.
- Save it every night, and before every change of the server:

     zonectl-server backup /var/backups/zonectl-$(date +%F).tar

  The file holds credentials and signing keys. Copy it to another computer. The command
  reads the saved data again, and ends with an error and without a file if a part is
  missing or unreadable. Make sure that a person learns of such an error at night.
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
1. Install the same packages on a new Debian 12 server with the same address and the same
   name of the network card.
2. Copy the backup and the script "server" from this folder or from the package, and run:

     ./server restore zonectl-2027-01-31.tar

3. Compare as the message at the end says. Leases since the backup are unknown to Kea.
   Clients keep their address when they renew it, but until then Kea can offer such an
   address to somebody else. So back up often, and restore quickly.
Logins for zonectl workers at other sites are not in the backup. Create them again.

Take it out
-----------
zonectl can be removed on its own, and the services keep working. "zonectl export" and
"zonectl unpack" give you zone files and a Kea configuration for other servers.
