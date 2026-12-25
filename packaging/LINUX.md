# Run zonectl on a Linux server

This guide sets zonectl up as a service on Debian 12, or on another Linux with systemd. Run the commands as root unless a line says otherwise. If the same computer is to become a new DNS and DHCP server as well, use [the setup for a new server](../README.md#set-up-a-new-dns-and-dhcp-server), which includes all of this.

zonectl has two services, and one program holds both:

- **`zonectl`** is management: the console, the programming interface and the history. Run it once for each database.
- **`zonectl-worker`** works beside the DNS and DHCP servers of a site that management cannot reach. PowerDNS and Kea can be controlled only from their own machine. If they run on another machine than management, that machine needs a worker.

Start with management, even if the site has a worker later.

## 1. Install

[Check the files](OFFLINE.md#check-it-first), then install the package, or unpack the archive into the root folder:

```sh
dpkg -i zonectl.deb
# or: tar -C / --no-same-owner -xzf zonectl-linux.tar.gz
systemd-sysusers
systemctl daemon-reload
```

`systemd-sysusers` creates the account `zonectl_runtime`, which has no password and no shell. Nothing starts yet.

## 2. Create the database

zonectl needs PostgreSQL 15 or 16. On the same machine, PostgreSQL recognizes the account by its name, so there is no password:

```sh
runuser -u postgres -- createdb zonectl
zonectl schema | runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d zonectl
install -d -m 0750 -g zonectl_runtime /etc/zonectl /etc/zonectl/sites
install -m 0600 /dev/null /etc/zonectl/database
echo 'host=/var/run/postgresql user=zonectl_runtime dbname=zonectl' > /etc/zonectl/database
```

For a database on another machine, give the login `zonectl_runtime` a password there and write one line like this into `/etc/zonectl/database`:

```
host=db.example.com user=zonectl_runtime password=SECRET dbname=zonectl sslmode=verify-full sslrootcert=/etc/zonectl/db-ca.crt
```

Only root can read this file. systemd hands a private copy to the service.

## 3. Describe the first site

Write a profile, for example from [site.json](../examples/site.json), and see [Connect PowerDNS and Kea](../README.md#connect-powerdns-and-kea) for its values. Then create the site:

```sh
umask 077
zonectl init site.json /root/bench
install -m 0640 -g zonectl_runtime /root/bench/server.json /etc/zonectl/sites/bench.json
runuser -u zonectl_runtime -- zonectl check /etc/zonectl/sites
```

`zonectl check` asks each DNS and DHCP server once, changes nothing and needs no database. It says what is missing. Install every credential file that the profile names in the same way, with mode 0640 and the group `zonectl_runtime`.

`/root/bench` also holds one token for each role. Give each token to one person in a safe way and delete the folder. For [sign-in with your organization](../README.md#sign-in-with-your-organization) you need only the token of the emergency user.

## 4. Start

```sh
systemctl enable --now zonectl
zonectl ready
journalctl -u zonectl -n 20
```

`"ready"` means that the program answers and can use its database. If it does not start, the last lines of the log name the reason. The service has no rights of an administrator, sees the file system as read-only and writes only to `/var/lib/zonectl`.

## 5. Open the console

zonectl listens only on the machine itself. From your own computer, use an SSH tunnel:

```sh
ssh -N -L 8771:127.0.0.1:8771 you@server.example.com
```

Then open `http://127.0.0.1:8771/`. The port must be 8771 on both sides, because zonectl refuses any other address. Everyone who can open a tunnel to this port sees the sign-in page.

## Add a worker

Management and the worker use the same site file. At the head office:

1. Add `"Remote": true` to `/etc/zonectl/sites/NAME.json` and run `systemctl restart zonectl`.
2. Create a database login for this site and give it a password:

```sh
zonectl worker-sql /etc/zonectl/sites/NAME.json worker_name | runuser -u postgres -- psql -X -d zonectl
runuser -u postgres -- psql -d zonectl -c '\password worker_name'
```

3. Allow this login in `pg_hba.conf`, with `hostssl` and only from the address of the worker.

On the machine with the DNS and DHCP servers, do step 1 of this guide, create `/etc/zonectl`, copy the site file to `/etc/zonectl/sites` and its credential files to the same places, and write the database line with the new login into `/etc/zonectl/database`. Then:

```sh
runuser -u zonectl_runtime -- zonectl check /etc/zonectl/sites
systemctl enable --now zonectl-worker
```

The head office shows the worker as connected under **All sites**.

## Change something later

- **A new site or another setting:** put the file into `/etc/zonectl/sites`, run `zonectl check` and restart the service. A restart lets running work finish and signs everyone out.
- **A new credential:** replace the file. zonectl reads it at the next use. Only `/etc/zonectl/database` needs a restart.
- **A right that your site needs**, such as Kea's group: use `systemctl edit zonectl`, or `zonectl-worker`. An upgrade keeps this.

## Back up

Save the database with `pg_dump`, and `/etc/zonectl` and `/var/lib/zonectl` with it. `/etc/zonectl` holds credentials, so protect the copy. After you restore a database, follow [Restore zonectl from a backup](../README.md#restore-zonectl-from-a-backup).

## Upgrade and go back

1. Read [Upgrade and go back](OFFLINE.md#upgrade-and-go-back), and make a backup.
2. Install the new files and bring the database up to date before the new program starts:

```sh
dpkg -i zonectl.deb
zonectl update-sql | runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d zonectl
systemctl daemon-reload
systemctl restart zonectl
zonectl ready
```

3. Upgrade the workers afterwards, one after the other. Management works with workers of the earlier version meanwhile.

To go back, install the earlier files and restart. The earlier version works with the updated database.

## Remove

```sh
systemctl disable --now zonectl zonectl-worker
dpkg -r zonectl
```

DNS and DHCP keep working as they are. The history stays in the database, the settings in `/etc/zonectl` and the locks in `/var/lib/zonectl`. If nobody needs them any more, delete both folders, the database, and then the logins with `DROP ROLE`, first those of the workers and last `zonectl_runtime`.
