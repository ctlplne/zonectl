# zonectl

zonectl looks after names and addresses on the DNS and DHCP servers that you already run, or on a new one that it sets up for you. It compares your address plan with what the servers and the devices really say. It changes devices, records and networks after a second person has agreed, and checks at the device that it worked. You host it yourself, and DNS and DHCP keep working while zonectl is down, moved or removed.

**This is a development preview without a production readiness verdict.** Use it in an isolated lab with made-up devices until you have tested it with your own servers. A new database has no devices and no right to change anything.

## What it does

| Task | Read |
| --- | --- |
| See where the plan, DNS, DHCP and real leases disagree | [Repair a discrepancy](#repair-a-discrepancy), [Find related records](#find-related-records) |
| Learn why a client gets a certain answer, or a device its address and options | [Explain a name or a device](#explain-a-name-or-a-device) |
| Connect, check and retire a device | [Request and review](#request-and-review), [Several at once](#request-several-devices), [IPv6](#manage-ipv6-devices), [Retire and reuse](#retire-and-reuse) |
| Change records, resolver rules and signing keys | [DNS records](#change-dns-records), [Blocked names](#block-or-allow-names-of-others), [Forwarding](#choose-which-servers-the-resolver-asks), [DNSSEC](#sign-a-zone-and-replace-its-key), [Registered domains](#track-domains-and-delegation) |
| Change address pools, lease times and options, also on two servers | [DHCP settings](#change-what-dhcp-gives-to-devices), [A redundant pair](#look-after-a-redundant-pair-of-dhcp-servers) |
| Plan networks, VLANs and new address ranges | [Networks](#plan-networks-and-vlans), [Capacity](#plan-address-space), [Renumbering](#rehearse-a-new-address-range) |
| Work with many sites and people | [Several sites](#run-several-sites), [Remote sites](#manage-remote-sites), [Sign-in](#sign-in-with-your-organization), [Freezes and schedules](#freeze-and-schedule-changes) |
| Connect other systems | [Metrics, notices and tickets](#monitor-zonectl-and-notify-other-systems), [Terraform](terraform/README.md), [Certificates](#validate-certificates-for-trstctl-or-another-acme-tool), [Outside probes](#answers-seen-elsewhere) |
| Set up a new DNS and DHCP server, save it and bring it back | [A new server](#set-up-a-new-dns-and-dhcp-server) |
| Leave, move or recover | [Files for other software](#turn-an-export-into-files-for-other-software), [Another DNS provider](#move-to-another-dns-provider), [Restore](#restore-zonectl-from-a-backup) |

## What it works with

| Product | Reads | Changes | How it was tested |
| --- | --- | --- | --- |
| PowerDNS Authoritative 4.7, Recursor 4.8 | Yes | Yes | Real servers |
| Kea DHCP 2.2, for IPv4 and IPv6, alone or as a pair | Yes | Reservations, pools, lease times and options | Real servers and clients |
| PowerDNS Authoritative 5.1.8, Recursor 5.4.9 and Kea 3.2.1 | IPv4 | A, PTR and reservations | [Isolated arm64 device lifecycle](#try-the-newer-powerdns-and-kea-servers) |
| BIND 9.18 | Yes | Yes | Real servers |
| Amazon Route 53, Azure DNS, Google Cloud DNS | Yes | Yes | Imitations, and LocalStack for Route 53 |
| Cloudflare | Yes | No | Imitation |
| Windows DNS and DHCP | Yes | No | Imitation. The reading script ran in real PowerShell |
| NetBox 4.4 as the address plan | Yes | No | Real server |
| Infoblox, BlueCat, EfficientIP as the address plan | Yes | No | Imitations |
| Jira, ServiceNow | No | Tickets | Imitations |
| Redmine 6.1.7 | No | Tickets | Private lab project on the official image |
| Keycloak 26.8, Prometheus 3.1, OpenTofu 1.12, probectl 0.7.11 | | | Real programs |

An imitation follows the public documentation of a product and cannot confirm it. Test with your own system before you rely on one of these.

## What it saves

`./lab/by-hand` does the same five jobs twice on the same PowerDNS and Kea servers, once with their own tools and once with zonectl, and prints every command. Both ways end with the same records and reservations.

| Job | Own tools: commands | compared by eye | zonectl: commands | compared by eye |
| --- | --- | --- | --- | --- |
| Find what is wrong with a device | 7 | 6 | 1 | 1 |
| Connect a device | 15 | 11 | 7 | 3 |
| Continue after a broken connection | 6 | 5 | 1 | 1 |
| Take a device back without harming a neighbour's record | 13 | 9 | 6 | 3 |
| Take everything out | 4 | 0 | 2 | 0 |

This counts work, not thinking time or mistakes. zonectl wants a second person for these changes and a report from the device, which the tools do not. It also adds a small program and a PostgreSQL database that you have to look after. In the lab the two used about 110 MB of memory.

## Where to start

- **Try it.** [The exercise](lab/EXERCISE.md) starts a small site on your machine, with real servers, a client and a browser that you control. It needs Docker, Go, Node and Python, and touches nothing outside its own containers.
- **Install it.** Run it as a service [on a Linux server](packaging/LINUX.md) or in [Kubernetes](packaging/helm/README.md), also [without internet access](packaging/OFFLINE.md). To look at it first, [start with a blank database](#start-with-a-blank-database). [How the packages are built and tested](packaging/README.md).
- **Start a new site.** [One command](#set-up-a-new-dns-and-dhcp-server) writes everything for a server with PowerDNS, a resolver and Kea, and sets it up.
- **Connect your servers.** Begin with [PowerDNS and Kea](#connect-powerdns-and-kea), [BIND 9](#connect-an-existing-bind-9-server), [cloud DNS](#connect-cloud-dns) or [Windows](#read-a-windows-dns-or-dhcp-server), and only read. [Allow changes](#allow-changes) for one subnet and two zones when the comparison is right.
- **Work on zonectl.** [Build and test](#build-and-test).

## Start with a blank database

Run `./lab/browser offline` after building to rehearse setup without external networking. This creates a fresh PostgreSQL database, runs the commands below, checks the empty console and tries a synthetic CSV. All four observers should report missing data. The two temporary containers are removed on exit.

For manual evaluation use a disposable, isolated Linux environment with a dedicated PostgreSQL 16 cluster and a local Unix socket. Install the Linux binary as `zonectl`. As the database administrator, create an empty database and run the embedded schema once. It creates the login `zonectl_runtime`, unless another zonectl database on this server has it already, and tables with forced row-level security. An existing schema, or a login with more rights, stops the installation.

```sh
createdb zonectl
zonectl schema | psql -X -v ON_ERROR_STOP=1 -d zonectl
```

Use local peer authentication with a matching unprivileged OS account named `zonectl_runtime`. Switch to that account in a private working directory. Copy [the example profile](examples/site.json) to `site.json`. Keep the example's loopback endpoints for an offline evaluation. The profile identifies one scope and references the local read-only adapter socket and PowerDNS key file. It contains no credentials. Run the following commands.

```sh
zonectl init site.json private
export ZONECTL_DB='host=/var/run/postgresql user=zonectl_runtime dbname=zonectl sslmode=disable'
zonectl serve private/server.json
```

Run one management program for each database. The new directory is owner-only. Setup refuses to reuse it and grants no address range or provider write access. Keep each of the four role token files private. The server configuration stores only their digests. From another terminal in the same directory use `export ZONECTL_TOKEN_FILE="$PWD/private/operator.token"` then `zonectl identity` and `zonectl inventory`. Expect an empty plan and a warning against allocation. The embedded console at `http://127.0.0.1:8771/` requires the token contents and a browser in the same isolated network namespace. Do not publish its port.

Run `zonectl ready` from the same namespace. The local GET /v1/ready endpoint takes no token. It returns only `"ready"` when the API can open a scoped transaction with the guarded database role or `"unavailable"` with HTTP 503 on failure. It does not measure provider reachability, DNS answers or lease availability. The command also exits unsuccessfully if the server is unreachable.

For a read-only container filesystem, `zonectl --token-stdin inventory < private/operator.token` reads the role token from the first line. Use `cat private/operator.token plan.csv | zonectl --token-stdin preview -` to stream a CSV after it. Keep tokens out of command arguments, shared terminals and recorded streams. The same input convention works with JSON files and a dash for the input path.

Stop the management process with Ctrl-C. Restart with the same database and configuration. Keep those files to retain access and history. Removing the binary leaves the database, profile, roles and any independent serving engines untouched.

### Upgrade the original preview database

Fresh installations already have subnet isolation. For the original preview schema without `subnet_id`, stop management writers and preserve the previous binary and configuration. Take a full database backup and rehearse the upgrade on a separate restore first. Run `zonectl upgrade-sql` from the new binary, inspect the SQL and apply it once as the bootstrap administrator with `psql -X -v ON_ERROR_STOP=1 -d zonectl`. A missing or conflicting subnet binding stops the transaction. Retain the backup and investigate the original history before proceeding. Never assign an ID by guessing.

A database from an earlier version also needs the current indexes and tables. Run `zonectl update-sql | psql -X -v ON_ERROR_STOP=1 -d zonectl` as the bootstrap administrator. It keeps all data, locks the tables only for a moment and is safe to repeat. Without it, zonectl still works, but views across many sites are slow and remote sites are not available.

The migration adds the Kea subnet ID to row-level security on observations, jobs and claims. Address and device uniqueness still applies across the routing domain. Start the new API and compare the scoped history and work with the pre-upgrade copy. Keep provider writes disabled until inventory and lease state are reconciled. A return to the original schema requires restoring the pre-upgrade database together with its matching binary and configuration. Keep any newer state separately for reconciliation.

Run `./lab/db-test` for migration and refusal cases. On an existing read-only lab running the original schema, `./lab/upgrade` exercises backup, upgrade rehearsal, cutover and history comparison. After an upgrade or on a fresh lab, run `make tenant-test-bin && ./lab/tenants` before any managed device request. The lab-only test uses the Go HTTP handler and a shared pool limited to one database connection. It sends two tenants' identical device requests to separate scopes, checks each export and verifies that a change of subnet, site, view or routing domain cannot reveal earlier work.

## Set up a new DNS and DHCP server

If a site has no DNS and DHCP servers yet, or if you want to replace them, zonectl writes the complete configuration of a new one. It needs one computer or virtual machine with Debian 12. PowerDNS Authoritative keeps the names, PowerDNS Recursor answers the clients and checks signatures, Kea gives out IPv4 and IPv6 addresses, and zonectl manages all of them. They are the packages of Debian, which has them maintained with security updates. zonectl does not contain or distribute them.

1. Describe the server and its network in one file, like [stack.json](examples/stack.json):

| Field | Value |
| --- | --- |
| `Tenant`, `Site` | Names of your choice for the owner and the place, with small letters, digits and hyphens |
| `Interface`, `Address` | The network card that faces the clients, and the fixed address of this server |
| `Prefix`, `Router` | The network, and its router |
| `Zone` | The zone for the names of this site, with a dot at the end. The reverse zone follows from `Prefix`, unless you name it in `Reverse` |
| `Public` | `true` if the parent zone on the internet points to this server. Otherwise the resolver does not ask for a proof of this zone |
| `Pool` | Dynamic addresses, including both `First` and `Last` |
| `Delegated` | Fixed addresses for named devices, including both endpoints. Keep this range disjoint from `Pool` in each address family |
| `LeaseHours` | How long a device keeps an address without asking again, 8 hours if you leave it out |
| `Forwarders` | Resolvers for all other names. Without them, this server asks the servers of the internet itself |
| `Networks` | Further networks whose devices may ask the resolver |
| `IPv6` | Leave it out if you do not use DHCPv6. `Delegation` and `DelegatedBits` give prefixes to routers |

2. Write the files, look through them, and copy the folder to the new server. It holds credentials.

```sh
zonectl stack stack.json office
```

3. Follow `README.txt` in the folder. Use `./server setup` only on a new server for a network with no outstanding leases or assignments. Stopping the old DHCP server does not end its leases. For a migration, keep the new server isolated until all leases, delegated prefixes and static assignments are accounted for. For a replacement from backup use the restore procedure below.

The same script saves the names, signing keys, leases, settings and history in one file. Keep an off-machine copy. Before restoring, isolate the replacement and prevent the old server from answering again. A backup alone cannot account for newer leases. Follow `README.txt` to compare the stopped server’s DHCP state or wait out all outstanding leases using a verified maximum lifetime. The package includes the recovery script and guide under `/usr/share/zonectl/stack/`.

The site can change devices from the start, because these servers belong to zonectl alone. Every change still needs a second person. DNS and DHCP go on without zonectl. There is no standby: while this server is away, names have no answer, and devices keep their address until their lease ends.

Run `make deb`, then `./lab/stack` to set up a blank machine with systemd, connect real clients, kill and restart every service and restore from a final backup on a replacement machine. The lab checks that an older copy will not restore against the stopped server’s lease digest.

Run `./lab/stack loss` separately to lose the server after a client acquires a lease missing from the online backup. This rehearsal waits out the full 900-second test lease before restoring and checking the client again. Both tests use isolated disposable guests on one computer.

**Test status:** the lab uses the programs and units of the Debian 12 packages on a machine with the base system of Debian 13, without AppArmor. The installation with `apt-get`, an update to another version of a service, and computers with another processor than arm64 were not tried.

## Connect PowerDNS and Kea

zonectl controls PowerDNS through its API and Kea through its control socket. Both work on the machine where the server runs, so zonectl runs there too, either as a whole or as [a worker](#manage-remote-sites). If PowerDNS and Kea are on two machines, run zonectl beside PowerDNS and [reach Kea over HTTPS](#reach-a-dhcp-server-on-another-machine).

1. **PowerDNS:** turn on its API for the machine itself, for example in `/etc/powerdns/pdns.d/api.conf`, and restart it. Write the same key, and nothing else, into the file that you name in `KeyFile`.

```
api=yes
api-key=A-LONG-RANDOM-TEXT
webserver=yes
webserver-address=127.0.0.1
webserver-port=8081
```

2. **Kea:** `kea-dhcp4.conf` needs a control socket and the hook that lists leases. The folder of the hook differs between systems. Restart Kea.

```
"control-socket": {"socket-type": "unix", "socket-name": "/run/kea/kea4-ctrl-socket"},
"hooks-libraries": [{"library": "/usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_lease_cmds.so"}],
```

3. **Access to that socket:** Kea 2.2 keeps the socket for its own account. To share it with Kea's group, run `systemctl edit kea-dhcp4-server`, add the first two lines below, and restart Kea. Then run `systemctl edit zonectl`, or `zonectl-worker`, and add the other two. Whoever is in this group can change everything in Kea.

```
[Service]
UMask=0007
```

```
[Service]
SupplementaryGroups=_kea
```

4. **The profile:** start from [site.json](examples/site.json).

| Field | Value |
| --- | --- |
| `Prefix`, `SubnetID` | The subnet and its `id` in Kea |
| `Zone`, `Reverse` | Both zones, with a dot at the end |
| `API`, `KeyFile` | `127.0.0.1:8081` and the file with the key |
| `Socket` | The path of the control socket, or the [https address](#reach-a-dhcp-server-on-another-machine) of Kea on another machine |
| `Authority` | The address and port at which PowerDNS answers |
| `Resolver` | The address and port of the resolver that your clients use |
| `Tenant`, `Site`, `Domain`, `View` | Names of your choice for the owner, the place, the routing domain and the DNS view. They identify the history, so keep them |

5. **Create and check the site** with `zonectl init` and `zonectl check`. The check asks every server once and names what is missing, such as the hook, a zone or the right to use the socket. It changes nothing.

Neither PowerDNS nor Kea has a key or socket that can only read. zonectl sends no command that changes anything until you allow changes. If the servers themselves have to enforce that, put a filter in front, as [the lab](lab/guard.py) does.

### Allow changes

Compare the plan with the live servers first, until you understand every difference. Then add this to the site's `server.json`, beside `Provider`, and restart zonectl:

```json
"Delegated": {"First": "192.0.2.50", "Last": "192.0.2.59"},
"HoldSeconds": 3600,
"Execution": {
  "Scope": {
    "Tenant": "example", "Site": "bench", "Domain": "default", "View": "internal",
    "Prefix": "192.0.2.0/24", "Zone": "lab.test.", "Reverse": "2.0.192.in-addr.arpa.", "SubnetID": 7
  },
  "Exclusive": true,
  "API": "127.0.0.1:8081",
  "Socket": "/run/kea/kea4-ctrl-socket",
  "Lock": "/var/lib/zonectl/kea4.lock"
}
```

- `Delegated` is the range from which new devices get their address. Keep it outside every pool, and give nothing in it away by hand.
- `HoldSeconds` is how long an address rests after a device has gone and its lease and all cached answers have ended.
- `Scope` repeats that of the site. A grant copied from another site is refused.
- `Exclusive` states that no other program writes to these zones and this Kea server while the grant exists. zonectl cannot check that.
- `Lock` is a file that zonectl creates. All sites on one Kea server name the same file. Keep it where a restart does not delete it.

Kea must be able to save its own file. [See what a write does to it](#what-a-write-does-to-the-kea-configuration-file) before the first change. For BIND 9 and cloud DNS the grant [differs](#grant-updates) in two fields.

## Replay a discrepancy

After a successful `./lab/run`, use `./lab/client discrepancy` and then `./lab/browser leased`. The first runs ISC dhclient on the disposable client's ddi0 interface and observes BOUND and RENEW. The second uses a clean Chromium profile inside the server namespace to compare the Facilities plan, live lease and DNS answers. Use `./lab/observer` to stop and restore the local recursor, then `make clean-lab`. Run the import digest check before starting the client, since legitimate renewals change the lease store.

The internal Docker bridge uses isolated gateway mode and 198.18.214.0/24. The standard fixture admits only two labelled containers. The routed and redundant fixtures below add a third labelled guest. A point-to-point GRETAP link carries 192.0.2.0/24 Ethernet frames between their private namespaces. NET_ADMIN is scoped to these containers, with no host network, published ports or default routes. No host resolver files are mounted. The client hook configures only ddi0. Stop if the isolation assertions fail. PowerDNS Authoritative listens on 5300, the recursor on 53 and Kea on ddi0. A lab-only read filter logs request verbs and scoped zone paths. The lab is disposable, includes generated tokens and uses a development database. It is not an installation for shared use.

### Repair a discrepancy

**Proposed repairs** lists, for each device that disagrees with the plan, every value to change. There are up to two sides: keep the plan, or keep the address the device uses. Decide with the owner which one is right. Then make all changes of that side at the services and compare again. zonectl does not make these changes, and it proposes nothing while an observation is missing or expired. A side that another device, a declined address or a provider feature rules out says so. `zonectl preview PLAN.csv` returns the same list as `Repairs`. It holds about 100 entries, so repair those first and compare again.

## Find related records

Use **Search saved inventory** to look up a hostname, complete IP, prefix, owner, MAC, change ID or tag. Press Enter. **Direct** rows match the query. **Related** rows share an exact name, address or device identifier with a direct row. A previous owner of a reused address can appear here. Review the state and timestamps before drawing conclusions. Select a change link to open the proposal and its evidence. Use **Disconnect** to clear the local session.

The CLI supports `zonectl search 192.0.2.48/30`, `zonectl search Facilities` and `zonectl search '#lobby'`. Use GET /v1/search with one URL-encoded q parameter, for example `/v1/search?q=%23lobby`. Searches include saved IPv4 plan, reservation, lease, DNS, finding and change data in the current scope. They never contact providers. Check source coverage and expiry. Missing matches cannot establish availability. Use the separate IPv6 inventory for delegated prefixes.

To add tags, append a fifth column called `tags` to the CSV. Use up to 32 space-separated labels per row with letters, digits and internal hyphens. Labels are stored in lowercase, deduplicated and sorted. Tags belong to the plan. Preview leaves the saved search unchanged. **Save observations** replaces the saved plan and records the comparison. The browser's CSV filter applies only to the displayed plan, including a preview.

Run `./lab/search` after `./lab/browser journey` to check direct and related results, preview isolation, keyboard navigation and disconnect. Follow with `./lab/export`, `./lab/proof`, `./lab/run clean` and `./lab/restore` to compare the tagged plan after a clean reconstruction.

## Explain a name or a device

"It does not work" can have many reasons in DNS. **Explain a name or a device** in the console, or `zonectl explain`, tells what a client gets now and which part decides:

```sh
zonectl explain www.example.com
zonectl explain mail.example.com MX 10.20.0.7
```

It looks at the view, who may ask the resolver, the [response policy](#block-or-allow-names-of-others), the site's own zone with its aliases, wildcards and delegations, forwarding, signatures, and what the resolver still remembers. If the resolver and the authoritative server differ, it says when an older answer in the cache ends. Everyone at the site may use it. It changes nothing.

Access and forwarding need the API of a PowerDNS Recursor. Without it, the explanation leaves them out.

**An older answer in the cache** ends by itself. An operator does not have to wait for it: **Clear … from the cache of the resolver**, or `zonectl forget www.example.com`, lets the resolver ask again. This needs the same API and a write grant. Devices keep what they have already been told until its lifetime ends.

For a device, give its MAC address, or its DUID on an IPv6 site. An address or a name also works together with the type `DHCP`:

```sh
zonectl explain 02:00:00:00:00:07
zonectl explain 10.20.0.50 DHCP
```

zonectl then says which address the device has or will get, until when, and whether a reservation or a pool is the reason. It names the source of the lease times and of every option: the reservation, the pool, the subnet, the shared network, a client class or the general settings. If a change here set one of them, it says who asked for it and why. A class can replace only general settings, and zonectl does not know to which classes a device belongs, so it shows both values.

## Run several sites

One zonectl process can serve up to 64 sites. A site is one IPv4 subnet with its forward zone, reverse zone and view. Create each site with `zonectl init` in its own directory, then pass every configuration to one command.

```sh
zonectl serve bench/server.json annex/server.json
```

A token works on every site that lists its digest, and it can have a different role on each. To let one person use several sites, copy their entry from `Users` in one `server.json` to the others with the same `ID`. In the console, choose the **Site** at the top. For the CLI, find the ID with `zonectl sites` and set it.

```sh
zonectl sites
export ZONECTL_SITE=0123456789ab
```

API clients send the same ID in the `Zonectl-Site` header. A token never sees sites that do not list it. The server refuses to start if one token would serve two tenants or two people, or if two sites could change the same addresses.

When a token serves several sites, the console opens with **All sites**. It lists each site with the age of its saved data, its findings and the changes that are waiting, with the role that has to act. Devices appear 30 days before their retirement date. **Search all sites** looks through the saved data of every site. Use `zonectl overview` and `zonectl find TERM` from the command line. These views never contact a provider, so check the age of the data. A site that cannot be read is named, not left out. A search without a match does not show that an address is free.

Each site handles three requests at a time and queues the rest, so a slow provider at one site does not hold up the others. The database pool grows with the number of sites, up to 80% of the connections that PostgreSQL allows. zonectl logs a warning if that is too few to keep all sites independent. With more than 20 sites, raise `max_connections` above its default of 100. To set your own limit, add `pool_max_conns` to `ZONECTL_DB`.

### Prefixes and reverse zones

The subnet can be any IPv4 prefix from /16 to /30. Its reverse zone must contain the reverse name of every address, so a /22 inside 198.18.0.0/16 can use `18.198.in-addr.arpa.` but not `32.18.198.in-addr.arpa.`. zonectl does not offer an address whose reverse name is delegated to another zone, and it does not publish names under a delegation or wildcard.

### Share a Kea server

Kea can hold other subnets besides the one this site manages. zonectl finds its subnet by ID and prefix, shows the options it inherits from the global settings and leaves other subnets as they are. It stops if another subnet repeats the ID or overlaps the prefix, or if Kea has global reservations.

The subnet may be inside a Kea shared network. Its options then come from the subnet, the shared network and the global settings, in that order. Relays come from the shared network if the subnet has none. zonectl refuses a device that already has a reservation in another subnet of the same shared network, because Kea could then give it either address. Leases in those other subnets are not read.

Kea replaces its whole configuration on every write and has no version check. All sites that write to one Kea server must therefore use the same `Lock` file, and no other tool may write to that server while zonectl has a grant. If the configuration changes between zonectl's read and its write, zonectl normally stops, but a very small window remains.

Reservations by client ID, circuit ID or another identifier keep their addresses, and zonectl leaves them as they are. It only adds reservations by MAC address, or by DUID for DHCPv6. A subnet without a dynamic pool works too. zonectl refuses changes if Kea can hold reservations or settings where `config-get` does not show them: a hosts database, a configuration database or a RADIUS server. It could otherwise give away an address that is already reserved.

A device can be online on a pool address when you request a fixed one. It moves when it next renews, and only then can it be verified. Run `./lab/online` after a fresh `./lab/run managed` to see this with a real client.

The clocks of the client, Kea and zonectl may differ by up to 30 seconds. A larger difference stops the verification with a message about the clocks.

If Kea grants leases without an end, a retired device keeps its lease until somebody deletes it at Kea with `lease4-del` or `lease6-del`. The release check says so.

### What a write does to the Kea configuration file

With a grant, zonectl adds and removes reservations in the running configuration and then lets Kea save it with `config-write`. Kea [does not keep comments and writes included files into one file](https://kea.readthedocs.io/en/kea-2.6.3/arm/config.html). Keep a copy of the original file, move comments into `user-context`, and do not let another tool such as Ansible own the same file. If you need that, leave out the grant and use zonectl to compare only. zonectl refuses to write if Kea shows a password as asterisks, because the real one would be lost.

**Kea must be allowed to write its own file.** Debian and Ubuntu give `/etc/kea/kea-dhcp4.conf` to root, while Kea runs as `_kea`. Then `config-write` fails, and a new reservation would be gone after a restart of Kea. zonectl shows Kea's reason and leaves the change unfinished. Give the file to Kea with `chown _kea:_kea /etc/kea/kea-dhcp4.conf`. On Debian and Ubuntu, AppArmor also has to allow it: add the line `/etc/kea/kea-dhcp4.conf w,` to the profile `/etc/apparmor.d/usr.sbin.kea-dhcp4` and load it with `apparmor_parser -r /etc/apparmor.d/usr.sbin.kea-dhcp4`. Then repeat the step. Try it once before the first real change: send `{"command": "config-write"}` to the control socket and expect `"result": 0`. Keep a copy of the file first.

### What invalidates an approval

Approval covers the address, name, device, delegated range, [DHCP settings](#change-what-dhcp-gives-to-devices) of the subnet and the zone's own SOA and NS records without the serial number. Before each step, zonectl also checks for conflicts in the plan, leases, reservations and DNS. Changes to unrelated devices or records do not stop an approved change. Changes that were proposed with an earlier version keep the stricter rules they were approved with.

Run `./lab/estate` after a fresh `./lab/run managed`. It serves three sites on one process, makes two changes at once on a shared Kea server and leases the address 198.18.32.255 in a /22 to a real client. Run `./lab/run clean` afterward.

## Use NetBox as the address plan

If your team keeps addresses in NetBox, let NetBox own this site's plan. zonectl reads one IPv4 prefix from one NetBox VRF, compares it with DNS and DHCP, and never writes to NetBox. Add this object to the site profile before `zonectl init`, or see [the NetBox example profile](examples/site-netbox.json).

```json
"NetBox": {"URL": "https://netbox.example", "TokenFile": "/run/zonectl/netbox.token", "CAFile": "/run/zonectl/netbox-ca.pem"}
```

- `URL` must use https. Plain http is accepted only for a literal loopback address. Redirects are refused and proxies are not used.
- `TokenFile` holds one NetBox API token. Use a token without write access. Its user needs permission to view prefixes, IP ranges, IP addresses, VRFs, interfaces, devices and tenants, and virtual machine interfaces if you use them. NetBox leaves out objects that the token cannot view, and zonectl cannot detect that.
- `CAFile` is optional. Without it, the system certificate authorities apply.
- `VRF` is the numeric VRF ID. Leave it out for the global table. The prefix must have exactly one record in that table.
- `OwnerField` names a text custom field to use as the owner. Without it, the owner is the tenant of the IP address.
- `Keep` lists fields whose values zonectl saves and exports with the plan, for example `["description", "comments", "cf_room"]`. `cf_room` is the custom field `room`. Without it, the values stay in NetBox and only the field names are saved. Everyone who can read this site can read kept values, so leave out fields with private notes.

One NetBox address becomes one device when it is active, has no role, has a DNS name in this zone, has an owner and is assigned to an interface with a primary MAC address. Everything else is **held**. This includes incomplete, reserved, deprecated and duplicate addresses, shared roles such as VIPs, IP ranges and child prefixes. A held address is never offered to a new device, and a held name or MAC cannot be requested. A NetBox range or child prefix that exactly matches this site's reservation range does not hold it.

Open **External address plan**, select **Read the plan** and check the differences, held addresses and fields left in NetBox. Then select **Save this plan**. From the command line, use the following steps.

```sh
zonectl plan > read.json
jq '{Revision: .Plan.Revision}' read.json > revision.json
zonectl plan revision.json
```

Saving reads NetBox again and stops if anything changed after your review. While NetBox owns the plan, you can preview a CSV but cannot save one.

The site's prefix can hold up to 10,000 addresses, and the routing table up to 20,000 ranges. The whole read has to end within 30 seconds. zonectl asks for four pages at a time. On a very busy laptop, NetBox 4.4.5 with 15,000 ranges needed 9 to 12 seconds for 2,000 devices, 14 to 36 for 5,000 and 26 to 35 for 10,000. A read that takes too long or finds too much is refused as a whole, and never shortened.

Requests, approvals and the first write of a change each read NetBox again. If NetBox is unreachable or differs from the saved plan, zonectl stops before changing anything. Read and save the plan again to continue. A pending change stays valid unless the edit takes its address, name or device. A change that has already started can finish without NetBox. After verification the new device appears as **claim missing** until someone records it in NetBox.

Export works without NetBox. It contains the last saved read, the NetBox record IDs and every held record. It has the values of the fields in `Keep`. Other values stay in NetBox.

Run `./lab/netbox` after a fresh `./lab/run managed`. It starts NetBox 4.4.5 with its own PostgreSQL and Valkey on loopback inside the service guest and completes one device change with a real DHCP client. The three images must already be present locally. Run `./lab/run clean` afterward.

## Use Infoblox, BlueCat or EfficientIP as the address plan

These imports follow the same rules as NetBox. The product owns the plan, zonectl only reads it, and every address it cannot import as one complete device is held. Put this object in the site profile instead of `NetBox`.

```json
"External": {"Product": "infoblox", "URL": "https://gm.example/wapi/v2.12", "Space": "default", "OwnerField": "Owner", "CredentialFile": "/run/zonectl/ddi.json"}
```

- `Product` is `infoblox`, `bluecat` or `efficientip`.
- `Space` is the network view, the configuration or the IP space.
- `OwnerField` is the extensible attribute, user-defined field or class parameter that holds the owner.
- `CredentialFile` holds `{"Username": "...", "Password": "..."}` for a read-only account. zonectl sends only GET requests, plus one POST to sign in to BlueCat.

zonectl reads the network twice and stops if the two reads differ. It holds any state it does not recognize, and it reads up to 2,000 records of each kind.

Run `./lab/ddi infoblox`, `bluecat` or `efficientip` after a fresh `./lab/run managed` to rehearse a device change and the exit from the product with an imitation.

**Test status:** these three imports were tested only against imitations of the APIs. Some BlueCat and EfficientIP field names are not in public documentation and are unconfirmed. Compare the result with the product before you rely on it.

## Connect an existing BIND 9 server

A BIND 9 site reads the forward and reverse zones of one view and compares them with the Kea subnet and the address plan. It starts read-only. You can later grant zonectl updates to the same two zones.

### Read the zones

Use [the BIND example profile](examples/site-bind9.json) with `zonectl init`. It has a `BIND` object in place of `API` and `KeyFile`.

- `Transfer` is the server's literal address and port.
- `KeyFile` is a private key file written by `tsig-keygen`. The key selects the view. Use `hmac-sha256`, `hmac-sha384` or `hmac-sha512`.
- `Authority` is the same server. `Resolver` is the resolver your clients use.

On the BIND server, list the key in the view's `match-clients` and allow it to transfer both zones. zonectl reads each zone with a full transfer (AXFR). Every message needs a valid signature, and the zone must begin and end with the same SOA serial. Authority lookups use the same key, so they come from the same view. Resolver lookups are unsigned, like those of a normal client. If the key is missing or rejected, or the server is unreachable, the source is unavailable. zonectl never treats that as an empty zone.

Search, capacity planning and export work on a read-only site. Device requests are refused before an address is claimed. Records of other types stay at the provider and appear as findings. Export lists what it leaves out, including named.conf, other views, ACLs, keys and zone options.

### Grant updates

zonectl changes BIND with signed dynamic updates ([RFC 2136](https://www.rfc-editor.org/rfc/rfc2136)). Create a second key for this and limit it to the two record types that zonectl manages.

```
zone "lab.test" {
  update-policy { grant zonectl-update zonesub A; };
};
zone "2.0.192.in-addr.arpa" {
  update-policy { grant zonectl-update zonesub PTR; };
};
```

BIND rewrites the zone file of a dynamic zone. If you edit that file by hand, use `rndc freeze` and `rndc thaw`. The zone directory must be writable by BIND. The update key must also select the same view. Before each update, zonectl compares the SOA record that both keys see and stops if they differ. Keep the clocks of both machines right, because BIND rejects a signature that is more than five minutes off.

In the server configuration, set the `Execution` grant as you would for PowerDNS, with two differences. `API` is the literal address and port that receives updates. `UpdateKeyFile` is the second key. The server refuses to start if the grant is incomplete, covers another scope or reuses the transfer key.

Each update carries its own conditions, and BIND applies all of it or none of it. To publish, the name must have no records at all. To withdraw, the whole record set must still match the approved one. Then only the approved value is removed. If another writer changes the name first, BIND refuses the update and keeps their record. If a reply is lost, zonectl reads the zone again before it continues.

A higher SOA serial does not stop a change in progress. Zones that contain DNSKEY records are read-only for now.

### Rehearse it

Run `./lab/bind` after a fresh `./lab/run` for the read-only checks. They cover two views, a forged key, an outage and recovery.

For the full lifecycle, start from a clean site and make BIND its only authority.

```sh
./lab/run managed
./lab/bind-managed start
./lab/execute interrupt
./lab/client printer
./lab/attest
./lab/bind-managed restart
./lab/retire interrupt
./lab/reuse
```

On another clean site, `./lab/bind-managed race` adds a rival record between zonectl's read and its update. `./lab/browser journey` also works after `./lab/bind-managed start`. Finish each run with `./lab/run clean`. Build their image first with `docker build --pull=false -t zonectl-lab:bind-9.18 - < lab/Dockerfile.bind`. To use another BIND, name its image in `ZONECTL_BIND_IMAGE`. ISC's 9.20 image was tested as well. It is built for amd64 only. BIND shares the service guest's network namespace and listens only on the overlay address.

## Read a Windows DNS or DHCP server

zonectl can read the DNS Server and DHCP Server roles of a Windows server, compare them with the address plan and DNS answers, search them and export them. It never changes them. Device requests on such a site are refused.

**Test status:** this reader has never run on a real Windows server. The script follows Microsoft's published class documentation and was tested in PowerShell 7.4 on Linux with imitated DNS and DHCP commands. Windows PowerShell 5.1, which zonectl starts on the server, was not tested. Try it on a test server and compare the result with the DNS and DHCP consoles before you rely on it.

It needs Windows Server 2019 or later with [the built-in OpenSSH server](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse).

1. Run `zonectl windows-script > zonectl-read.ps1`, read the script, and copy it to `C:\Program Files\zonectl\zonectl-read.ps1` on the server. Only administrators may be able to change it there.
2. Create an ordinary account for zonectl. Add it to the local group `DHCP Users`, and give it read permission on the DNS server. Do not make it an administrator.
3. Create a key pair without a passphrase, for example with `ssh-keygen -t ed25519 -N "" -f windows.key`. Put the public key into `.ssh\authorized_keys` of that account. Protect the private key on the zonectl host like any other credential.
4. Read the server's public host key on the server itself, from `C:\ProgramData\ssh\ssh_host_ed25519_key.pub`. It is the value of `HostKey`. zonectl refuses any other server.
5. Start from [the example profile](examples/site-windows.json). `DNS` and `DHCP` choose the roles. If only one is on, configure the other source as usual, such as `Socket` for Kea or `BIND`.

zonectl runs that one script with the names of the two zones and the scope, and nothing else. The account could still run other commands, so give it no rights beyond the ones above. `ForceCommand` in `sshd_config` alone does not work here. It would start the script without the zone names and the scope, and zonectl would report an incomplete answer.

What to expect:

- **Dynamic DNS** in the scope, an inactive scope, allow and deny lists, policies and failover are shown as findings. Of a failover pair, only the server you name is read.
- **Query policies, extra zone scopes and WINS** can change answers for some clients. They are listed, and only the default zone scope is read.
- **Record types** other than A, AAAA, PTR, CNAME, NS, MX, SRV, SOA and one-line TXT are listed without their values, and `zonectl unpack` leaves them out. Export those zones with the DNS console.
- A reservation in use has no end time at Windows. zonectl says so instead of inventing one.
- **Large zones:** the script has 20 seconds for both zones and the scope. In the test, 50,000 records took 15 seconds without the time that a real server needs to look them up. If it takes longer, zonectl says so and shows the site as unreadable.

To leave Windows DNS, describe the new provider under [Move](#move-to-another-dns-provider). zonectl can compare and copy the zones. DHCP stays where it is. Run `./lab/windows-server` after a fresh `./lab/run managed` to rehearse the reader with the imitation.

## Connect cloud DNS

A cloud DNS site reads one forward and one reverse zone from Route 53, Azure DNS, Google Cloud DNS or Cloudflare and compares them with the Kea subnet. Put a `Cloud` object in the site profile and leave out `API` and `KeyFile`. `Authority` is still the literal address of a name server that answers for the zones.

```json
"Cloud": {"Provider": "route53", "Forward": "ZFORWARDID", "Reverse": "ZREVERSEID", "Private": true, "CredentialFile": "/run/zonectl/dns-read.json"}
```

| Provider | `Account` | `Forward` and `Reverse` | Credential file | Writes |
| --- | --- | --- | --- | --- |
| `route53` | Not used | Hosted zone IDs | `AccessKeyID`, `SecretAccessKey`, optional `SessionToken` | With a grant |
| `azure` | `SUBSCRIPTION/RESOURCE_GROUP` | Zone names | `TenantID`, `ClientID`, `ClientSecret` | With a grant |
| `google` | Project ID | Managed zone names | Service account key file | With a grant |
| `cloudflare` | Not used | Zone IDs | `Token` | Never |

Set `Private` for a private zone. zonectl stops if the zone name or visibility does not match. It reads every page and stops if the zone changes meanwhile. It repeats a read that the provider throttled, but never a write.

To allow changes, set the `Execution` grant with an empty `API` and an `UpdateKeyFile` that holds a second credential. Give the first credential read access only. Each write carries a condition that the provider checks: the record set must not exist, or it must still match the approved values. If another writer was faster, the provider refuses the write and keeps their record.

Cloudflare stays read-only because its API has no such condition. Aliases, routing policies, health checks and proxied records appear as findings, and zonectl never changes them.

**Test status:** no live cloud account was used. The adapters were tested against imitations of the four APIs, and Route 53 also against LocalStack 3.8. LocalStack let a create replace an existing record set, which AWS is documented to refuse. Before you grant writes on a real account, try to create a record that already exists in a test zone and check that the provider refuses it.

Run `./lab/localstack` for the Route 53 check. For the full lifecycle, run `./lab/cloud start route53` after a fresh `./lab/run managed`, then the lifecycle scripts from the BIND section. The imitated API stores its records in the lab's PowerDNS, so the DNS servers and the client are real.

## Monitor zonectl and notify other systems

### Metrics

`GET /v1/metrics` returns Prometheus text for every site the token can use. Add a user with the role `monitor` for your scraper. That token can read metrics and nothing else. The API listens on loopback only, so run the scraper on the same host.

Metrics hold counts and times: age and completeness of saved data, devices, held records, findings, changes in each state, changes waiting for each role, freezes, and use of the dynamic pools. Labels name the tenant, site and view. No device name, address or owner appears. The values come from saved data, so they are as old as `zonectl_saved_timestamp_seconds`.

Start from [the Prometheus configuration](examples/prometheus.yml) and [its alert rules](examples/prometheus-alerts.yml). The rules cover a stopped zonectl, urgent and lasting problems, a site that is no longer checked, a lost worker, a change that stopped partway, a domain near its end and a pool that is nearly full. Turn on `Watch` for each site, or most of them have nothing to report. Run `./lab/prometheus` after a fresh `./lab/run managed` to see a real Prometheus raise and clear them.

### Logs

`zonectl serve` writes one JSON line to standard error for each API request, with the method, path, status, duration, site and user ID. It never logs a token, search term, request body, name or address. Successful readiness checks are not logged.

### Watch a site

Without this, zonectl looks at a site only when a person asks. Add a watch to the server configuration of the site. For a remote site, add it to the configuration of the worker.

```json
"Watch": {"EveryMinutes": 15, "ReportAt": "06:30"}
```

The watch reads the zones, the subnet and the leases, compares them with the saved plan and with every published change, and writes nothing to them. Your saved observations stay as they are. If a source does not answer, it asks again after ten seconds before it reports. It stores an alert once when a problem starts, when it changes and when it ends.

| Alert ID | Level | Meaning |
| --- | --- | --- |
| `source/...` | urgent | A DNS or DHCP source, the Kea peer or the secondary name server does not answer or disagrees |
| `device/CHANGE_ID` | warning | Somebody altered the reservation or a record of a published change outside zonectl |
| `due/CHANGE_ID` | notice, then warning | The retirement date is at most 30 days away, or past |
| `plan/...` | notice | The address plan and the live services disagree about a device |

Open problems appear in the overview of the console and in `zonectl overview`, and as `zonectl_alerts` in the metrics. With `ReportAt`, zonectl stores one report a day at that time in UTC, with counts of managed devices, waiting work, open alerts and devices near their retirement date. Webhooks receive alerts with their level, and reports with their counts. Neither contains a name, address or owner. If the daily report does not arrive, check zonectl itself. `zonectl_watch_timestamp_seconds` shows the last check of the running process.

### Webhooks

Add receivers to a site's server configuration.

```json
"Webhooks": [{"Name": "notices-01", "URL": "https://hooks.example/zonectl", "SecretFile": "/run/zonectl/hook-secret"}]
```

zonectl sends a small JSON notice when a change of devices, records, signing keys or the network plan is proposed, approved, published, verified, retired, stopped by a conflict or left uncertain, when a freeze or schedule changes, when a problem with a registered domain or an alert of the site watch opens or is fixed, for each daily report, and when an emergency token is used. The notice has the site or the network plan, event number, kind, user ID, change or alert ID, state, level, counts and time, as far as they apply. A receiver that needs names or addresses reads the change with its own token.

- Check `Zonectl-Signature: t=TIME,v1=HEX`. The value is the HMAC-SHA256 of `TIME.BODY` with the secret. Refuse old times.
- Answer with any 2xx status. zonectl tries again after other answers, with pauses of up to five minutes. A slow or failing receiver never delays a change.
- Notices arrive in order. After a crash one may arrive twice, so use `Idempotency-Key` to ignore repeats.
- A new receiver starts with the next event. It does not get older history.

Run `./lab/integrations` after a fresh `./lab/run managed` to rehearse a receiver outage and a management restart.

### Tickets

zonectl can open one ticket for each change in Jira, ServiceNow or Redmine, and keep it up to date. Add the system to the site configuration:

```json
"Tickets": {"Name": "tickets-01", "Kind": "jira", "URL": "https://jira.example", "Project": "NET", "Type": "Task", "Done": "31", "CredentialFile": "/run/zonectl/tickets.json"}
```

| Setting | Jira | ServiceNow | Redmine |
| --- | --- | --- | --- |
| `Kind` | `jira` for your own server, `jira-cloud` for the hosted one | `servicenow` | `redmine` |
| `Project` | Project key | Leave it out | Project identifier |
| `Type` | Issue type, or `Task` | Table, or `change_request` | Tracker number |
| `Done` | Number of the transition that closes a ticket | Value of `state` | Status number |

`CredentialFile` holds `{"User": "...", "Token": "..."}`. Leave out the user for a personal access token. Give this account the right to create tickets, write notes and close tickets in that project, and nothing else. If it may not write notes, all steps wait, and the log says so. `Fields` adds fixed values that your system demands of a new ticket, such as `{"assignment_group": "Network"}`. `DoneFields` does the same for closing one, such as `{"close_code": "successful", "close_notes": "Done by zonectl"}` in ServiceNow or `{"resolution": {"name": "Done"}}` in Jira.

- A ticket opens when someone asks for a change of a device, DNS records, signing keys or the network plan, for a move to another DNS provider, or to retire a device. Approval, publishing, checks and problems follow as notes.
- zonectl closes the ticket when the change has ended. That can also mean that another change replaced it, or that a temporary change reached its approved end. Without `Done`, people close it. After a move to another provider they always do, because zonectl does not see the last step. The next move closes a ticket that is still open.
- Tickets hold names, addresses, owners and reasons, unlike webhooks. Connect only a system in which people may see them.
- The ticket never decides anything. Approvals stay in zonectl.
- If the ticket system is down, changes go on and the notes follow later, in order. After a lost answer a note can appear twice. Before opening another ticket, zonectl searches for its own mark. A delay before the first ticket appears in a search can still leave duplicates.
- If the ticket system refuses the words of a change, the ticket shows only the ID of the change. If it refuses every new ticket, for example because a field is missing, all of them wait until you correct the configuration. The log shows what the ticket system said.
- If someone closes, locks or deletes a ticket by hand, zonectl writes a warning to its log and goes on with the others.
- In Jira, new tickets of this type must allow labels, because zonectl marks its tickets with them.

The console shows a link to the ticket beside each change, and `zonectl tickets` lists the newest 1000 of the site and of its network plan. The Jira and ServiceNow tests use imitations. Try your own setup in a test project first.

To repeat the Redmine 6.1.7 test, download the pinned official image and start a fresh managed lab. The disposable Redmine instance shares only the isolated service guest's network. It has a private project and its own generated credentials. This exercises a lost response, ordered notes, closure, a paused server and deletion of a synthetic ticket. It does not connect to an existing project.

```sh
docker pull redmine@sha256:be6104b56033fb5b1cabcaf9a4ccf8ee4bd55acb0d8af050abd9edd5667fddea
make lab-bin
ZONECTL_LAB=current ./lab/run managed
./lab/redmine
./lab/run clean
```

Build the [arm64 lab image](#try-the-newer-powerdns-and-kea-servers) before this test.

## Validate certificates for trstctl or another ACME tool

A certificate tool can publish ACME dns-01 values without a person approving each one. An administrator sets the limits in the site's server configuration.

```json
"Challenges": [{"User": "trstctl", "Names": ["web.lab.test."], "Until": "2027-06-30T00:00:00Z"}]
```

The user needs the role `validator`, and the site needs an update grant. That token can only publish and remove values for the named hosts until the end date. It cannot read inventory or change devices. Wildcards in `Names` are refused.

```sh
zonectl challenge order.json      # {"ID": "order-0001", "Host": "web.lab.test", "Value": "43 characters"}
zonectl unchallenge order.json    # {"ID": "order-0001"}
```

The command succeeds only when the authority serves the value. After an uncertain result, send the same request again. Several values can exist at once, and removing one keeps all others, including those from other tools. A freeze stops new values unless the grant has `"DuringFreeze": true`. Removal always works.

On BIND, also allow the update key to change `TXT`. Azure DNS is not supported yet. Values are not removed automatically, so list leftovers with `zonectl challenges`.

## Plan address space

Open **Plan address space**. Enter a block and the prefix length of each unit to count. For example, use 64 to count /64s inside a /48. A used address anywhere in a unit blocks that whole unit. Overlapping inputs count once. Use **Calculate capacity** to see totals, the first gap and both halves of the block. A gap means the inputs did not cover that unit. The preview does not reserve it or grant permission to use it.

Use `zonectl capacity worksheet.json` or POST /v1/capacity with the following example. Supply all six fields. Separate addresses, aligned prefixes or inclusive ranges with commas or new lines.

```json
{"Block":"192.0.2.0/25","Bits":32,"Used":"192.0.2.7,192.0.2.15-192.0.2.30","Excluded":"","Target":"192.0.2.128/25","TargetUsed":"192.0.2.158"}
```

The worksheet reads only these inputs. The two /25s share a /24 parent. Moving .7 to .135 preserves its offset. The second proposed range ends at .158, which is already occupied. Only the occupied source ranges move. Exclusions reduce capacity. Supply all known destination use and exclusions in TargetUsed. The destination must be a disjoint block of the same family and length. Check routing, ownership and actual clients separately before considering any change.

For host counts use 32 or 128. This model reserves IPv4 network and broadcast addresses and the [IPv6 subnet-router anycast address](https://www.rfc-editor.org/rfc/rfc4291#section-2.6.1) on larger networks. It counts both ends of point-to-point [IPv4 /31](https://www.rfc-editor.org/rfc/rfc3021) and [IPv6 /127](https://www.rfc-editor.org/rfc/rfc6164) links, and the one address of a host prefix. Counts are decimal strings, even for the entire IPv6 address space.

An operator can replace Block with `site` or `delegated`. The two live buttons update the block and unit length. Check any remaining worksheet inputs before calculating.

- **Use site subnet** adds the saved IPv4 plan, protected claims, observed leases and reservations, DNS records and the answers for the plan. It holds back dynamic pools and the dedicated reservation range. Save a plan first. Missing observations prevent the estimate.
- **Use delegated pool** adds the observed Kea DHCPv6 prefix leases at the configured length, including retained expired entries. Check peer authority, reservations and downstream routing separately. Other IPv6 addresses in the site are outside this estimate.

Run `./lab/capacity` after `./lab/run routed` and `./lab/dual` for live CLI, API and browser checks. This exercise briefly disconnects the read adapters and verifies that neither estimate treats a missing response as an empty pool.

## Plan networks and VLANs

The network plan lists every network of your organization: its routing domain, VLAN, owner, custom fields, and who may divide it. It states what should be. It does not configure DNS, DHCP servers, switches or routers. If NetBox or another product already owns your networks, leave this off.

One site looks after the plan of a tenant. Add this to its profile and restart:

```json
"Networks": "main"
```

Operators of that site ask for changes anywhere in the plan, approvers decide about them, and both see all of it. The other users of the site see what is handed to them. The plan belongs to the tenant, so you can later move this setting to another site. Older versions of zonectl refuse a profile with this setting.

### The four kinds of entries

| Kind | Meaning |
| --- | --- |
| `domain` | A routing domain, also called a VRF. It has no prefix. The same addresses may exist in another routing domain. |
| `container` | Space that is divided further, such as 10.20.0.0/16. |
| `network` | One network with devices. Nothing is divided inside it. |
| `reserved` | Space that nobody may use. |

A VLAN number belongs to a **VLAN group**, which is the set of switches where it is valid. One VLAN can carry several networks, but never networks of two routing domains.

### Load a spreadsheet

Save your spreadsheet as CSV with the columns you have, in any order. Only `domain` and `prefix` are required. See [the example](examples/networks.csv).

| Column | Use |
| --- | --- |
| `domain`, `prefix`, `kind` | The entry. Without a kind, an entry with others inside it becomes a container. |
| `name`, `owner`, `note` | Text for people. |
| `vlan`, `group` | VLAN number and VLAN group. |
| `team`, `reviewers` | Who may ask for changes inside a container, and who may approve them. |
| `fields` | Your own fields, such as `room=B2 \| cost-center=4711`. A column named `field.room` works too. |
| `action`, `length` | See below. Without an action, a line sets the entry as written. Columns that your sheet does not have stay as they are. |

Separate several people or fields with `|`. An empty cell means no value, and in an `edit` line it keeps the current one. A hyphen clears a value. Two routing domains or VLAN groups cannot differ only in upper and lower case.

```sh
zonectl network check networks.csv
zonectl network ask net-2027-001 "Load our spreadsheet" networks.csv
zonectl networks
```

One sheet has up to 5,000 lines and 900 KB. Load a larger plan in parts, with the containers first.

**Check** shows what would change and stores nothing. **Ask** stores a request. Another person then approves exactly that request, with `zonectl network approve ID REVISION` or in the console under **Network plan**. The approval changes the plan in one step or not at all.

### Change the plan

The same sheet makes every other change. The console offers the actions as a form.

| Action | Example line | Result |
| --- | --- | --- |
| `next` | `next,office,198.18.0.0/16,26` | Takes the next free /26. zonectl uses the smallest gap that fits, so large ones stay whole. |
| `split` | `split,office,192.0.2.0/24,25` | Replaces a network by equal parts that keep its details. Entries inside a container move into the right part. |
| `merge` | `merge,office,192.0.2.0/24,` | Replaces the parts of a network by the whole. The parts must fill it completely. |
| `add`, `edit`, `remove` | `edit,office,192.0.2.0/24,` | Adds an entry, changes the filled columns, or removes an entry that holds nothing. |

These lines belong under the header `action,domain,prefix,length`. The networks in an open request are kept for it, so two people never get the same one.

Before a request and again before its approval, zonectl reads every site in its configuration whose network would change. It refuses the change if a device would end up in no network, in reserved space, or on the first or last address of a new one, or if the site cannot be read. A site that another zonectl process serves is not checked. The request also names pools that cross a new border and parts without a router. After an approval, change the DHCP server and the site profiles yourself. Until then the plan shows the difference under its findings.

### Hand a container to a team

Name people in `team` and `reviewers` by the user ID that the console shows after they sign in, or a whole group of your [sign-in service](#sign-in-with-your-organization) as `group:NAME`. They need an account at the site that looks after the plan. A team sees its container and what lies inside, and can ask for changes inside it, but not of the container itself. Its reviewers approve them. Being named there is enough, whatever role a person has at that site, so choose these names with care. Nobody approves their own request. The operators and approvers of the site keep their rights.

### Find a network

`zonectl networks 10.20.0.7` lists every entry that holds this address. A prefix, `"vlan 20"`, an owner, a user or any other text works too, also in the console.

`zonectl network sheet` prints the plan as a sheet that sets the same entries again. The export of the site that looks after the plan contains it with every request, and `zonectl unpack` writes it as `networks.csv`. After you restore an old backup of zonectl, compare the plan with your last sheet.

Run `./lab/networks` after a fresh `./lab/run managed`, `./lab/execute`, `./lab/client printer` and `./lab/attest` to rehearse all of this and the next section with live devices.

## Rehearse a new address range

An operator can see what it would mean to give a site another network, before anything changes:

```sh
zonectl renumber 198.51.100.0/24
```

The console has the same under **Rehearse a new address range**. zonectl reads the site and, if another site already serves the new network, that one too. The result shows:

- the new address of each device with a fixed one. It keeps the last part of the address where it can, and says why where it cannot
- whether the pools of the new network have room for the other devices
- every record that names the old network, also in the zones of other sites and in texts such as SPF
- DHCP options of any site that name an old address, also those of single client classes, and DHCP relays in the old network
- whether the resolver answers the new network, if zonectl may [read who can ask it](#decide-who-may-ask-the-resolver)
- whether devices can still renew after the move, or the DHCP server needs its own address in the new network
- the order of the work, and how long clients and caches can keep the old values

Nothing is changed or reserved. Run it again during the move. It then shows which devices have moved, and which leases and records are left. It tells you to remove the old network only when none is left and zonectl could search everything.

It sees only what these services hold. It cannot find an address that someone typed into a device, a firewall or a program. Set up the new network as a site of zonectl first, or the result cannot be complete. It searches the other sites in their last saved observations and names the oldest one. If one of them is older than a day or missing, or you have no role there, the result says so and is not ready.

zonectl has no single step that moves a device it manages. Retire the device at the old site and request it at the new one. It is released only after its lease and all cached answers have ended, so its name has no address during that time. The rehearsal says how long that can take. Until then the new site refuses the device.

## Request and review

In a fresh lab, run `./lab/proposals` then `./lab/browser proposals`. The fixture delegates .50–.59 outside the .100–.149 dynamic pool. A developer submits the hostname, device MAC, owner, reason and retirement date. In **Device changes**, expand the proposal to see previous and proposed values, recovery actions and revision. Sign in as the separate reviewer and select **Approve this revision**. Approval records a decision and leaves provider execution pending.

The CLI uses `zonectl request lab/request.json`, `zonectl changes` and `zonectl approve approval.json` with the appropriate local token. An approval contains the exact ID and Revision strings from the response (ID is under Plan). Reuse the request ID for retries. Changing the payload requires a new ID. These operations use the matching /v1/ route with a bearer token. Read inventory, changes, history and identity with GET. POST preview and refresh as CSV. POST request and approve as JSON. Read [trust boundaries](lab/BOUNDARIES.md) before enabling managed operations.

Each proposal holds its chosen address. Approval and retries recheck that exact address and the original prerequisites. A free lower address is available to future requests. If the claim is missing or disagrees with the plan, reconcile it before attempting the change.

## Manage IPv6 devices

A site can manage an IPv6 subnet in the same way as an IPv4 one. A network with both has two sites in one zonectl process, each with its own subnet, Kea service and approvals. They can share the forward zone, so one device name can have an A and an AAAA record. zonectl accepts only that pair at a name and stops at any other extra record.

In the site configuration, set `Prefix` to the IPv6 subnet, from /48 to /124, in its short form. `Reverse` is the `ip6.arpa` zone that covers it, `Socket` is the control socket of Kea's DHCPv6 service, and `Resolver` is the address that clients receive as their DNS server:

```json
"Scope": {"Tenant": "demo", "Site": "bench", "Domain": "office", "View": "internal", "Prefix": "2001:db8:7::/64", "Zone": "lab.test.", "Reverse": "0.0.0.0.7.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", "SubnetID": 17}
```

- **Devices are identified by DUID**, for example `00:03:00:01:02:00:00:00:00:07`. The address plan, requests and batches use it where an IPv4 site uses the MAC address.
- **The record lifetime** (`RecordTTL` in the site profile) is the TTL in seconds of every A, AAAA and PTR record that zonectl publishes, from 10 to 86400. Without it, records live for 20 seconds, which is good for a trial and makes resolvers ask often. The approver sees the value, and an approved change keeps it. After a withdrawal, the address stays on hold at least this long, because resolvers can still have the old answer.
- **The reservation range** (`Delegated`) must stay outside the address pools and any delegated prefix inside the subnet. Choose a small range. zonectl assigns the first free address in it.
- **A client needs an address over DHCPv6.** Addresses that a host makes itself from router advertisements are not managed, and zonectl does not see them.
- **Create the `ip6.arpa` zone before you start the site**, and let your resolver forward it. PowerDNS can take up to five minutes to serve a new zone. Until the servers answer for it, zonectl does not verify a device.
- A Kea entry that holds several addresses or a delegated prefix is shown and protected, and zonectl never changes it.
- Imports from NetBox and DDI products, view checks and changes on Azure DNS cover IPv4 sites only.

Run `./lab/run managed6` and then `./lab/ipv6` to rehearse a dual-stack device with a real DHCPv6 client.

## Manage remote sites

A branch often has its own DNS and DHCP servers that management cannot reach. Run a small worker beside them. It is the same program, opens no port and connects only to the PostgreSQL database at the head office. DNS and DHCP at the branch keep working without the worker, the line or the head office.

1. Bring the database up to date with `zonectl update-sql`.
2. Write one server configuration for the site and add `"Remote": true`. Use the same file at both places. The head office ignores the sockets, keys and lock file in it.
3. Create a database login that can only reach this site: `zonectl worker-sql server.json worker_branch | psql -X -d zonectl`. Give it a password or a client certificate, and allow it in `pg_hba.conf` from the branch address with `hostssl` only.
4. At the branch, start the worker as an unprivileged user:

```sh
export ZONECTL_DB='host=db.example dbname=zonectl user=worker_branch sslmode=verify-full sslrootcert=/run/zonectl/db-ca.crt passfile=/run/zonectl/pgpass'
zonectl worker server.json
```

People use the console and commands at the head office as before. Saved data, history, search, freezes and schedules need no worker. Everything that reads or changes the branch's servers goes through it. If the worker is missing, zonectl says so at once and changes nothing. An operation that nobody starts within 40 seconds is withdrawn, so nothing runs late.

- **One worker acts at a time.** It holds the site for 30 seconds and renews every 8. Start a second one on another machine as a standby. It takes over when the first one stops or loses its connection. Every write checks a number that rises with each takeover, so a worker that was only stalled cannot continue beside its replacement. Point both at the same Kea and DNS servers.
- **An interrupted change continues.** Repeat it, and the new worker reads the live state first and sends only what is missing.
- **Large answers have a limit.** A worker sends up to 32 MiB at once, and says so if an answer is larger. The history of an [export](#turn-an-export-into-files-for-other-software) does not count, because the head office adds it from the database.
- **A stolen branch login reaches one site.** PostgreSQL itself ties the login to the site, whatever the program asks for. At that site it can do what the worker does: read and add history, approve, and give orders that the worker carries out. Guard it like the DNS and DHCP keys beside it. It can also find out whether another site in the same routing domain has a certain device. To remove access, delete its row from `zonectl.worker_logins`, which works at once, and then use `DROP ROLE`.
- **The head office is trusted.** A worker accepts the user and role that management recorded, and checks the role again before it acts. Whoever can write to the central database can give orders to every site.

`Worker` in **All sites** and the metric `zonectl_worker_connected` show whether each worker is connected. Run `./lab/workers` after a fresh `./lab/run managed` to rehearse a crash, a cut line and a takeover.

**Upgrade the head office first, then the workers.** Run `zonectl update-sql` of the new version before that. Management works with workers of the earlier version. If a worker is too old for a new function, zonectl says so and changes nothing. To go back, start with the head office too. An earlier version works with newer workers.

## Run management in Kubernetes

[The Helm chart](packaging/helm/README.md) runs management in your cluster, while DNS and DHCP servers and their workers stay at the sites. It opens nothing to the network and reaches only its database and the addresses that you list. Run `./lab/helm-live` after a fresh `./lab/run managed` to rehearse an installation, an upgrade, the loss of a node, a rollback and a removal, with a real client at the branch that must notice none of it.

## Sign in with your organization

People can sign in through any OpenID Connect provider, such as Keycloak, Microsoft Entra ID, Okta or Google Workspace. Add a `Login` to each site and restart:

```json
"Login": {
  "Name": "Example",
  "Issuer": "https://id.example.com/realms/staff",
  "ClientID": "zonectl",
  "ClientSecretFile": "/run/zonectl/login-secret",
  "Roles": {"net-dev": "requester", "net-review": "approver", "net-ops": "operator", "noc": "observer"}
},
"Emergency": ["break-glass"]
```

At the provider, register the redirect address `http://127.0.0.1:8771/callback`, require PKCE with S256, and add the person's groups to the ID token as a claim named `groups`. Use `GroupsClaim` for another name and `Scopes` if the provider needs a scope for it. If the provider uses more than one host, such as Google, list the others in `Hosts`. zonectl connects to no other host.

- `Roles` can differ at each site. If a person's groups give two different roles at one site, they get none there, because one person must not both request and approve.
- The user ID is the account name and a fixed number, such as `ana@example.com#3f9c01b27a5d6e80`. The number stays the same if the account is renamed, and zonectl compares only the number when it separates duties.
- A session lasts 8 hours, or `Hours` up to 12. It also ends at sign-out and at a restart. One person can have 20 sessions, and another sign-in ends the oldest. Removing someone from a group takes effect at their next sign-in, so restart zonectl to remove access at once.
- The sign-in page offers a button for each login. If one zonectl serves several tenants with a login of their own, it shows no names, and people type theirs. Tell them how it is spelled.
- Every sign-in is recorded in the history with its role. A scheduled change starts only if its operator signed in as an operator during the last 30 days.
- In a terminal, use `zonectl login Example ~/.zonectl-token` and enter the code that the browser shows. Never enter a code that someone sends you.
- Keep configured tokens for programs, and one for each emergency user. Each use of an emergency token is recorded once an hour and sent to [webhooks](#webhooks). If it cannot be recorded, it does not work. Someone with both an account and an emergency token counts as two people, so give emergency tokens out with care.

Run `./lab/login` after a fresh `./lab/run managed` to rehearse this with Keycloak.

## Protect credentials

zonectl never stores a credential in its database, history or exports. The configuration names files, and zonectl reads them at each use. To rotate a credential, replace the file. No restart is needed.

- A credential file must not be open to other users. Give it to the service account with `chmod 600`, or to root and the private group of the service account with 640 or 440. zonectl refuses to start with an exposed file, and it stops using a file that becomes exposed later. The command line applies the same rule to `ZONECTL_TOKEN_FILE`.
- Other users must not be able to change the server configuration, because it decides who may do what. It holds only digests of tokens.
- systemd credentials and mounted Kubernetes or container secrets are ordinary files here and work without extra settings. A vault or trstctl can write the files.
- The database connection can stand in a private file too. Name it in `ZONECTL_DB_FILE` in place of `ZONECTL_DB`. On one machine, local peer authentication needs no password at all.

## Move to another DNS provider

zonectl can move the two zones of a site between any of its DNS providers while clients keep using the current one. Create empty zones at the new provider first. Then describe it in the site configuration and restart:

```json
"Move": {
  "BIND": {"Transfer": "192.0.2.30:53", "KeyFile": "/run/zonectl/transfer.key"},
  "Authority": "192.0.2.30:53",
  "Update": "192.0.2.30:53",
  "UpdateKeyFile": "/run/zonectl/update.key",
  "Lock": "/var/lib/zonectl/move.lock"
}
```

Use `BIND`, `Cloud`, or `API` and `KeyFile`, exactly as for a site of that kind. `Update`, `UpdateKeyFile` and `Lock` grant write access. Leave them out to compare only.

1. **Compare** with **Compare both providers** in the console or `zonectl move`. Every record set is the same, to copy, different, only at the new provider, set by the new provider itself, or left for you to review. The last group holds aliases, routing rules, disabled records and types that zonectl cannot write there. Nothing is dropped silently.
2. **Propose and approve.** An operator proposes exactly this list, and another person approves it. If the current provider changes a listed record or adds one, the copy stops and you propose again.
3. **Copy.** Only missing record sets are created. zonectl never changes or replaces a record that the new provider already has. If an answer is lost, repeat the step. It checks what arrived first.
4. **Check.** When nothing is missing, zonectl asks the new servers for every record. **Ready** means that the new provider holds every record of the current one and its servers answer for them. The result also tells whether the new provider has more records, and which zones are signed at the current one.
5. **Change over yourself.** Freeze changes, change the delegation or the forwarding of your resolvers, and configure the site for the new provider. Put the old provider into `Move`. Old answers stay in caches for up to their TTL, so keep the old provider running.
6. **Go back if you must.** With the old provider in `Move`, the same steps copy everything that was added since, before you change the delegation back.

`{"Action": "withdraw", ...}` or **Withdraw what was copied** removes what a move created. Records that somebody changed since stay, and the result names them.

```json
{"Action": "propose", "Revision": "THE_REVISION_OF_THE_LIST", "Reason": "Leave the old provider"}
```

Further zones move along if `Move` lists them in its own `Zones`, with the `ID` that they have at the new provider. zonectl does not move SOA and apex NS records, DNSSEC keys, comments, tags or DHCP settings. For a signed zone, remove the DS record at the parent and wait for its TTL before the change. Run `./lab/move` after a fresh `./lab/run managed` to rehearse a move from PowerDNS to BIND and back with a client.

## Change DNS records

Aliases, mail, text, services, delegations and other records of a site's zones change under approval too. Names of devices stay with their [device changes](#request-and-review), and zonectl refuses to touch them here. The site needs a write grant for its DNS server.

1. A requester or operator opens **DNS records**, fills in **Ask for a record change** or chooses a sheet, and checks it. The check stores nothing. It shows every record set now and afterwards, and says what the change means for others.
2. The person asks for it with a reason. Another person, an approver, approves exactly these sets.
3. An operator publishes them. zonectl reads the zones again first. If anyone changed one of the sets meanwhile, it stops and overwrites nothing.
4. zonectl asks every authoritative server and the resolver. The change is **verified** once all of them answer as approved. Until then it shows who still gives the old answer, and how long caches can keep it.

A sheet has one value in each line. See [the example](examples/records.csv).

```csv
action,name,type,ttl,value
set,www,CNAME,3600,web.example.com
add,web,A,,192.0.2.81
delete,old,TXT,,
```

| Action | Result |
| --- | --- |
| `set` | The set has exactly the values in this sheet. |
| `add`, `remove` | One value more or less. The others stay. |
| `delete` | The whole set goes. |

```sh
zonectl records www
zonectl record check records.csv
zonectl record ask rec-2027-001 "New web server" records.csv
zonectl record approve rec-2027-001 REVISION
zonectl record publish rec-2027-001 REVISION
zonectl record list
```

- **Names** without the zone at their end belong to the forward zone, and `@` is the zone itself. Names in [further zones](#look-after-further-zones) are written in full. A `PTR` record also takes an address as its name. Names inside values must be complete.
- **International names** such as `bücher.example.com` are stored in their ASCII form, which the check shows.
- **Services** can carry a name for people, such as `Office-Printer._ipp._tcp`. Only BIND 9 also takes spaces and other characters there. The programming interfaces of PowerDNS and the cloud providers refuse them.
- **An empty lifetime** keeps the current one, or means 3600 seconds for a new set.
- **Text** needs no quotes. zonectl splits long text itself.
- **Rules for the resolver** use the types `POLICY`, `ACCESS` and `FORWARD`. See [Block or allow names of others](#block-or-allow-names-of-others) and the sections after it.
- **Settings of the DHCP server** use the type `DHCP`. See [Change what DHCP gives to devices](#change-what-dhcp-gives-to-devices).
- **Unknown types** are written as `TYPE65280` with a value such as `\# 4 0a0000ff`, on PowerDNS and BIND 9.

zonectl refuses what would break a zone: an alias beside other records or in a circle, mail or name servers that point to an alias, a delegation without the address of its name server or over existing names, records below a delegation, and the loss of a name server's address. It never changes the SOA record, signatures, the name servers of the zone itself, records that a DHCP server updates, or sets that the provider answers by its own rules.

**Take a change back** with `zonectl record undo NEW_ID REASON PUBLISHED_ID` or in the console. This is a new request with its own approval, and it is refused if someone changed one of the sets after it.

If a step ends without a clear answer, repeat it. zonectl compares first and writes only what is missing. PowerDNS, BIND 9, Route 53 and Google Cloud DNS store all sets of a zone together or none. Azure DNS stores one set after the other, and zonectl writes only address and PTR records there. On BIND 9 the update key needs a policy that allows these types, for example `grant zonectl-update zonesub ANY;`. A key that may write addresses only gets a clear refusal, and nothing is stored.

For a DS record, zonectl asks the name servers of the delegated zone first, on port 53. It refuses a list that fits no key there, because every resolver that validates would refuse that zone. If none of them answers, it refuses as well.

If the same zone has another view at a second site, the check names the records that this site answers itself. They stay as they are.

If a change cannot be finished, for example because someone else changed a set after half of it was published, cancel it. zonectl then lists what is published and stays.

Run `./lab/records` after a fresh `./lab/run managed` and `./lab/client discrepancy` to rehearse this with a real client and a delegated zone. On BIND 9, run `./lab/bind-managed start` before the client.

### Look after further zones

A site has one forward and one reverse zone for its devices. Your organization has more: a public zone, the zones of other services, `_msdcs` zones of a Windows domain. Name those at the same DNS server or cloud account in the site configuration, up to 50:

```json
"Provider": {"Zones": [
  {"Name": "example.com."},
  {"Name": "_msdcs.corp.example.com."}
]}
```

Their records then change, appear under **DNS records** and are explained like those of the site. One change can touch several zones. If one of these zones cannot be read, zonectl says so, and the others go on. [Signing keys](#sign-a-zone-and-replace-its-key) and [validation values](#validate-certificates-for-trstctl-or-another-acme-tool) work there too. Devices get names only in the forward zone of the site.

| Setting | Meaning |
| --- | --- |
| `ID` | The zone ID, needed at a cloud provider |
| `Public` | `true` if the internet sees this zone, `false` if not. Without it, the zone is like those of the site. At Azure, Google and Amazon, public and private zones are different things, so say it there if they differ |
| `Servers` | The name servers that answer for this zone, with their port. Every one is asked before a change counts as verified. Without it, the servers of the site are asked |
| `Resolver` | Another resolver to ask in place of the one of the site, such as a public one. Write `none` if clients here see another version of the zone |

`zonectl check` tests each zone. Every zone belongs to one site only, so name it once. Several sites can still share a forward zone. zonectl then refuses record changes for devices that another of these sites manages.

A name belongs to the closest of these zones. If the zone above it keeps a copy of its address, as the way to a name server, zonectl names that copy and leaves it alone. Before you take a zone out of the list, finish or cancel its open changes.

The [export](#turn-an-export-into-files-for-other-software) of the site holds these zones too, and a [move to another provider](#move-to-another-dns-provider) can take them along.

### Let a change end by itself

A change can have an end. Fill in **End by itself at (UTC)**, or add the time to the command:

```sh
zonectl record ask rec-2027-007 "Guest printer" records.csv 2027-01-31T18:00Z
```

The approval covers this end, so zonectl takes the change back within a minute of that time. Nobody has to approve or click again. A freeze delays it. If someone else changed one of the sets meanwhile, zonectl overwrites nothing and asks an operator for a decision.

To keep the records longer, ask with the same sheet and a later end before the first one passes. To end earlier, take the change back.

### Block or allow names of others

Resolvers such as PowerDNS Recursor, BIND 9 and Unbound can load a [response policy zone](https://datatracker.ietf.org/doc/html/draft-vixie-dnsop-dns-rpz-00): rules for names that are not yours, such as sites that steal passwords. If your PowerDNS or BIND 9 server holds that zone, name it in the site configuration:

```json
"Provider": {"Policy": "policy.example.com."}
```

Rules then change like any other record, with the type `POLICY` and the plain name:

```csv
action,name,type,ttl,value
set,fraud.example,POLICY,300,block
set,*.fraud.example,POLICY,300,block
set,shop.fraud.example,POLICY,300,allow
```

| Value | What clients get |
| --- | --- |
| `block` | The name does not exist. |
| `empty` | An empty answer. |
| `allow` | The real answer, even if a wider rule blocks it. |
| `redirect ADDRESS` or `redirect NAME` | Another goal. |
| `drop`, `tcp` | No answer at all, or a request to ask again over TCP. |

The check tells how far a rule reaches, which closer rules win and what decides once a rule goes. It refuses rules that would hide names of your own zones. After publishing, zonectl asks the resolver for the name itself and compares the answer with the rule. An exception with an end is an `allow` rule with an end.

A resolver needs a moment to follow. It loads the policy zone at its own pace, and PowerDNS Recursor can repeat a blocked answer for a minute after that. The change stays **published** until a client really gets the new answer. If a name does not exist anyway, its answer cannot show this. zonectl then asks the resolver which version of the policy it has loaded, or waits five minutes if that is not possible.

Rules about addresses, clients or name servers are shown and stay with the DNS server. On BIND 9, the keys for transfers and updates must cover the policy zone as well.

### Decide who may ask the resolver

With the API of a PowerDNS Recursor, zonectl also shows and changes the networks that may use it. The one set has the name `resolver` and the type `ACCESS`, for example `add,resolver,ACCESS,,10.20.0.0/16`. zonectl refuses to open the resolver to everyone or to shut out the devices of this site.

A server that [`zonectl stack`](#set-up-a-new-dns-and-dhcp-server) set up is ready for this. Prepare any other Recursor once:

1. Add these lines to its `recursor.conf`, with a long random key. Do not put them into its folder `recursor.d`. The Recursor keeps there what zonectl changes, and it needs the last two lines before that.

   ```text
   webserver=yes
   webserver-address=127.0.0.1
   webserver-port=8084
   api-key=YOUR_KEY
   include-dir=/etc/powerdns/recursor.d
   api-config-dir=/etc/powerdns/recursor.d
   forward-zones=
   forward-zones-recurse=
   ```

2. On Debian, its service may not write to that folder. Run `systemctl edit pdns-recursor`, add the lines below, and give the folder to the service with `chown root:pdns /etc/powerdns/recursor.d` and `chmod 775 /etc/powerdns/recursor.d`.

   ```text
   [Service]
   ReadWritePaths=/etc/powerdns/recursor.d
   ```

3. Restart it, save the key in a private file, and name both in the site configuration. `zonectl check` tells whether it works.

   ```json
   "Provider": {"Access": {"API": "127.0.0.1:8084", "KeyFile": "/etc/zonectl/recursor.key"}}
   ```

Run `./lab/policy` after a fresh `./lab/run managed` and `./lab/client discrepancy` to rehearse rules, an exception and access with a real resolver.

### Choose which servers the resolver asks

A resolver can ask certain servers for a zone, such as the domain controllers for `corp.example.com`, or another resolver for everything else. `zonectl records FORWARD`, or **Show forwarding** in the console, lists what a PowerDNS Recursor asks now. It changes like a record, with the type `FORWARD`:

```csv
action,name,type,ttl,value
set,corp.example.com,FORWARD,,authority 10.20.0.5
add,corp.example.com,FORWARD,,authority 10.20.0.6
set,.,FORWARD,,resolver 10.1.0.53
```

| Value | Use it for |
| --- | --- |
| `authority ADDRESS` | A server that holds the zone itself |
| `resolver ADDRESS` | Another resolver, which looks further |

Write `ADDRESS:PORT` for another port than 53. The name `.` stands for every name without a closer rule.

Prepare the Recursor as [above](#decide-who-may-ask-the-resolver), and add `"Forwarding": true` beside `"API"` and `"KeyFile"` in `Access`. The lines `forward-zones=` and `forward-zones-recurse=` may hold zones of your own, but they must be there even if they are empty. Without them, Recursor 4.8 keeps a file that it cannot load, and does not start with it again. zonectl looks after each step whether the Recursor has loaded the change, takes it back if not, and names a file that stays.

zonectl leaves zones alone that stand in the Recursor's own configuration, such as the two zones of the site. For a [further zone](#look-after-further-zones) of the site, the resolver may ask only the servers of that zone. An address at which the resolver itself answers is refused, because it would ask itself in a circle. The change is **verified** once the resolver gets an answer about the zone from its new servers. A resolver that validates refuses a zone that exists only in your network, because its signed parent zones do not know it. It then needs an exception. Add a line such as `addNTA("corp.example.com", "exists only here")` to its Lua configuration file, which is `/etc/powerdns/zonectl.lua` on a server that zonectl set up, and restart it.

## Change what DHCP gives to devices

The pools, lease times and options of a site's subnet in Kea change under the same approval as records, with the type `DHCP`. `zonectl records DHCP`, or **Show DHCP settings** in the console, lists them. General settings of the DHCP server are listed as well if the subnet uses them. A change gives this subnet a value of its own.

```csv
action,name,type,ttl,value
set,pool,DHCP,,10.20.1.100 - 10.20.1.199
add,pool,DHCP,,10.20.2.0/25
set,lease-time,DHCP,,28800
set,domain-name-servers,DHCP,,"10.20.0.53, 10.1.0.53"
delete,ntp-servers,DHCP,,
```

| Name | Value |
| --- | --- |
| `pool` | A range from which any device can get an address, one in each line |
| `lease-time`, `renew-time`, `rebind-time` | Configured lease duration, renewal and rebinding timers in seconds |
| `preferred-time`, `prefix-pool` | Only for IPv6. A prefix pool is a block for routers and the size of each part, such as `2001:db8:80::/44 in parts of /56` |
| Any other name | The option with this name in Kea, such as `routers`, `ntp-servers` or `boot-file-name` |

```sh
zonectl record check dhcp.csv
zonectl record ask dhcp-2027-001 "More room for guests" dhcp.csv
```

- **The check** refuses a pool that leaves the subnet, overlaps another one, or holds addresses that zonectl gives to named devices, routers or DNS servers. It lists addresses in a new pool that already have a DNS name or a reservation, and counts the devices whose address leaves the pools. Kea tests the result before anyone can ask for it.
- **Publishing** needs no restart. Kea uses the settings at once and keeps them for its next start. A device learns them when it renews its address, at the latest when its old lease time is over. If its address left the pools, it gets another one then.
- **Deleting** a setting brings back the general one, if there is one. Taking a change back and [an end by itself](#let-a-change-end-by-itself) work as for records.
- **Requests for devices** rest on the settings of their moment. If the settings change before such a request is carried out, someone has to ask for the device again. The check names these requests.
- **A comma** separates several servers. Kea cuts an option that holds a single text at its first comma, so zonectl writes commas in such texts as Kea expects them.

zonectl changes only the subnet of the site. It shows and keeps options that Kea knows only by number, holds as raw bytes or gives only to some devices, and pools with settings of their own. It only reads a server that keeps settings in a database.

Run `./lab/settings` after a fresh `./lab/run managed` to rehearse pools, options and forwarding with real servers and a real client.

## Look after a redundant pair of DHCP servers

Two Kea servers that form a pair, in the mode `hot-standby` or `load-balancing`, get every reservation and every setting together. Name both in the site's `server.json`. Without `PeerSocket` in `Execution`, zonectl only reads and compares them.

```json
"Provider": {
  "Socket": "/run/kea/kea4-ctrl-socket",
  "PeerSocket": "https://192.0.2.12:8000/",
  "Kea": {"CAFile": "/etc/zonectl/kea-ca.pem", "LoginFile": "/etc/zonectl/kea-login"}
},
"Execution": {
  "Socket": "/run/kea/kea4-ctrl-socket",
  "PeerSocket": "https://192.0.2.12:8000/"
}
```

These are only the fields that a pair adds to [a profile](examples/site-pair.json) and its grant. `zonectl check` then names both servers and their roles.

1. **Before a change**, both servers have to be at work, have the same settings for this subnet and know the same leases. Both test the new configuration. If one of them refuses it, nothing is written.
2. **The second server** takes the change first, then the primary one. Kea leaves its pair for one heartbeat when it takes new settings. During that time zonectl lets the other server answer all devices, with Kea's own command `ha-scopes`, so nobody waits for an address.
3. **Both servers** keep the change for their next start before zonectl goes on to DNS.

With the usual heartbeat of 10 seconds, one device, [one batch of devices](#request-several-devices) or one change of settings takes about 25 seconds. `heartbeat-delay` must not be above 15000.

**Large servers pause.** A server that joins its pair again copies all leases from the other one, and Kea gives out no address meanwhile. This happens once for each server on every change of the configuration, whoever makes it. Devices keep the addresses they have. On two Kea 2.2 servers on one busy laptop the longest pause was:

| Leases on the server | Longest pause |
| --- | --- |
| 1,000 | 0.3 seconds |
| 20,000 | 11 seconds |
| 100,000 | 39 seconds |

Above some thousand leases, [plan the changes](#freeze-and-schedule-changes) for quiet hours. If zonectl says that the servers have not joined again, repeat the step after a moment.

| What you see | What it means |
| --- | --- |
| "outside normal hot standby" or "load balancing" | One server is away, in maintenance or on its way back. zonectl changes neither of them until both are at work. Changes of DNS records go on |
| "differ between Kea peers" | A change has reached one server so far, or somebody changed only one of them. The finding names what differs |
| "disagree about the lease of" | One server knows a lease for longer than a minute that the other one does not know. Check the replication between them |
| "also answers the devices of" | A change was interrupted while one server answered for the other. Two servers that answer the same devices can give one address twice. Repeat the change, which ends this first |

**A change that stops halfway** stays open. Repeat it, and zonectl reads both servers and writes only what is missing. It cannot be cancelled while only one server has it. If one server is broken for a long time, make urgent changes at Kea itself and bring both to the same state before zonectl goes on.

Run the rehearsal with two real servers and a client, in both modes:

```sh
docker build --pull=false -t zonectl-lab:ha-2.2.0-6 - < lab/Dockerfile.ha
make lab-bin
./lab/run ha-managed
./lab/ha-setup hot-standby 10000 https
./lab/client discrepancy
./lab/ha-changes
make clean-lab
```

### Reach a DHCP server on another machine

`Socket` and `PeerSocket` can each be the path of a control socket or an https address. Kea 2.2 answers there through its control agent, `kea-ctrl-agent`, and Kea 3 can do it by itself. Give the agent a certificate and a login in `/etc/kea/kea-ctrl-agent.conf`:

```json
"http-host": "192.0.2.12",
"http-port": 8000,
"trust-anchor": "/etc/kea/tls/ca.pem",
"cert-file": "/etc/kea/tls/kea2.crt",
"key-file": "/etc/kea/tls/kea2.key",
"cert-required": false,
"authentication": {
  "type": "basic", "realm": "kea",
  "clients": [{"user": "zonectl", "password": "A-LONG-RANDOM-TEXT"}]
}
```

| Field of `Kea` | Value |
| --- | --- |
| `LoginFile` | A file with `zonectl:A-LONG-RANDOM-TEXT` that nobody else can read |
| `CAFile` | The authority that signed the certificate of Kea, if this machine does not trust it anyway |
| `CertificateFile`, `KeyFile` | A certificate of zonectl, if the agent has `cert-required` |

Whoever has this login can change everything in Kea. Open the port only to zonectl and to the other server of the pair. If the two servers use the same agent to talk to each other, they need the login as well, as `basic-auth-user` and `basic-auth-password` of each peer. Without a login or certificate zonectl accepts only an address on its own machine.

## Track domains and delegation

zonectl can watch the registered domains that your names depend on. It compares three things: your register, the parent zone and the domain's own servers. It never renews, pays for or transfers a domain, and it changes nothing at a registrar or parent.

Save a register with `zonectl register domains.csv`, or in **Domains and delegation** in the console. The file replaces the whole register.

```csv
domain,registrar,owner,expires,renewal,nameservers
example.com,Example Registrar,Web team,2027-11-30,manual,ns1.example.com ns2.example.net
```

`renewal` is `automatic`, `manual` or `ending`. To check delegation as well, name the servers to ask in the site configuration and restart:

```json
"Domains": [{"Name": "example.com.", "Parents": ["192.0.2.1:53"], "Servers": ["198.51.100.1:53", "198.51.100.2:53"], "RDAP": "https://rdap.example/"}]
```

zonectl contacts only these addresses. A nameserver found in an answer is compared but never asked. `RDAP` is optional and reads the expiry date and status from the registry.

The check runs every six hours. Run it at once with `zonectl delegation`, and read the result with `zonectl domains`. It reports:

- registrations that end soon, have ended, or differ from the registry
- a parent that lists other nameservers than the register or the zone
- missing or wrong glue addresses
- nameservers that do not answer, are not authoritative or serve different versions
- a DS record that matches no key, and key signatures that are invalid or end soon

Each problem names the responsible owner. It opens once, appears in **All sites** and in [webhooks](#webhooks), and is repeated only when it becomes more or less serious. It counts as fixed only after a check in which every configured server answered. Run `./lab/domains` after a fresh `./lab/run managed` to rehearse this with a signed parent and child.

## Sign a zone and replace its key

With DNSSEC, resolvers can prove that an answer is genuine. The danger lies in the order of the steps: a key or DS record that changes too early makes a domain unreachable for everyone who validates. zonectl leads through the steps. It never holds a private key. The keys stay in the DNS server.

Add a validating resolver to a watched domain. zonectl then also reports when that resolver refuses the domain.

```json
"Domains": [{"Name": "example.com.", "Parents": ["192.0.2.1:53"], "Servers": ["198.51.100.1:53", "198.51.100.2:53"], "Validator": "192.0.2.53:53"}]
```

`zonectl signing`, or **Domain signatures** in the console, asks every one of these servers now. It shows which keys each name server publishes, which ones sign, and what the parent names.

To change keys, the zone must belong to a PowerDNS site with a write grant that also has `"Keys": true`. PowerDNS needs a backend with DNSSEC enabled, such as `gsqlite3-dnssec=yes`.

```sh
zonectl key roll key-2027-001 example.com "Yearly change"
zonectl key approve key-2027-001 REVISION
zonectl key next key-2027-001 REVISION
```

| Kind | Course |
| --- | --- |
| `sign` | New key, wait, DS record at the parent, check |
| `roll` | New key beside the old one, wait, other DS record at the parent, wait, old key removed, check |
| `unsign` | No DS record at the parent, wait, keys removed, check |

One person asks and another approves the whole course. An operator then takes each step with `next`. A step is refused, with the reason, until all of this is true:

- Every name server shows the step before it, with valid signatures.
- Every parent server gives the same DS records, and they are the right ones.
- Caches had time to forget older answers. zonectl counts from the moment the last server was right and shows the end of the wait.
- The validating resolver accepts the zone. If it refuses the zone, everything stops, and zonectl shows the DS records that must come back.
- Nobody else changed the keys.

The DS record is changed by whoever keeps the parent zone. zonectl shows the exact record, and the same as a sheet. If the parent zone is one of your own sites, use that sheet for a [record change](#change-dns-records) there.

`zonectl key stop ID REVISION REASON` goes back until the old key starts to go. This also takes the safe order: first the old DS record at the parent, then a wait, then the new key goes. If a step ends without a clear answer, repeat it. It never makes a second key.

If someone else changed the keys and a change can neither go on nor back, `zonectl key abandon` closes it and touches nothing. Then compare the keys at the DNS server with the DS records at the parent yourself.

Other DNS servers replace their keys themselves, for example BIND 9 with a `dnssec-policy`. If such a zone asks its parent for another DS record ([RFC 7344](https://www.rfc-editor.org/rfc/rfc7344)), zonectl shows that and prepares the sheet.

PowerDNS signs answers when they are asked for, but a second name server that copies the zone keeps the signatures it got. Set the zone's [`SOA-EDIT`](https://doc.powerdns.com/authoritative/domainmetadata.html#soa-edit) metadata, for example to `INCEPTION-INCREMENT`, so that it copies fresh ones in time. zonectl warns three days before a signature ends.

Run `./lab/keys` after `./lab/run signed` and `./lab/client discrepancy` to rehearse all of this. A client asks a real validating resolver the whole time.

## Request several devices

A requester can ask for up to 100 devices with one file. Use **Request several devices** in the console, or `zonectl bulk`:

```csv
name,device,owner,reason,retire_on
printer-21.lab.test,02:00:00:00:00:21,Facilities,New floor,2030-01-01
printer-22.lab.test,02:00:00:00:00:22,Facilities,New floor,2030-01-01
```

```json
{"Action": "preview", "Batch": "floor-three", "Rows": "THE_CSV_TEXT", "Revision": ""}
```

A **preview** shows the address each device would get, or why it cannot have one, and claims nothing. **Submit** claims every address or none. Another person **approves** exactly the batch they saw, again completely or not at all. An operator **applies** it. The DHCP server gets the reservations of the whole batch in one write, and then each device gets its names, one after another. A device with a problem does not stop the others, unless three fail in a row. Repeat the step until none is left. Each device then has its own change, client check, history and retirement.

To fill in what repeats, add templates to the site configuration. They appear in the request form:

```json
"Templates": [{"Name": "Printer", "Owner": "Facilities", "Reason": "New printer", "Days": 1460}]
```

## Restore zonectl from a backup

Back up the database with `pg_dump` and keep the configuration and credential files with it. DNS and DHCP do not depend on zonectl, so they keep serving while it is down or being restored.

A restored database does not know the changes made after the backup. Writing from it could take an address from a device that received it later. Before each write to a provider, zonectl therefore notes the change in a small file beside `Execution.Lock`. If the database does not hold that change, zonectl refuses every write at that site and says why. Reading and saving comparisons still work.

1. Restore the database and start zonectl.
2. Open **Restored database** and choose **Compare after a restore**, or run `zonectl restore`. The list shows each open change, the state that fits the live services, and reservations that this history does not know.
3. If an item says **Repair first**, check the named record, reservation and lease at their services and compare again. A previous device can still have the address after a new reservation. Resolve a declined address and wait for Kea to reclaim an expired lease. If a change had reached only one server of a [DHCP pair](#look-after-a-redundant-pair-of-dhcp-servers), no list appears. The answer names the reservation. Add it at the other server or take it away, and compare again.
4. An approver accepts the comparison with a reason. In a terminal, `zonectl restore accept.json` takes the `Revision` and a `Reason`.

Accepting corrects the states only. A change that no longer exists at the services becomes **superseded** and gives up its claim. Unknown reservations stay as they are, and zonectl never gives their addresses to another device. Certificate validation values and provider moves are not compared. Check those yourself.

Keep `Execution.Lock` in a directory that zonectl can write and that survives a restart, not under `/run`. A standby worker on another machine keeps its own copy of the note, at most a few seconds behind. The note does not help if every such directory is lost too, for example after moving to a new machine together with an old backup. In that case, compare and accept before anyone applies a change.

Run `./lab/run managed` and then `./lab/backup` to rehearse this with an address that has moved to another live device.

## Freeze and schedule changes

Use **Change windows** in the console or these commands. All times are UTC and need a time zone marker.

```sh
zonectl windows
zonectl freeze freeze.json
zonectl schedule schedule.json
```

```json
{"ID": "holiday-2026", "From": "2026-12-24T22:00:00Z", "Until": "2027-01-02T06:00:00Z", "Reason": "Holiday freeze"}
```

```json
{"ID": "printer-07-001", "Revision": "THE_APPROVED_REVISION", "Start": "2027-01-04T21:00:00Z", "Until": "2027-01-04T22:00:00Z", "After": ["switch-03-001"]}
```

An operator or approver can freeze a site for up to 90 days. During a freeze, no change or retirement can make its first write. A change that already wrote something can finish, because a half-finished change is worse. Requests and approvals still work. Only an approver can lift a freeze early, with `zonectl unfreeze` and a reason.

An operator can schedule an approved change or retirement. It starts inside its window or not at all, and runs with that operator's authority. If the operator loses the role, the schedule stops. A failed attempt is repeated up to five times with growing pauses. A freeze only makes a waiting schedule wait. If management is down for the whole window, the change is marked **missed** and never runs late. Cancel a schedule with `zonectl unschedule`.

`After` is optional. It names up to 10 other changes at the site that must be done first: a device must be verified by a real client, a retired one must be released. If one of them is cancelled or replaced, the schedule stops and says why. Changes that would wait for each other are refused. While a schedule waits for others, applying that change by hand is refused too. Cancel the schedule to go ahead without them.

A scheduled retirement withdraws the approved values and puts the address on hold. Releasing it stays a separate step for an operator.

Versions before this one ignore `After`. Cancel such schedules before you go back to one.

Freezes and schedules belong to one site. Run `./lab/windows` after a fresh `./lab/run managed` to rehearse all of this.

## Cancel a request and check one device

A requester can take back their own request, and an approver can reject one, as long as nothing was written. Use **Cancel this request** or **Reject this request** in the console, or `zonectl cancel cancel.json` with `ID`, `Revision` and `Reason`. The address and name are free again at once, and an open schedule ends.

Use **Compare with live systems** or `zonectl device CHANGE_ID` to compare one published device with its reservation, both records and all four answers. If a source does not answer, `Complete` is false and an empty list of differences proves nothing.

### Answers seen elsewhere

zonectl checks each device itself, from the site and from a real client. If you also run probes in other places, for example with probectl, they can report what they see. Add a user with the role `probe` for each one. That token can only report. Send one answer at a time with `zonectl sighting report.json` or `POST /v1/sighting`:

```json
{"Location": "Lisbon office", "Server": "198.51.100.7:53", "Name": "printer-07.lab.test", "Type": "A", "Status": "NOERROR", "Values": "192.0.2.50", "Observed": "2026-12-24T09:00:00Z"}
```

If you run probectl, let it do this. Create a DNS test for each name that matters and give zonectl a read-only probectl token. Then run this every minute, for example from a systemd timer, on a machine that has both command-line programs. Name the zones of this site:

```sh
probectl --json result latest | ZONECTL_TOKEN_FILE=/run/zonectl/probe-token python3 examples/probectl-sightings.py places.json lab.test 2.0.192.in-addr.arpa
```

`places.json` gives each probectl agent a name that people know, such as `{"0198c5b2-7a51-7cc0-b2f4-1f7a0c1d9e55": "Lisbon office"}`. The script sends answers for A, AAAA and PTR names that a sensor got from one DNS server during the last 9 minutes. A test without any answer becomes `TIMEOUT`. Run `./lab/probectl` after a fresh `./lab/run managed` to rehearse this with probectl 0.7.11.

The newest report of each place appears under **Compare with live systems** and in `zonectl device`, and says whether it agrees. Reports never verify a change, block one or stand in for a missing source, so everything works the same without any probe.

To request devices from Terraform or OpenTofu, see [the provider](terraform/README.md).

## Managed failure rehearsal

Read [the lab trust boundaries](lab/BOUNDARIES.md). On a clean build use the following separate runs. Both runs start with an empty database and generate fresh lab identities.

```sh
./lab/run managed
./lab/execute interrupt
./lab/client printer
./lab/attest
make clean-lab
./lab/run managed
./lab/execute conflict
make clean-lab
```

For a second-client test, insert `./lab/retire interrupt` followed by `./lab/pinned` after the first `./lab/attest` and before cleanup. This requests .51 while .50 is still on hold. The lab powers off the first client, waits for safe release, then approves and applies the waiting request. Check the new client's acquisition and renewal at .51.

The first run kills the local API process while its single-site worker is awaiting an accepted A response. Restart re-reads the live record. A separate PTR failure leaves an incomplete job. The script replays the approved revision and checks the on-disk reservation and exact write counts. The second run inserts a foreign PTR after the failure and requires a safe stop. The client uses no host resolver.

For a longer failure rehearsal use a new managed lab and run these commands in order.

```sh
./lab/run managed
./lab/execute interrupt
./lab/db-outage new
./lab/observer verify
./lab/db-outage renew
./lab/retire interrupt
./lab/reuse
make clean-lab
```

The database interruption is limited to PostgreSQL in the labelled service container. During each outage the API can identify the local user. Inventory and refresh must return 503. The first outage covers a new lease on the approved reservation and renewal. The second covers an existing client's renewal. Both require the client to check forward and reverse DNS at the authority and resolver, and the API to recover unchanged history and read the lease back. The observer test captures a valid client report, stops recursion, requires verification to remain pending, and repeats it with a fresh report after recovery. The retirement test interrupts the API immediately after PowerDNS accepts a removal, then refuses a PTR write. It checks exact acceptance counts after replay.

The managed and exercise fixtures explicitly grant the worker execution privileges. A network operator invokes `zonectl apply approval.json` with the ID and approved revision. Repeat this command to reconcile an interrupted attempt. Use `zonectl changes` to inspect the current step and `zonectl history` for provider evidence. Awaiting observation means the provider steps finished, with no assertion about the device. The observer uses `zonectl observe report.json` after collecting real client evidence. See lab/attest for the schema. These correspond to POST /v1/apply and /v1/observe. The observer is trusted to report client events honestly. The server checks the matching live lease and performs independent forward and reverse lookups.

## Retire and reuse

Immediately after `./lab/attest` on the printer, run `./lab/retire` then `./lab/reuse`. These deliberately exercise shared A values, an out-of-band edit, early release refusal and a second client. The original client stops without releasing its lease. The next device waits for fresh checks, lease expiration and hold-down.

The requester uses `zonectl retire FILE` with the verified ID, Revision and Reason. The reviewer posts the new retirement revision with `zonectl review FILE`. The operator uses `zonectl withdraw FILE`, then `zonectl release FILE` with the reviewed retirement ID and Revision. The matching four POST endpoints use the same JSON. An on-hold response retains the claim. Inspect the reasons and the CacheUntil, LeaseUntil and HoldUntil times in UTC epoch seconds. A late lease or cached answer can extend the deadline. Release still requires fresh A and PTR observations at both the authority and the resolver for the original site and view. The fixture's restoration of synthetic data is part of the test.

Someone else can have a value beside one of ours. zonectl keeps it, and stops if the set changes before our value is removed. Afterwards the others may change or remove theirs, which no longer delays the release. If a foreign record stays at the reverse name, the release check names it, and no device gets that address until it is gone. A part that somebody has already removed by hand is passed over.

## Operator console rehearsal

To drive Chromium yourself from the terminal, follow the [interactive exercise](lab/EXERCISE.md). The exercise starts with a blank inventory. It keeps the browser inside the lab and gives you control of a real client, role changes and a reverse-update outage. The desk never applies a change or approves a revision on your behalf. On a fresh exercise site, `./lab/desk-test` checks the controls automatically with synthetic roles. Reserve a separate clean site for each participant.

The lab uses the embedded TypeScript console on the service container's loopback interface. No ports are exposed to the host. With a freshly built binary and no previous lab, use `./lab/run managed` and `./lab/browser journey`. Playwright launches isolated Chromium sessions and uses generated local bearer tokens for each role. This is an automated regression test. A human adoption trial is outstanding.

1. As the operator, select an address plan and **Preview**. Compare the expected address, current Kea lease and both answers. If data has expired, refresh it before making a decision. **Save observations** records the snapshot.
2. As the requester, open **Request a device**, supply the hostname, MAC, owner, reason and future retirement date. Review the held address in **Device changes**.
3. As the reviewer, expand the proposed change and check the four rows, revision and recovery actions. **Approve this revision** records the decision. An intervening provider edit may require reconciliation.
4. As the operator, **Apply approved change**. A partial result shows the pending step. After restoring connectivity, use **Check live state and retry** for the same plan. Stop if ownership or values have changed.
5. The device must receive and renew its lease. As the independent observer, submit the client JSON using **Verify observations**. Expand **View change history and observations** to check the renewal, reservation and both DNS paths.
6. As requester, give a reason and **Request retirement**. The reviewer checks the retained values and approves retirement. The operator withdraws only approved values. **Check and release if safe** rechecks lease and DNS evidence and releases the address if all conditions are met. Reuse requires a separate request.
7. **Export configuration** downloads live provider data, intent, ownership, history and exceptions. Keep the file private. It contains device identifiers. **Export history** downloads the local timeline alone.

`./lab/console` needs no lab. It opens the console in a browser without any network and gives it invented answers that are late, lost, refused or not JSON, a session that ends, a clock that differs, second clicks and lists of thousands of entries. It also checks the names of all controls, text contrast in the light and the dark theme, and a narrow screen. All browser tests use Chromium. Other browsers and real screen readers were not tried.

The [OpenAPI description](api/openapi.yaml) covers all local routes. `ruby api/check.rb` checks paths and local references. The CLI uses the same operations. Use `zonectl evidence ID` for a single change and `zonectl export` for the full JSON bundle.

## Turn an export into files for other software

`zonectl unpack` needs no server, token or network, so it still works after zonectl is gone. The directory must not exist yet. It and its files are readable only by you.

**Verify a handoff before unpacking it.** Follow the [offline verification guide](cmd/zoneproof/README.md) to check the detached signature against a public key obtained independently. Compare the reported tenant, site, view, subnet and zones with the site you expect. Stop if the signature or scope is wrong. Unpacking alone does not authenticate a download.

```sh
zonectl export > export.json
zonectl unpack export.json leaving
```

| File | Use |
| --- | --- |
| `REVIEW.txt` | Read this first. Check disagreements, provider observation times and the first ten historical lease intervals per server. It also explains how to load each file and what to rebuild separately. |
| `findings.csv` | What disagreed and how to check it. For records outside device changes, see how many values made it into the zone files. |
| `zones/ZONE.zone` | Standard zone files. BIND 9, NSD, Knot and PowerDNS (`pdnsutil load-zone`) can load them. The zone with your [blocked names](#block-or-allow-names-of-others) is among them, as a response policy zone (RPZ) for BIND 9, Unbound and PowerDNS Recursor. |
| `resolver/forward-zones.txt` and `resolver/allow-from.txt` | Only if the site has `Access` to its resolver. Which servers it asks, and which networks may ask it. PowerDNS Recursor reads them with `forward-zones-file` and `allow-from-file`. |
| `kea-dhcp4.json` or `kea-dhcp6.json` | The subnet with its pools, options, timers and reservations. Add the interfaces, lease database, control socket and hooks. |
| `plan.csv` | The address plan in the format that zonectl reads. |
| `networks.csv` | Only from the site that looks after the [network plan](#plan-networks-and-vlans). `zonectl network check` reads it again. |
| `domains.csv` | Only if the site has a [domain register](#track-domains-and-delegation). `zonectl register` reads it again. |
| `source-records.csv` | Only if another product owned the plan. Every record with its identifier, the addresses it held and the names of fields that were not read. Keep held addresses out of a new site's reservation range, because `plan.csv` cannot hold them. |
| `netbox/NN-NAME.csv` | Files for the import pages of NetBox 4. Import them in the order of their numbers. IPv4 only. |

In the CSV files, a text that a spreadsheet would run as a formula starts with an apostrophe. zonectl removes it when it reads such a file. NetBox does not, so `REVIEW.txt` names each one in the files for NetBox.

The export contains the whole history with every saved observation, so after some years it can have hundreds of megabytes and take some minutes. If it breaks off, the command ends with an error. Do not use a file from such a command. `zonectl unpack` refuses it as well.

Keys, signatures and records that a provider decides, such as aliases, are left out of the zone files. A signed zone must be signed again. NetBox needs a site, role and type for each device. The export has none, so the files use "Imported from zonectl" for them. Held single addresses become reserved addresses.

Never load these files into a second server while the old one still answers for the zone or serves the subnet. The files contain no leases, so an address without a reservation can still be in use.

`./lab/bind-rebuild` rebuilds an exported site on an empty BIND 9 server and an empty Kea, and a client gets its address and name from them. `./lab/netbox` ends by importing the files into an empty NetBox and reading the same plan back. `./lab/policy` starts a second resolver from nothing but these files, and it blocks and forwards the same names for a client.

## Management interruption and independent exit

Immediately after the second verified client is running, use `./lab/restart` to interrupt the local management process during renewal, then `./lab/export`. This creates private files `build/exit.json` and `build/exit.sha256`. The SHA-256 file checks accidental changes only. For signed bundles and history, use the [offline verification guide](cmd/zoneproof/README.md). After verifying the export, use `make clean-lab` and `./lab/restore` to reconstruct the synthetic serving configuration and recheck printer-08. The new control database starts blank. Prior events and ownership remain in the bundle. The new lease store starts empty only because the previous disposable network has been destroyed. Do not use the lab procedure for recovering a live network.

Only the lab profile can be restored. It covers two zones, A, PTR, TXT, SOA, NS, one IPv4 subnet and MAC reservations with its timers and resolver options. Disabled records and record comments stop the restore. Other provider-specific settings, signing state, hooks, credentials, active lease migration and approval history import require separate work. No launch, recovery or human qualification is claimed beyond the recorded tests.

## When DHCP updates DNS

[ISC Kea D2](https://kea.readthedocs.io/en/kea-2.2.0/arm/ddns.html) handles DNS changes requested by Kea when a lease changes. Check **Who updates DNS?** and the Kea subnet source. This adapter treats an enabled `dhcp-ddns.enable-updates` switch as a competing writer across the site, even if individual clients or scopes suppress updates. Missing policy stops the subnet read. A fresh read is required at each managed change. Do not give a static writer authority over these zones while D2 can write them.

Review the active lease, the name and reverse answers at the authority and resolver, and the DHCID ownership record. A configured sender alone says nothing about delivery. For lease-driven records the signed update and its key belong to the serving engines. Exports flag the separate work needed for D2, its policy and active clients. The simple static restore refuses these exports.

In the disposable fixture, [PowerDNS update permissions](https://doc.powerdns.com/authoritative/dnsupdate.html) require the service guest's address and its per-zone TSIG authorization. The guest generates a temporary key inside the lab. D2 receives lease events only over guest loopback. No host key or control socket is required. After the base lab image has been built and the previous lab removed, run the following on a machine with Ruby and the browser dependencies.

```sh
docker build --pull=false -t zonectl-lab:ddns-2.2.0-6 - < lab/Dockerfile.ddns
make lab-bin tenant-test-bin
./lab/run ddns
./lab/ddns
make clean-lab
```

After enabling D2, the exercise checks an earlier static proposal and a new request. It stops D2 and checks that a client can acquire and renew a lease while both lookups report missing names. The lab configures [Kea updates on renewal](https://kea.readthedocs.io/en/kea-2.2.0/arm/dhcp4-srv.html) so that a later renewal can trigger publication after recovery. Check the actual answers on both paths. The test checks DHCID, client shutdown, lease reclamation and deletion of both automatic records. It compares the resolver with the authority and preserves unrelated A and TXT values. The 30-second lease can leave an answer cached for about ten minutes. Look at the TTL observed at lookup. If the resolver disagrees with the authority, keep the address on hold and repeat both lookups at the suggested time. If the discrepancy persists, check the resolver's forwarding, view and cache policy. After a terminal interruption during the final cache wait, use `./lab/ddns-expiry` on the same site. Do not restart or flush the resolver to shorten the test.

## Check site API responses

Use [the OpenAPI document](api/openapi.yaml) for field names and types. Each JSON action requires one complete object with the exact fields for that action. A revision contains 64 lowercase hexadecimal characters. The retirement reason belongs only to the initial retirement request. Use `ruby api/check.rb` to check route declarations and the action input shapes. On a new managed or exercise lab, `./lab/contract` checks malformed CLI requests and unchanged history. Test a local export with `ruby api/response.rb export < build/exit.json`, or pipe an inventory response to `ruby api/response.rb inventory`. These checks cover known fields and basic types. Check signatures separately with zoneproof.

## Check both Kea servers

These exercises only read a pair. [Changes on a pair](#look-after-a-redundant-pair-of-dhcp-servers) have their own rehearsal. A filter lets through config-get, status-get and lease4-get-all for the selected subnet. On a clean site with the base image already built, run:

```sh
docker build --pull=false -t zonectl-lab:ha-2.2.0-6 - < lab/Dockerfile.ha
make lab-bin
./lab/run ha
./lab/ha-setup
./lab/client discrepancy
./lab/browser ha
./lab/ha-observer
./lab/ha-maintenance
./lab/ha-outage
make clean-lab
```

The client bridge connects only two private Ethernet tunnels. A separate point-to-point link carries peer traffic. A labelled Docker volume holds only the filtered Unix socket of the second server. The guest with zonectl mounts that volume read-only. This is a single-host exercise. The agents of the two servers use cleartext HTTP on the private peer link. Do not extend that link beyond these disposable guests.

In **DHCP peer coverage**, check both roles, states, the devices that each server answers, and the lease counts. The API returns one server in Snapshot.Network and the other one in Snapshot.Peer. The comparison covers the settings of the subnet, reservations and the address, MAC, times and state of each lease. Servers may differ for a minute about a lease that just changed. What one server last heard of the other can be a heartbeat old, so it does not count. A missing or inconsistent peer stops export and allocation. Exports include both observations and name the manual recovery work.

The observer test hides the read socket of the second server, verifies renewal and restores observation. The maintenance test verifies both roles before stopping the primary DHCP process. It checks an existing lease and a new client on the standby before restarting the primary and comparing the lease stores.

The outage test stops the primary DHCP process without warning the standby. Two new clients retry on the private bridge. They must acquire distinct addresses and renew on the standby. Export stays blocked while the primary is unavailable. The test restarts the primary and compares the lease stores again. Host loss and network partitions require separate tests.

## Try the newer PowerDNS and Kea servers

For Linux arm64, build the IPv4, dual-stack and relay images in that order. This test installs eight checksum-pinned provider packages. It translates the lab's relative record names for PowerDNS 5 and uses the Recursor's own converter for the lab configuration. Provider reads and changes still use the live service interfaces. Start with empty lab names and a clean build directory.

```sh
docker build --pull=false -t zonectl-lab:bookworm lab
docker build --pull=false -t zonectl-lab:dual - < lab/Dockerfile.dual
docker build --pull=false -t zonectl-lab:relay4-4.4.3-p1-2 - < lab/Dockerfile.relay
docker build --pull=false -f lab/Dockerfile.current -t zonectl-lab:current lab
make lab-bin
(
  set -e
  export ZONECTL_LAB=current
  ./lab/run managed
  ./lab/run verify
  ./lab/execute interrupt
  ./lab/cold
  ./lab/client printer
  ./lab/attest
  ./lab/retire
  ./lab/reuse
  ./lab/export
  ./lab/run clean
  ./lab/restore
  ./lab/run verify
  ./lab/run clean
)
```

Kea can acknowledge an early renewal with the time left on the existing lease. For example, a device seven seconds into a 30-second lease may receive 23 seconds. The expiry stays the same. Compare the recorded expiry with the client report before assuming that the lease was extended. See [Kea lease caching](https://kea.readthedocs.io/en/kea-3.2.1/arm/dhcp4-srv.html#lease-caching).

The restore imports the IPv4 lab plan, reservation settings and records into empty servers. PowerDNS 5 sets a serial update policy on new zones. The restore fixture clears it before import so both SOA serials must match the export exactly. Keep the original history and review the exclusions printed by the restore. This exercise covers one host, one site and a stock ISC client. It does not qualify a production migration.

For a separate Kea 3.2.1 hot-standby rehearsal, use the same image on three fresh guests. Each peer listens for heartbeats on its private link. The HTTPS control-agent fixture above requires Kea 2. Run the following from the project root.

```sh
(
  set -e
  export ZONECTL_LAB=current
  ./lab/run ha-managed
  ./lab/run verify
  ./lab/ha-setup hot-standby 1000
  ./lab/client discrepancy
  ./lab/ha-changes
  ./lab/run verify
  ./lab/run clean
)
```

The test interrupts management between the two servers, counts accepted updates, renews the reserved address with each peer offline in turn and waits for both leases before releasing the address. An early reply that keeps the previous expiry never counts as a full renewal. The two servers share one physical host. Rehearse actual host and link loss separately.

## Relay and class-specific DHCPv4 options

Build the dual image below first. The relay derivative adds the Debian ISC relay 4.4.3-P1-2 with automatic startup disabled. Use a clean lab.

```sh
docker build --pull=false -t zonectl-lab:relay4-4.4.3-p1-2 - < lab/Dockerfile.relay
make lab-bin
./lab/run relay
./lab/relay
./lab/browser relay
make clean-lab
```

The three private guests are a server, a router running dhcrelay and a station. The server uses UDP for relayed requests. The client segment 192.0.2.0/24 reaches Kea over the private 198.18.0.0/30 transit link. The guest hook installs only specific routes to the lab DNS and DHCP addresses. No guest default route is installed.

A client in the LabPrint class receives its MAC reservation, subnet router and DNS options and a class-specific NTP address. With the relay stopped, this client still has a route for unicast renewal. A second client on the same segment must wait for the relay before it can discover a server. Its dynamic lease lacks the NTP option. These results describe the two observed clients. An option in configuration cannot prove that other clients received it.

Review **DHCP relay and client policy** or the Relays, Classes and Options fields in the saved network snapshot. The connector shows selected options, with subnet values replacing inherited global ones. It omits classification expressions and unrelated option contents. Configuration export flags relays and classes for manual migration, and the synthetic restore refuses these profiles.

A class that only adds options does not stop device changes. The approver sees its name in the plan, because zonectl does not evaluate class tests. Any setting that can keep Kea from serving a reserved device as planned blocks new devices, and the refusal names it:

- `reservations-in-subnet` is off, or an older `reservation-mode` ignores the subnet's reservations
- `host-reservation-identifiers` leaves out the MAC address, or the DUID for DHCPv6
- `client-class`, or `client-classes` in Kea 3, limits the subnet, its shared network or one of its DNS options to some clients
- a class named `DROP` or `REJECT`
- a class that sets lease times or anything zonectl does not know
- a class that sets DNS servers or a domain name which the subnet itself does not set

### Change a relayed subnet

Kea cannot show whether a relay works, so verify each change with a client on the far side of it. To rehearse the full lifecycle through the stock relay, run the following on a clean lab.

```sh
./lab/run relay-managed
./lab/relay-managed
./lab/run clean
```

The device behind the relay leases, renews and verifies its address, keeps renewing while the relay is down, and is later replaced by a second device on the same address. Before that, the lab switches on settings that keep Kea from serving a reserved device, shows the effect on a real client and checks that zonectl refuses new devices.

For DHCPv6, run `./lab/run relay-managed` and then `./lab/ipv6 relay` on another clean lab. A DHCPv6 client normally renews through the relay, so a relay that stays down past the lease time costs the device its address.

## Dual-stack observation

Build the IPv4 image first. Then run `docker build --pull=false -f lab/Dockerfile.dual -t zonectl-lab:dual lab`. From a clean lab use `make lab-bin`, `./lab/run dual`, `./lab/dual`, `./lab/browser dual` and `make clean-lab`. The second image adds Kea DHCPv6 2.2.0-6. Only the private ddi0 tunnel carries DHCPv6. No router advertisement daemon runs. The harness adds an on-link route for the IPv6 resolver inside the client container.

Use `zonectl dhcp6` or GET /v1/dhcp6 on the explicitly configured site. The browser shows the same leases after connecting or reloading. Check Source.Problem and Source.Expires. Lease entries distinguish addresses (IA_NA) from delegated networks (IA_PD). No raw DUIDs are included. This adapter is read-only. It requires a dedicated subnet and a separately scoped prefix delegation pool. No redundant authority, relay or v6 management is included yet. The IPv4 configuration export does not reproduce the DHCPv6 service.

Use `zonectl dhcp6 2001:db8:7100::42` or `/v1/dhcp6?q=2001%3Adb8%3A7100%3A%3A42` to find the enclosing delegation. An aligned prefix finds overlapping addresses and networks. In the browser, enter an IPv6 address or prefix and choose **Check DHCPv6**. A matching network identifies the route to investigate. It cannot establish whether a downstream device is present. Delegations.Total is a decimal string for the configured pool size. Active and Other count valid active delegations and remaining IA_PD records for that entire pool at observation, independent of filtering. The counts are withheld when coverage is unreliable. Do not allocate from an apparent gap.

### Exercise a host behind the requesting router

Start with an empty lab and the dual image. Run these commands in order.

```sh
./lab/run routed
./lab/dual
./lab/prefix
./lab/browser dual
./lab/observer6
make clean-lab
```

The routed fixture enables IPv6 forwarding inside the DHCP client container and adds a second point-to-point GRETAP link to a third private namespace. All three guests must have no published ports or default route. After fresh readback of the renewed delegation, the lab assigns a static address inside that /64 on the downstream segment and only the routes needed for a resolver query. It checks denial, temporarily permits the exact prefix at the isolated recursor, checks through another renewal, then revokes access. The observer test suspends the read-only control socket and confirms serving continues while management reports missing data. This is a static routing exercise. Router advertisements and automatic route distribution are outside this test.

## DNSSEC validation and key publication

On the isolated dual-stack fixture after `./lab/dual`, run `./lab/dnssec`, `./lab/rollover`, then `./lab/browser signed`. The lab creates a separate signed.test parent and edge.signed.test child in PowerDNS, with an independent validating resolver anchored at the synthetic parent. DNSSEC material stays in those engines' disposable storage. No public delegation or host resolver changes. The local signed test has a different view and explicit trust anchor from the initial unsigned lab.test demonstration.

`zonectl validation` and GET /v1/validation report parent DS tags, child public keys, matching SHA-256 delegations, A signature tags and the trusted resolver's authenticated result. The check is for one configured name, answer, view and time. A matching tag alone is insufficient. If the chain is incomplete or validation fails, hold promotion, inspect both authoritative servers and restore the last verified parent DS when still valid. Never disable validation to proceed. The isolated harness tests a wrong parent DS and recovery, followed by a two-key overlap and retirement. It waits for the serving engine to publish the replacement before measuring the DNS cache window. This harness operates the engine directly. For key changes under approval, see [Sign a zone and replace its key](#sign-a-zone-and-replace-its-key).

The local observer follows the [PowerDNS Recursor trust-anchor interface](https://docs.powerdns.com/recursor/lua-config/dnssec.html) and [PowerDNS Authoritative signing guidance](https://doc.powerdns.com/authoritative/dnssec/operational.html).


## Check a secondary DNS server

Set the optional `Secondary` field in the read-only profile to a distinct authorized IP and port. Preview and refresh query the SOA of both configured zones and compare the selected A and PTR answers, including TTLs, at the primary and secondary. Inspect `Snapshot.Replication` and `Findings` in the CLI or API, or **Authoritative DNS replication** in the console. A missing SOA appears as unavailable. Zero is a valid serial. If an answer, serial or view differs, check publication and transfer state before authorizing work. The check is limited to the selected names and observation time.

On a fresh isolated lab run `./lab/run replicas`, `./lab/client discrepancy`, `./lab/browser replicas`, `./lab/replicas`, then `make clean-lab`. The fixture uses [PowerDNS primary and secondary operation](https://doc.powerdns.com/authoritative/modes-of-operation.html) and [transfer access controls](https://doc.powerdns.com/authoritative/settings.html#allow-axfr-ips). The primary permits transfers only from 192.0.2.12. The secondary uses its own SQLite database with notifications disabled for controlled retrieval. The disposable fixture changes the primary record and serial while the secondary is stale. The CLI must refuse a new claim and a configuration export until the secondary catches up. The client then queries the secondary directly with the primary stopped. This single-container test covers process loss.

### Manage a site with a second name server

Set `Secondary` in the site profile to the literal address and port of the second name server. zonectl writes only to the primary. After each DNS write it waits up to eight seconds for both zones to have the same serial on both servers, and it compares the answers of both before it continues. If the second server stays behind, the change stops with a message and can be repeated later.

For PowerDNS this needs two settings. Without the first one, the second server never notices an edit made through the API.

- Set `SOA-EDIT-API` on both zones, for example `pdnsutil set-meta example.org SOA-EDIT-API DEFAULT`. Zones created through the PowerDNS API already have it. Zones created with `pdnsutil` do not.
- Notify the second server and protect the transfer with a key: `pdnsutil activate-tsig-key example.org KEYNAME primary` on the first server and `secondary` on the second one.

If your DHCP server offers several DNS servers, the `Resolver` of the site must be one of them. A client report must then name the same servers in the same order. The domain name or search list of the client must equal the one in Kea. It can differ from the zone in which the device is published.

On a clean lab with the image from `lab/Dockerfile.ha`, run `./lab/run transfers`, then `./lab/transfers`. The second name server and resolver run in another guest. The exercise makes, verifies and withdraws one change, refuses unsigned and wrongly signed transfers, stops the primary name server and then freezes the whole first guest while a client keeps resolving names.

## Explain a name in two DNS views

Configure an optional `Views` array in the site profile. Each entry authorizes one owner name and a specific pair of observers. This example expects different addresses for the same host.

```json
[
  {"Name":"internal","Owner":"plotter.lab.test.","Expected":"192.0.2.46","Authority":"192.0.2.10:5300","Resolver":"192.0.2.10:53"},
  {"Name":"guest","Owner":"plotter.lab.test.","Expected":"192.0.2.48","Authority":"192.0.2.13:5300","Resolver":"192.0.2.13:53"}
]
```

Use `zonectl views`, GET /v1/views or **DNS views** in the console. Check each authority first. A wrong published address needs a zone review. If only the resolver differs, check its policy and forwarding, and repeat the query after the displayed interval. A previous positive answer can last until its TTL expires. For a negative answer with an SOA, zonectl uses the smaller of the SOA TTL and MINIMUM per [RFC 2308 section 5](https://www.rfc-editor.org/rfc/rfc2308.html#section-5). Local cache limits may shorten that interval. A cache deadline does not guarantee convergence. Reload for a fresh result.

Run `./lab/run views`, `./lab/client discrepancy`, `./lab/views` and `./lab/browser views` on a fresh isolated fixture. Use `make clean-lab` afterward. The fixture uses two source addresses in one client namespace, two separate authorities, two [source-restricted recursors](https://docs.powerdns.com/recursor/settings.html#allow-from) and one synthetic zone. It checks that the views differ, denies cross-view recursion, then demonstrates an old positive answer and a cached NXDOMAIN after publication. The guest recursor uses the record cache with the packet cache disabled. The probes run at the site, with separate dig checks in the client namespace. This read-only profile covers single IPv4 A expectations. It grants no serving policy write access.

## Size, speed and failures

[This page](lab/LOAD.md) says how many sites, devices and people zonectl was built and tested for, how fast it has to be, and how long it may take to recover when a program, a database, a line or a computer fails. The labs measure all of it and fail if a target is missed.

## Build and test

Use Go 1.26, Node with npm and Docker with support for isolated internal bridges. Run `npm --prefix web ci`, `make check lab-bin`, and `./lab/db-test`. The database check has no network. The lab image build uses package repositories. Run `docker build -t zonectl-lab:bookworm lab`, then `./lab/run` on Linux containers of the build machine's architecture. Check isolation with `./lab/run verify`. Remove disposable lab resources with `make clean-lab`. No host ports are published.

The API listens on 127.0.0.1 port 8771 in the service namespace. Use a protected local token file with `ZONECTL_TOKEN_FILE`. Commands are `zonectl inventory`, `zonectl preview plan.csv`, `zonectl refresh plan.csv` and `zonectl history`. Preview compares a CSV with live providers. Refresh records a snapshot in PostgreSQL. The fixture in lab/plan.csv is synthetic.

Each site covers one subnet, its zone, a reverse zone that contains it and any [further zones](#look-after-further-zones). The subnet is IPv4 from /16 to /30, or IPv6 from /48 to /124. See [Run several sites](#run-several-sites) for shared Kea servers. Management access to the local Kea socket and PowerDNS API is privileged even when using read-only commands.

zonectl has only been tested in isolated labs so far, and never in the network of a customer. Begin with reading. Try every kind of change on a small network before you rely on it.

For an offline Linux evaluation see the [package and rollback guide](packaging/README.md). Run `make bundle` for the tarball or `make deb` for the Debian package after building the lab image. Test installation and removal with `./lab/package`. The package only contains the management tools and operator materials.

## License

The zonectl core is source-available under the [Business Source License 1.1](LICENSE). You may run it in production free of charge. There is no license key, no account and no limit on addresses, zones, sites or users.

You need a commercial license from certctl LLC only to offer zonectl to others as a hosted or managed service, or to build it into a product for DNS, DHCP or IP address management. One-off setup work for a customer is allowed. Keep the zonectl name and logos visible.

Each release becomes available under the Mozilla Public License 2.0 four years after its publication. The [Terraform provider](terraform/README.md) has that license from the start. Dependencies keep [their own](NOTICE). The text in [LICENSE](LICENSE) is binding, not this summary.
