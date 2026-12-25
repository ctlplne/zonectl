# zonectl on Kubernetes

The chart runs zonectl management in your cluster: one Deployment with one pod, and a NetworkPolicy. DNS and DHCP servers stay where they are. They keep working while management is upgraded, moved or removed.

- The API and the console listen only inside the pod. The chart creates no Service, Ingress, service account or role binding. People reach zonectl through `kubectl port-forward` or `kubectl exec`, so protect these rights like the operator role itself.
- The pod runs without root, without added rights and with a read-only file system. It has limits for memory, and Kubernetes restarts it if the program stops answering. An outage of the database does not restart it.
- The NetworkPolicy lets the pod reach its database and the exact addresses that you list. Everything else stays closed, including DNS and the Kubernetes API. It only works with a network plugin that enforces policies.
- The database and all credentials are yours. The chart neither creates nor removes them.

## What was tested

`./lab/helm-live` runs the following on Kubernetes 1.37.0 with one control plane node and two worker nodes, without any route to the internet:

- PostgreSQL 16 with TLS in the same namespace, sign-in through Keycloak over TLS, and a branch with real PowerDNS, Kea and a real DHCP client. The branch is outside the cluster and has [a worker](../../README.md#manage-remote-sites).
- Installing an earlier release, publishing a device with three people, upgrading, moving management to another node, rolling back, removing and installing again.
- Switching off the node under management. Kubernetes starts it on another one after about two minutes, one of which the chart allows for a short disturbance.
- The client's name and lease are watched the whole time.

`./lab/helm` covers one node, a changed database schema, an upgrade that fails, a database outage, the console through `kubectl port-forward`, and connections that the policy must block.

Not tested: other network plugins, managed cloud clusters and databases, several replicas (the chart runs one), and Pod Security admission beyond the settings above.

## Build the chart

Run `make image` and `make chart`. They need Docker, Helm, Ruby and Python 3, and no cluster. Then check the files:

```sh
(cd build/chart && sha256sum -c SHA256SUMS)
```

The chart never pulls an image. Copy the image to every node that may run the pod, with your own registry mirror or importer, and note its manifest digest there. It can differ from the image ID that Docker shows. Keep the previous image, chart and checksums for a rollback.

## Prepare the namespace

1. **Database.** Apply `zonectl schema` to an empty PostgreSQL database and give the login `zonectl_runtime` a password. Use TLS. The pod cannot ask a DNS server, so the certificate needs the numeric address that you connect to, or a name that you list under `hosts`.
   - In the same namespace, its pod needs the labels `app.kubernetes.io/name=postgresql` and `app.kubernetes.io/instance=NAME`. Set `databasePort` if the pod does not use 5432.
   - Anywhere else, such as a managed database, leave `postgresInstance` out and list its address and port under `destinations`.
2. **Site configuration.** Create it with `zonectl init`, and keep the token files for people and programs outside the cluster.
3. **Secret.** Create one Secret with your secret manager. It needs three keys:
   - `server.json`: the site configuration.
   - `database`: the connection string for `zonectl_runtime` in one line, for example `host=10.0.0.5 user=zonectl_runtime password=SECRET dbname=zonectl sslmode=verify-full sslrootcert=/etc/zonectl/db-ca.crt`. The pod reads it from a file, not from its environment.
   - `db-ca.crt`: the certificate authority of the database.
4. **Values.** Never put a credential in this file.

```yaml
image: {repository: registry.example/zonectl, digest: "sha256:..."}
siteSecret: zonectl-site-v1
postgresInstance: NAME
```

For organization sign-in, webhooks or a ticket system, name the further keys of the Secret, the addresses that management may reach, and their host names:

```yaml
files: [login-secret, login-ca.crt]
destinations: [{cidr: 192.0.2.80/32, port: 443}]
hosts: [{name: id.example.com, address: 192.0.2.80}]
```

The image contains no certificate authorities. For a service with a public certificate, such as Microsoft Entra ID or Route 53, add a file with the authorities that you trust to the Secret and name its key in `caBundle`. On Debian, `/etc/ssl/certs/ca-certificates.crt` is such a file. For your own authority, the `CAFile` of each service is enough.

Management in a cluster usually cannot reach the sites' servers, and it does not need to. Set `"Remote": true` for each site and run a worker beside its servers. The workers need a way to the database, and nothing else in the cluster.

## Install and use

```sh
helm template bench "$CHART" -f values.yaml
helm install bench "$CHART" -n "$NS" -f values.yaml --wait
kubectl -n "$NS" exec -i deployment/bench-zonectl -- /usr/bin/zonectl --token-stdin overview < operator.token
cat operator.token plan.csv | kubectl -n "$NS" exec -i deployment/bench-zonectl -- /usr/bin/zonectl --token-stdin preview -
```

The token goes through standard input, so it does not appear in a process list. Do not use a terminal (`-t`) that records its input.

For the console, open the same port on your computer and then `http://127.0.0.1:8771/`. Any other port or address is refused:

```sh
kubectl -n "$NS" port-forward deployment/bench-zonectl 8771:8771
```

If the pod does not become ready, read its log with `kubectl logs`. It names the cause, for example a wrong address or login of the database.

## Upgrade

1. Save the database and the site configuration.
2. Bring the database up to date with `zonectl update-sql` of the new version. The running version continues to work.
3. Upgrade management:

```sh
helm upgrade bench "$CHART" -n "$NS" -f values.yaml --wait
```

4. Update the workers, one site after the other. Management works with workers of the earlier version meanwhile. If a worker is too old for a new function, zonectl says so and changes nothing.

Management is away for the time that the new pod needs to start. Clients notice nothing. If the new pod does not become ready, `--wait` ends with an error and management stays away until you [go back](#go-back). A changed Secret needs a new name in `siteSecret`, or the pod keeps the old one.

## Go back

Roll back management first and the workers later. An earlier version of management works with newer workers and with the updated database:

```sh
helm history bench -n "$NS"
helm rollback bench REVISION -n "$NS" --wait
```

If the earlier version cannot use the updated database, restore the backup from before the upgrade, and follow [Restore zonectl from a backup](../../README.md#restore-zonectl-from-a-backup) to compare it with the live servers.

## Remove

```sh
helm uninstall bench -n "$NS" --wait
```

The database, the Secret and everything at the sites stay. Install the chart again with the same database, and management continues with its full history.
