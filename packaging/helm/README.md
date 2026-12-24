# Disconnected Helm evaluation

The chart installs one zonectl management Deployment and a NetworkPolicy. Its operator API binds only to pod loopback. The chart creates no Service, Ingress, service account, role binding, database, DNS or DHCP server. Start with an empty, read-only site. This is a local evaluation recipe. Live cluster qualification and release provenance are pending.

## Build without a cluster

Use Helm, Ruby with YAML support and Python 3. Run `make chart` and verify `(cd build/chart && sha256sum -c SHA256SUMS)` against a separately trusted manifest. Check the archive named in SHA256SUMS. The builder sets KUBECONFIG to the null device, lints, renders and tests both the staged chart and packaged archive. The test uses an invalid-for-deployment placeholder digest. The version includes the source revision. Keep the previously installed chart, image and checksum manifest for recovery.

## Prerequisites for an isolated exercise

Use a dedicated, disconnected Kubernetes environment with a policy-enforcing network plugin. Verify its isolation, local execution channel and the absence of other policies granting unwanted access. No default context, port forwarding, host mounts, shared networks or customer data. Copy the verified image to each eligible node using the environment's approved offline importer. Confirm that the runtime resolves its exact repository and OCI manifest digest. A Docker configuration ID may differ. Pulling is disabled.

Prepare PostgreSQL separately with the zonectl schema and a protected runtime login. Its pod must be in the same private namespace with labels `app.kubernetes.io/name=postgresql` and `app.kubernetes.io/instance` equal to the chosen postgresInstance. Only TCP 5432 to matching pods is allowed by this chart. Verify routing and TLS for the actual CNI and database endpoint. Use a numeric address with a matching certificate IP SAN since this policy omits DNS egress.

Create the site with `zonectl init` using the blank evaluation profile. Retain private role files separately. With an approved secret manager, provision one existing Secret in the namespace. It has three required keys.

- `server.json` contains the generated read-only configuration and role digests.
- `db-ca.crt` is the public CA for the database endpoint.
- `database` is the protected connection string for zonectl_runtime with `sslmode=verify-full` and `sslrootcert=/etc/zonectl/db-ca.crt`.

Do not put credentials in Helm values. Make a private values file outside the checkout with the non-sensitive fields `image.repository`, `image.digest` (sha256 plus its colon and 64 lower-case hex digits), `siteSecret` and `postgresInstance`. The image reference must omit a tag. The schema rejects missing values and unknown options.

Three optional lists cover organization sign-in and webhooks. `files` names further keys of the Secret to place in `/etc/zonectl`, such as `login-secret`. `destinations` names single addresses and ports that management may reach. `hosts` gives them names, because the pod cannot ask a DNS server. Everything not listed stays blocked:

```yaml
files: [login-secret]
destinations: [{cidr: 192.0.2.80/32, port: 443}]
hosts: [{name: id.example.com, address: 192.0.2.80}]
```

For sites in other places, run management here with `"Remote": true` for each site and a worker beside each site's servers. The chart itself does not run workers.

## Exercise and removal

Only inside the verified guest, set CONTEXT and NS to its dedicated context and namespace, CHART to the verified archive path and VALUES to the settings file. Inspect the rendered resources and confirm that writes are fenced before installation.

```sh
helm template bench "$CHART" -f "$VALUES"
helm install bench "$CHART" --kube-context "$CONTEXT" -n "$NS" -f "$VALUES" --wait
kubectl --context "$CONTEXT" -n "$NS" exec deployment/bench-zonectl -- /usr/bin/zonectl ready
kubectl --context "$CONTEXT" -n "$NS" exec -i deployment/bench-zonectl -- /usr/bin/zonectl --token-stdin inventory < private/operator.token
cat private/operator.token plan.csv | kubectl --context "$CONTEXT" -n "$NS" exec -i deployment/bench-zonectl -- /usr/bin/zonectl --token-stdin preview -
```

Use a trusted non-recording input channel without a TTY. Restrict pod execution to trusted administrators. The preview should show unavailable serving sources in this standalone evaluation. Readiness tests only the management database. The operator API does not expose a console outside the pod.

Before a change save history, the database and site configuration, and rehearse the schema transition in isolation. Preload the new digest and update the settings. Use `helm upgrade bench "$CHART" --kube-context "$CONTEXT" -n "$NS" -f "$VALUES" --wait`. Recheck readiness and history. A changed Secret needs a new versioned name to replace the pod. The single replica is stopped during replacement.

For a compatible database, verify the prior image is still preloaded and the original Secret is available. Use `helm rollback bench "$REVISION" --kube-context "$CONTEXT" -n "$NS" --wait` with the recorded earlier release revision. For an incompatible migration, first restore the matching backup under a write fence and reconcile intervening activity. Verify history and ownership before continuing. Remove only the release with `helm uninstall bench --kube-context "$CONTEXT" -n "$NS" --wait`. Check that the independent PostgreSQL database and separately owned Secret remain. Leave credentials, backups and serving state under site control.
