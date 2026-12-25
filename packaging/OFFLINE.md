# Install zonectl without internet access

This bundle holds one release for one processor type: a Debian package, a plain archive, a container image, a Helm chart, a component list (SBOM), build metadata and a provenance statement. It does not hold PostgreSQL, PowerDNS, BIND, Kea or Kubernetes. Get those from your operating system's offline mirror. zonectl needs no account, license server or telemetry.

## Check it first

Get the release public key on another path than this bundle, for example from a colleague or an earlier release. Someone who changed the bundle could also have changed the script or this page inside it. So type these two commands yourself, in the bundle's folder:

```sh
openssl pkeyutl -verify -pubin -inkey /path/to/zonectl-release.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum --strict -c SHA256SUMS
```

The first must print `Signature Verified Successfully`. After that you can trust `sh ./verify /path/to/zonectl-release.pub`, which also reports files that are not in the list.

Stop if any of these fails. A valid signature shows who released the files and that nobody changed them. It does not show that the software is free of faults.

## Install

Choose one form.

- **Debian 12 or compatible:** `dpkg -i zonectl.deb`
- **Other Linux with systemd:** `tar -C / --no-same-owner -xzf zonectl-linux.tar.gz` as root
- **Any Linux, without a service:** extract the same archive into an empty folder
- **Container:** `docker load -i zonectl-image.tar`, then use the image ID that `provenance.json` names
- **Kubernetes:** load the image on each node, then install the chart in this bundle with `helm install`

The guides are part of the package and of the archive. To read them before you install anything, unpack them here:

```sh
tar -xzf zonectl-linux.tar.gz usr/share/zonectl
```

Below `usr/share/zonectl` you find the operator guide `README.md` and the license, `packaging/LINUX.md` to [run zonectl on a Linux server](LINUX.md) and `packaging/helm/README.md` for [Kubernetes](helm/README.md).

## Upgrade and go back

1. Check the new bundle. Keep the old bundle and its key.
2. Freeze changes, wait until no change is in progress, and stop zonectl. DNS and DHCP keep working.
3. Back up the database, the site configuration and the credential files.
4. Install the new form over the old one.
5. Bring the database up to date as its administrator, before the new version starts: `zonectl update-sql | psql -X -v ON_ERROR_STOP=1 -d zonectl`. This is safe to repeat, and the earlier version still works with the result.
6. Start zonectl and compare the history with the one from before.

To go back while the database schema is unchanged, stop zonectl and install the old form again. If the release notes name a schema change, restore the backup from step 3 as well, and compare live DNS and DHCP with the history before you allow changes.

## Remove

Stop zonectl, then use `dpkg -r zonectl`, delete the folder, remove the image, or run `helm uninstall`. The database, its logins, the configuration, credentials, DNS and DHCP servers stay as they are. [Remove](LINUX.md#remove) says how to delete the rest.
