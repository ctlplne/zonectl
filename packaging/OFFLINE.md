# Install zonectl without internet access

This bundle holds one release for one processor type: a Debian package, a plain archive, a container image, a Helm chart, a component list (SBOM), build metadata and a provenance statement. It does not hold PostgreSQL, PowerDNS, BIND, Kea or Kubernetes. Get those from your operating system's offline mirror. zonectl needs no account, license server or telemetry.

## Check it first

Get the release public key and these instructions through a separate channel, for example from a colleague or an earlier release. Keep the key outside the bundle. Someone who changed the bundle could also have changed the script or the copy of this page inside it.

Use an ordinary Linux account with tar, OpenSSL 3 and GNU sha256sum. If you received the outer tar file, replace the example path and unpack it into a new private directory. Skip this step if you are already in the directory containing `SHA256SUMS`.

```sh
bundle=/path/to/zonectl-offline-VERSION-ARCH.tar
work=$(mktemp -d "$HOME/zonectl-transfer.XXXXXXXX") &&
  tar -C "$work" --no-same-owner -xf "$bundle" &&
  cd "$work"/zonectl-offline-*
```

Stop on any failure. In the directory containing `SHA256SUMS`, substitute the trusted key's location and run these commands yourself.

```sh
key=/path/to/zonectl-release.pub
openssl pkeyutl -verify -pubin -inkey "$key" -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum --strict -c SHA256SUMS
```

Look for `Signature Verified Successfully` and an `OK` for each file. Stop on any error. Now run `sh ./verify "$key"` to check for unexpected files as well. Leave the bundle directory unchanged so that you can verify it again.

The signature ties the file list to the trusted key. Checksums tell you whether the files match that list. These checks cannot tell you whether the software is free of faults.

## Read the guides before installing

From the same directory, unpack the guides into a separate temporary folder. Extracting here would add a directory named `usr` to the bundle and cause the next verification to fail.

```sh
guides=$(mktemp -d /tmp/zonectl-guides.XXXXXXXX) &&
  tar -C "$guides" --no-same-owner -xzf zonectl-linux.tar.gz usr/share/zonectl &&
  echo "$guides/usr/share/zonectl"
```

The printed directory contains `README.md`, `LICENSE`, `packaging/LINUX.md` and `packaging/helm/README.md`. You can delete the temporary folder when you finish reading. Run `sh ./verify "$key"` again before installation.

## Install

Choose one form.

- **Debian 12 or compatible:** `dpkg -i zonectl.deb`
- **Other Linux with systemd:** `tar -C / --no-same-owner -xzf zonectl-linux.tar.gz` as root
- **Linux without a service:** use the unprivileged installation below
- **Container:** `docker load -i zonectl-image.tar`, then use the image ID that `provenance.json` names
- **Kubernetes:** load the image on each node, then install the chart in this bundle with `helm install`

### Install without root

Choose a new directory outside the bundle. Run the installed file checks from the root of the extracted tree. The final command displays help without starting a service.

```sh
prefix="$HOME/zonectl"
mkdir -m 700 "$prefix" &&
  tar -C "$prefix" --no-same-owner -xzf zonectl-linux.tar.gz &&
  (cd "$prefix" && sha256sum --strict -c usr/share/zonectl/SHA256SUMS && usr/bin/zonectl help)
```

If the directory already exists, choose an unused name and repeat with the new prefix. Keep the database, site configuration, credentials and backups outside this installation directory.

## Upgrade and go back

1. Verify the new bundle. Keep the verified previous bundle, key and settings. Rehearse the upgrade on a restored copy.
2. Finish or cancel open changes, freeze new work and stop management and its workers. DNS and DHCP keep serving independently.
3. Back up the database, site configuration and credential files. Keep provider writes fenced.
4. Install the new package or replace the image or chart. For a private tar installation, repeat the installation above with a new prefix such as `$HOME/zonectl-next`. Keep the previous directory intact.
5. Before starting management, have the database administrator apply the upgrade SQL from the **new** executable. With the new tools on your path, run `zonectl update-sql | psql -X -v ON_ERROR_STOP=1 -d zonectl`. Check that both commands succeeded.
6. Start the new version with the same site. Compare the history, ownership and current observations. Reconcile differences with the live servers before allowing writes.

Before rolling back, finish or cancel work the older program cannot continue. Stop management and its workers. Keep a copy of the new settings and restore the compatible settings for the old program. Reinstall the previous package or switch back to its image, chart or tar directory. For an incompatible schema migration, restore the matching backup and reconcile any changes since that backup. Compare current DNS, reservations and live leases before allowing writes. Never restore old live leases from an export. See `packaging/README.md` in the extracted guides for the rollback procedure.

## Remove

Stop zonectl and its workers. Use `dpkg -r zonectl`, remove the image, or uninstall the Helm release as appropriate. For a private tar installation, remove only its dedicated installation directory. Retain the database, its logins, configuration, credentials and serving data. See the removal instructions in `packaging/LINUX.md` in the extracted guides.
