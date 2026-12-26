# Linux management tools for isolated evaluation

To install zonectl, read [Run zonectl on a Linux server](LINUX.md), [the guide for Kubernetes](helm/README.md) or [the one for machines without internet access](OFFLINE.md). This page is about building and testing the packages.

The package contains the management API, embedded console, CLI, SQL installation and upgrade scripts inside zonectl, the independent zoneproof verifier, two systemd units, examples, the documents, the API description, dependency notices, a [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) component inventory with licenses and dependencies, and build metadata. There are no post-install scripts. Installing it does not create an account or a database and starts nothing.

This is an engineering test package. An independently authenticated release is pending. Keep it in the isolated evaluation environment. The license is installed as `/usr/share/zonectl/LICENSE`, and the licenses of all dependencies are in the folder beside it. The documents keep the folders that they have in the source, so their links work. Obtain PostgreSQL 15 or 16 separately. PowerDNS and Kea are separate serving dependencies for a connected lab. The management tools can start with no serving endpoints reachable.

## Build and check

Build on the target architecture with Go 1.26, Node, npm and Python 3. After populating the Go module and npm caches, use `npm --prefix web ci --offline` and `GOPROXY=off make bundle`. For a Debian package also use `make deb` with the local zonectl-lab:bookworm image. The [Debian package builder](https://manpages.debian.org/bookworm/dpkg/dpkg-deb.1.en.html) runs in a container with no external networking. No service image or database is part of the resulting package.

Use `build/package` for the tarball, optional Debian file, build.json, sbom.cdx.json and SHA256SUMS. A modified checkout is marked in build.json and the package version. Build from a clean commit for comparisons. The component inventory includes embedded Go dependencies and the runtime. Build-only npm packages have separate entries in build.json. Inspect dependency notices before any distribution.

Transfer the files via an approved offline channel. Check the manifest against a separately trusted copy before relying on it. In the transfer directory run `sha256sum -c SHA256SUMS`. A matching checksum detects accidental edits. Establish the origin of the manifest independently. Do not proceed on any mismatch.

## Evaluate in a disposable guest

For an unprivileged tar installation, create an empty private directory, extract the verified archive there and run `sha256sum -c usr/share/zonectl/SHA256SUMS` from that directory. Use `usr/bin/zonectl` or `usr/bin/zoneproof` directly.

For Debian use `dpkg -i zonectl.deb` as the guest administrator. Check the installed files from the guest root with `sha256sum -c usr/share/zonectl/SHA256SUMS`. Run `zonectl help`. The operator guide and site profile are installed below `/usr/share/zonectl`. Follow the blank installation instructions in README.md with a dedicated database and unprivileged runtime identity. The example refers to unavailable local provider endpoints. Always keep credentials, configuration, history and backups outside the package directory.

## Upgrade, rollback and removal

Before an upgrade, stop management, fence provider writes, keep the previous package and save a database backup and protected site configuration. Verify the new package. Rehearse on a restored copy. Install with the same command as above or extract the new tarball to a different empty directory. For the original preview database only, review the subnet isolation migration in README.md. Restart with the same site and compare history, ownership and current observations. Reconcile provider state before enabling writes.

For rollback with an unchanged schema, stop management and reinstall the verified previous package or switch to the previous tar directory. An older release refuses to start with a setting it does not know and names it, for example `unknown field "RecordTTL"`. Before going back, remove the settings that came with the newer release from the site file, and keep a copy. Finish open changes first too: a release that does not know a change's plan format will not continue it. Incompatible migrations require the matching database backup and reconciliation of any intervening changes. Never restore old live leases from an export. To uninstall the Debian tools use `dpkg -r zonectl` after stopping the API. For a tar installation remove only the extracted files under its dedicated directory. Retain configuration, identity files, provider data and the database. Removing the management tools cannot decommission independent DNS or DHCP services.

## Repeat the disconnected package check

Run `./lab/package` after `make deb`. It verifies the tar and Debian contents, starts an empty PostgreSQL site, saves an offline comparison, restarts the management process and removes the tools. It compares the history, provider configuration, credentials and database across the relevant steps. The disposable guest has no network or host mounts.

For a two-version check, retain a known earlier package and its original checksum manifest as `build/package-baseline/zonectl.deb` and `build/package-baseline/SHA256SUMS`. Build the later revision into `build/package` and run `./lab/package upgrade`. This tests a compatible-schema package upgrade and rollback. Test database migrations separately with `./lab/db-test`. For a reproducibility check save the first SHA256SUMS outside the package directory, run `make deb` again at the same clean revision with the same build tools and compare the two manifests byte for byte.

## Container image

Run `make image` to rebuild the management tools and create a local image by content ID. It contains no certificate authorities. If zonectl uses an HTTPS service with a public certificate, mount a file with the authorities that you trust, for example `-v /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro`. The build starts from scratch, embeds the verified tarball, sets user and group 65532, and defaults to CLI help. The ID is in `build/zonectl.iid`. It has no shell, package manager, embedded credentials or automatic service startup. Use `/usr/bin/zoneproof` as an alternate entrypoint for offline verification.

Run `./lab/container` to create an empty site in an isolated, owner-only volume and install the embedded schema into a disposable PostgreSQL 16 database. The management process has a read-only filesystem, no extra capabilities, no network or published ports. It reaches PostgreSQL through a separate Unix socket volume. The fixture enables local database trust only in this disposable test. Use peer authentication or verified database credentials for a persistent site. The test removes only its own containers and labelled temporary storage, after checking that removing management preserves the data.

For a compatible image upgrade, save the earlier image ID in `build/package-baseline/zonectl.iid` before rebuilding. Run `./lab/container upgrade` for the previous image, replacement and rollback with the same database and site files. Keep production site configuration and provider state outside the image. Before replacing an image fence writes and use the same backup and schema review as for the Debian package.

To rehearse the same beside live DNS and DHCP, run `./lab/run packaged`, then `./lab/replace-image OLD_IMAGE_ID NEW_IMAGE_ID`. It covers a schema change, work in progress during a rollback, an older database backup and removal. An earlier release cannot continue a change that a newer one started. It refuses and leaves the change as it is, so finish or cancel open changes before you roll back.

## Offline bundle

Run `make offline` in a clean checkout to collect the package, archive, image, chart, component list and provenance in one file below `build/offline`. Set `ZONECTL_RELEASE_KEY` to an Ed25519 private key to sign it. Create a test key with `openssl genpkey -algorithm ed25519 -out release.key` and its public half with `openssl pkey -in release.key -pubout -out release.pub`. The bundle has its own [instructions](OFFLINE.md) and a verification script. Publish the public key and the two manual commands from those instructions somewhere other than the bundle. Run `./lab/offline OLD.tar NEW.tar release.pub` to rehearse installation, upgrade, rollback and removal of two bundles without a network.

The packager saves the image by its content ID. Building and loading the bundle leave existing Docker tags in place. The output name includes the version and architecture. To repeat a build of that version, move the previous tar file out of `build/offline` first. The script refuses to overwrite it.

## Helm

Use `make chart` for a local, digest-pinned management chart. See the [disconnected evaluation instructions](helm/README.md) for database prerequisites, offline image loading, loopback CLI access, compatible rollback and removal. The chart does not install serving engines.
