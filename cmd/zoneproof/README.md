# Verify an exported history offline

Run `make proof` to build the independent verifier for the current host and Linux on the same architecture. The verifier uses the Go standard library. It needs a JSON export, its detached signature and a public key from a trusted source. It has no provider, database, network or management service dependency.

## Sign at the export boundary

Export to a private file in a trusted directory. Use the CLI with a local operator token or save the exact browser download. For history alone, use `zonectl history` or **Export history**. For a bundle with current inventory and ownership, use `zonectl export` or **Export configuration**. Check the intended scope and limit access to the exported identifiers. Ensure the export command succeeded before signing.

An authorized operator signs the exact file with a separate Ed25519 key. Keep private material outside zonectl and the verifier. The following commands use the [OpenSSL signing interface](https://docs.openssl.org/3.0/man1/openssl-pkeyutl/) with a pre-provisioned operator key. Run them only in the signing environment, substituting the path to the protected key file. Do not use DNSSEC keys for evidence.

```sh
umask 077
openssl pkeyutl -sign -rawin -inkey "$EVIDENCE_SIGNER" -in export.json -out export.sig
```

The detached signature is the raw Ed25519 signature of the entire file, including its final newline when present. Obtain the matching public key independently in PEM SubjectPublicKeyInfo format. Confirm its provenance through the organization's trusted process. Accepting a replacement key from the same unverified archive would defeat that check.

## Verify on a disconnected machine

Transfer the verifier, export and signature. Supply the trusted public key separately. Preserve the original JSON bytes, including whitespace.

```sh
zoneproof trusted-public.pem export.sig export.json
```

The exit status is zero only after verification. Compare the reported tenant, network, view and subnet with the intended site. Retain the digest, signed file and sequence range for later comparison. A different trusted key, a byte edit, a repeated request ID, non-increasing sequence, incompatible scope, inconsistent projection or a field that one object names twice causes failure. For an independent signature-only check, use the command below.

```sh
openssl pkeyutl -verify -pubin -inkey trusted-public.pem -rawin -in export.json -sigfile export.sig
```

The verifier uses [Go Ed25519 verification](https://pkg.go.dev/crypto/ed25519#Verify). For the configuration bundle it checks the inventory against the final export event's SHA-256 digest using the compact JSON field order produced by zonectl. It compares each ownership entry to the latest state event for that change. A history-only file has neither an inventory commitment nor a separate ownership list. An empty or unscoped history cannot be reconciled.

A valid signature establishes that the holder of the matching signing key signed these bytes. The report cannot establish the signer's authorization, completeness before signing, accuracy of a client's report, availability beyond the observed sites or freshness today. Sequence numbers are shared by multiple scopes and can contain gaps. The verifier reads the export into memory. Use it on trusted-size inputs in an isolated working directory. A verified archive still requires live lease and provider reconciliation before any write access is restored.

For the disposable rehearsal, follow the browser journey and run `./lab/export && make proof && ./lab/proof`. This signs the CLI bundle, browser bundle and history with an ephemeral lab-only key. It compares host and disconnected Linux reports, checks OpenSSL interoperability, rejects edited bytes and discards temporary key material. The lab key is unsuitable for long-term evidence.
