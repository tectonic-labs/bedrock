# HPKE test vectors from draft-ietf-hpke-pq

Test vectors for HPKE with the ML-KEM KEMs, used by `src/hpke.rs` and `tests/hpke.rs`.

## Source

- Repository: <https://github.com/hpkewg/hpke-pq> (HPKE post-quantum design team of the IETF
  CFRG research group), file `test-vectors.json`, pinned to commit
  `6433c8fce0b8b749dfc86c1095081a88698ccfab`.
- Specification: `draft-ietf-hpke-pq-05`.
- File (this directory): `hpke-pq-draft-05-ml-kem.json`. This is a **modified** (reduced) copy of
  the upstream data: only the two vectors with an ML-KEM KEM are kept, entries 1 and 2 of the
  upstream file. Values are otherwise unaltered. Subset created 2026-12-11.

## How the vectors are used

The crate implements only HKDF-SHA-384 and AES-256-GCM, and upstream publishes one vector with
that combination:

| Entry | KEM        | KDF         | AEAD        | Checked by this crate                           |
| ----- | ---------- | ------------ | ----------- | ----------------------------------------------- |
| 1     | ML-KEM-768 | HKDF-SHA-256 | AES-128-GCM | KEM only: `DeriveKeyPair`, `Decap`, `Encap`     |
| 2     | ML-KEM-1024 | HKDF-SHA-384 | AES-256-GCM | KEM, key schedule, `Seal`, `Open` and `Export` |

Upstream has no vector for ML-KEM-768 with HKDF-SHA-384 and AES-256-GCM, and none with
AES-128-GCM. These ciphersuites are checked end to end against OpenMLS in `tests/hpke.rs`.

# Cross-check vectors from OpenMLS 0.10

File (this directory): `hpke-openmls-0.10.json`. It is not an upstream file: the values were
produced on 2026-12-11 and 2026-12-12 with `openmls_rust_crypto` 0.7.0-rc.2, the RustCrypto
provider of OpenMLS 0.10, through the provider's HPKE interface. Each entry holds a name, the
registry identifiers of the KEM, the KDF and the AEAD, the input keying material of a derived
key pair, and hex values.

| `suite` in the file                                 | KEM         | KDF          | AEAD        |
| --------------------------------------------------- | ----------- | ------------ | ----------- |
| `MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65`          | ML-KEM-768  | HKDF-SHA-384 | AES-256-GCM |
| `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87`        | ML-KEM-1024 | HKDF-SHA-384 | AES-256-GCM |
| `ML-KEM-768, HKDF-SHA-384, AES-128-GCM`              | ML-KEM-768  | HKDF-SHA-384 | AES-128-GCM |
| `ML-KEM-1024, HKDF-SHA-384, AES-128-GCM`             | ML-KEM-1024 | HKDF-SHA-384 | AES-128-GCM |

The first two are the post-quantum suites of MLS. The other two are no MLS suite: the provider
is run with the HPKE configuration directly, which is the only check of AES-128-GCM, since the
draft has no vector that pairs it with a KDF of this crate.

Fields of an entry:

- `ikm`: the input keying material (bytes 1 to 64), and `pk`, `sk`: the key pair that the
  provider derives from it.
- `enc`, `ct`: the encapsulated key and the ciphertext of a single-shot seal of the plaintext
  `bedrock cross-check plaintext` with the info `bedrock cross-check info` and the AAD
  `bedrock cross-check aad`. The encapsulated key depends on the RNG of the run that produced
  it.
- `export_enc`, `exported`: the encapsulated key of a sender setup with the same info, and the
  secret that it exports for the context `bedrock exporter context` and a length of 32.

`tests/hpke.rs` derives the key pair, opens the ciphertext, reproduces the export from the
receiver side and seals with the same key pair. Before the values were pinned, both
implementations were also run against each other in both directions, for every entry: a seal
of one opened with the other, and the exported secrets agreed. OpenMLS is not a dev-dependency
of the crate.
