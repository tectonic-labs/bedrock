//! Known-answer tests for HPKE.
//!
//! A round-trip test cannot tell you whether the key schedule is wired to the
//! right primitives: a sender and a receiver that both skip the `info_hash`
//! agree with each other, and so do two sides that swap the roles of the
//! shared secret and the salt in the extract. These tests pin the answers to
//! values produced outside this crate.
//!
//! Two independent checks:
//!
//! 1. **The test vectors of draft-ietf-hpke-pq.** The ML-KEM-1024,
//!    HKDF-SHA-384 and AES-256-GCM vector runs end to end through the public
//!    API: the derived key pair, the key schedule, every encryption and every
//!    export. The draft has no ML-KEM-768 vector with this KDF and AEAD, so
//!    its ML-KEM-768 vector checks the KEM alone (see `data/hpke-pq-README.md`
//!    and the tests of the `hpke` module).
//! 2. **OpenMLS 0.10.** Its RustCrypto provider seals and exports with the two
//!    MLS suites that use these ciphersuites; the expected values here were
//!    produced by that provider. The ML-KEM-768 suite, which the draft does not
//!    cover with this KDF and AEAD, is checked end to end this way.

#![cfg(feature = "hpke")]

use serde::Deserialize;
use tectonic_bedrock::hpke::{HpkeAead, HpkeCiphersuite, HpkeKdf, HpkeKem};
use tectonic_bedrock::kem::{KemDecapsulationKey, KemEncapsulationKey};

/// Decode a hex field of a vector.
fn hex_field(value: &str) -> Vec<u8> {
    hex::decode(value).expect("vector fields are valid hex")
}

/// A test vector of draft-ietf-hpke-pq, as far as these tests read it.
#[derive(Debug, Deserialize)]
struct Vector {
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
    info: String,
    #[serde(rename = "ikmR")]
    ikm_r: String,
    #[serde(rename = "skRm")]
    sk_rm: String,
    #[serde(rename = "pkRm")]
    pk_rm: String,
    enc: String,
    suite_id: String,
    encryptions: Vec<Encryption>,
    exports: Vec<Export>,
}

/// One encryption of a test vector.
#[derive(Debug, Deserialize)]
struct Encryption {
    aad: String,
    pt: String,
    ct: String,
}

/// One export of a test vector.
#[derive(Debug, Deserialize)]
struct Export {
    #[serde(rename = "exporter_context")]
    exporter_context: String,
    #[serde(rename = "L")]
    l: usize,
    exported_value: String,
}

/// Derives the key pair of `ikm` and checks it against the published keys.
fn key_pair(
    kem: HpkeKem,
    ikm: &[u8],
    pk_rm: &str,
    sk_rm: &str,
) -> (KemEncapsulationKey, KemDecapsulationKey) {
    let (pk_r, sk_r) = kem
        .derive_key_pair(ikm)
        .expect("the ikm derives a key pair");
    assert_eq!(pk_r.to_raw_bytes(), hex_field(pk_rm));
    assert_eq!(sk_r.to_raw_bytes(), hex_field(sk_rm));
    (pk_r, sk_r)
}

/// Runs the ML-KEM-1024, HKDF-SHA-384 and AES-256-GCM vector of the draft end to
/// end through the public API.
#[test]
fn draft_vector_ml_kem_1024_hkdf_sha384_aes_256_gcm() {
    let vectors: Vec<Vector> =
        serde_json::from_str(include_str!("data/hpke-pq-draft-05-ml-kem.json"))
            .expect("the draft vectors are valid JSON");
    let [vector] = vectors
        .into_iter()
        .filter(|vector| vector.kem_id == HpkeKem::MlKem1024.id())
        .collect::<Vec<_>>()
        .try_into()
        .expect("one ML-KEM-1024 vector");

    let suite = HpkeCiphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384;
    assert_eq!(
        (suite.kem.id(), suite.kdf.id(), suite.aead.id()),
        (vector.kem_id, vector.kdf_id, vector.aead_id)
    );
    let mut suite_id = b"HPKE".to_vec();
    suite_id.extend_from_slice(&suite.suite_id());
    assert_eq!(suite_id, hex_field(&vector.suite_id));

    let info = hex_field(&vector.info);
    let (pk_r, sk_r) = key_pair(
        suite.kem,
        &hex_field(&vector.ikm_r),
        &vector.pk_rm,
        &vector.sk_rm,
    );
    let enc = hex_field(&vector.enc);

    // The receiver seals every encryption of the vector, in order. A matching
    // ciphertext shows that the key schedule produced the key and the base
    // nonce of the vector and that the nonce of the sequence number is right.
    let mut receiver = suite
        .setup_base_r(&enc, &sk_r, &info)
        .expect("the encapsulated key decapsulates");
    for encryption in &vector.encryptions {
        let ciphertext = receiver
            .seal(&hex_field(&encryption.aad), &hex_field(&encryption.pt))
            .expect("the vector encryption seals");
        assert_eq!(ciphertext, hex_field(&encryption.ct));
    }

    // A fresh receiver opens the ciphertexts back and exports the secrets.
    let mut opener = suite
        .setup_base_r(&enc, &sk_r, &info)
        .expect("the encapsulated key decapsulates");
    for encryption in &vector.encryptions {
        let plaintext = opener
            .open(&hex_field(&encryption.aad), &hex_field(&encryption.ct))
            .expect("the vector ciphertext opens");
        assert_eq!(plaintext, hex_field(&encryption.pt));
    }
    for export in &vector.exports {
        let exported = opener
            .export(&hex_field(&export.exporter_context), export.l)
            .expect("the vector export length is allowed");
        assert_eq!(exported, hex_field(&export.exported_value));
    }

    // Single-shot Seal and Open with the same key pair.
    let sealed = suite
        .seal(&pk_r, &info, b"", b"single shot")
        .expect("single-shot seal");
    assert_eq!(
        suite
            .open(&sk_r, &info, b"", &sealed)
            .expect("single-shot open"),
        b"single shot"
    );
    let (_, sk_other) = HpkeKem::MlKem1024
        .derive_key_pair(b"another ikm")
        .expect("another ikm derives a key pair");
    assert!(suite.open(&sk_other, &info, b"", &sealed).is_err());
}

/// Checks the KEM of the ML-KEM-768 vector of the draft. The vector pairs the KEM
/// with HKDF-SHA-256 and AES-128-GCM, which the HPKE module does not provide.
#[test]
fn draft_vector_ml_kem_768_kem() {
    let vectors: Vec<Vector> =
        serde_json::from_str(include_str!("data/hpke-pq-draft-05-ml-kem.json"))
            .expect("the draft vectors are valid JSON");
    let [vector] = vectors
        .into_iter()
        .filter(|vector| vector.kem_id == HpkeKem::MlKem768.id())
        .collect::<Vec<_>>()
        .try_into()
        .expect("one ML-KEM-768 vector");

    // The KEM is independent of them: the derived key pair must agree with the
    // published one.
    let (_, sk_r) = key_pair(
        HpkeKem::MlKem768,
        &hex_field(&vector.ikm_r),
        &vector.pk_rm,
        &vector.sk_rm,
    );

    // The receiver setup succeeds with the published encapsulated key and the
    // key pair, and the context seals and opens.
    let suite = HpkeCiphersuite {
        kem: HpkeKem::MlKem768,
        ..HpkeCiphersuite::default()
    };
    let mut context = suite
        .setup_base_r(&hex_field(&vector.enc), &sk_r, &hex_field(&vector.info))
        .expect("the encapsulated key decapsulates");
    let ciphertext = context.seal(b"", b"ml-kem-768").expect("seal");
    let mut opener = suite
        .setup_base_r(&hex_field(&vector.enc), &sk_r, &hex_field(&vector.info))
        .expect("the encapsulated key decapsulates");
    assert_eq!(opener.open(b"", &ciphertext).expect("open"), b"ml-kem-768");
}

/// A vector produced by OpenMLS 0.10's RustCrypto provider (`data/
/// hpke-openmls-0.10.json`). The fields are hex.
#[derive(Debug, Deserialize)]
struct OpenMlsVector {
    /// The MLS suite that uses the ciphersuite.
    suite: String,
    ikm: String,
    pk: String,
    sk: String,
    /// The encapsulated key and the ciphertext of a single-shot seal.
    enc: String,
    ct: String,
    /// The encapsulated key and the exported secret of a sender setup.
    export_enc: String,
    exported: String,
}

const INFO: &[u8] = b"bedrock cross-check info";
const AAD: &[u8] = b"bedrock cross-check aad";
const PLAINTEXT: &[u8] = b"bedrock cross-check plaintext";
const EXPORTER_CONTEXT: &[u8] = b"bedrock exporter context";

/// Reads the OpenMLS vectors.
fn open_mls_vectors() -> Vec<OpenMlsVector> {
    serde_json::from_str(include_str!("data/hpke-openmls-0.10.json"))
        .expect("the OpenMLS vectors are valid JSON")
}

/// Checks one OpenMLS vector: the derived key pair, a single-shot seal that the
/// receiver opens, and an export of the sender that the receiver reproduces.
fn check_open_mls_vector(vector: &OpenMlsVector) {
    // The name of the MLS suite names the ML-KEM of its ciphersuite.
    let kem = if vector.suite.contains("MLKEM768") {
        HpkeKem::MlKem768
    } else if vector.suite.contains("MLKEM1024") {
        HpkeKem::MlKem1024
    } else {
        panic!(
            "{} uses a KEM that the HPKE module does not provide",
            vector.suite
        )
    };
    let suite = HpkeCiphersuite {
        kem,
        kdf: HpkeKdf::HkdfSha384,
        aead: HpkeAead::Aes256Gcm,
    };
    let (pk_r, sk_r) = key_pair(kem, &hex_field(&vector.ikm), &vector.pk, &vector.sk);

    let mut sealed = hex_field(&vector.enc);
    sealed.extend_from_slice(&hex_field(&vector.ct));
    assert_eq!(
        suite
            .open(&sk_r, INFO, AAD, &sealed)
            .expect("the OpenMLS ciphertext opens"),
        PLAINTEXT
    );

    // The exported secret depends on the encapsulated key only through the key
    // schedule, so a matching export shows that the receiver ran the schedule
    // of OpenMLS on the same shared secret.
    let context = suite
        .setup_base_r(&hex_field(&vector.export_enc), &sk_r, INFO)
        .expect("the OpenMLS encapsulated key decapsulates");
    assert_eq!(
        context
            .export(EXPORTER_CONTEXT, 32)
            .expect("the export length is allowed"),
        hex_field(&vector.exported)
    );

    // The reverse direction: what this crate seals with the same key pair opens.
    let sealed = suite.seal(&pk_r, INFO, AAD, PLAINTEXT).expect("seal");
    assert_eq!(
        suite.open(&sk_r, INFO, AAD, &sealed).expect("open"),
        PLAINTEXT
    );
}

#[test]
fn open_mls_0_10_mls_suites() {
    let vectors = open_mls_vectors();
    assert_eq!(vectors.len(), 2, "one vector per MLS suite");

    for vector in &vectors {
        eprintln!("checking {}", vector.suite);
        check_open_mls_vector(vector);
    }
}

/// The key pairs of the `kem` module are the keys of HPKE when the scheme of the
/// pair is the KEM of the ciphersuite.
#[cfg(feature = "kgen")]
#[test]
fn key_pairs_of_the_kem_module() {
    for kem in [HpkeKem::MlKem768, HpkeKem::MlKem1024] {
        let suite = HpkeCiphersuite {
            kem,
            ..HpkeCiphersuite::default()
        };
        let (pk_r, sk_r) = kem.kem_scheme().keypair().expect("keypair");
        let sealed = suite.seal(&pk_r, b"", b"", b"generated").expect("seal");
        assert_eq!(
            suite.open(&sk_r, b"", b"", &sealed).expect("open"),
            b"generated"
        );

        // A pair of the other ML-KEM is rejected.
        let other = if kem == HpkeKem::MlKem768 {
            HpkeKem::MlKem1024
        } else {
            HpkeKem::MlKem768
        };
        let (pk_other, _) = other.kem_scheme().keypair().expect("keypair");
        assert!(matches!(
            suite.setup_base_s(&pk_other, b""),
            Err(tectonic_bedrock::hpke::HpkeError::Kem(_))
        ));
    }
}
