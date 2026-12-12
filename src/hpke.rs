//! Hybrid public-key encryption (HPKE), RFC 9180, base mode.
//!
//! This module implements the RFC 9180 key schedule, single-shot `Seal` and
//! `Open`, the sequence-number nonce, and `Export`. The PSK and Auth modes are
//! not implemented. The KEMs are ML-KEM-768 and ML-KEM-1024 as specified by
//! draft-ietf-hpke-pq, which this module tracks while it is still a draft. The
//! KDF is HKDF-SHA-384 and the AEAD is AES-256-GCM, as in the post-quantum MLS
//! ciphersuites `MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65` and
//! `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87`.
//!
//! A ciphersuite combines three scheme enums, [`HpkeKem`], [`HpkeKdf`] and
//! [`HpkeAead`], in an [`HpkeCiphersuite`]. Their values are the registry
//! identifiers of RFC 9180 and draft-ietf-hpke-pq. Another KEM, KDF or AEAD is
//! added as a new enum variant, without changing the API.
//!
//! Keys are the KEM module's [`KemEncapsulationKey`] and
//! [`KemDecapsulationKey`]. An ML-KEM private key is the 64-byte seed of
//! draft-ietf-hpke-pq, which is also what `KemScheme::keypair` returns, so a
//! key pair of the `kem` module can be used here directly.
//!
//! ```
//! use tectonic_bedrock::hpke::{HpkeAead, HpkeCiphersuite, HpkeKdf, HpkeKem};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let suite = HpkeCiphersuite::MLS_192_MLKEM768_AES256GCM_SHA384;
//!
//! // MLS derives its HPKE key pairs from path secrets.
//! let (pk_r, sk_r) = suite.kem.derive_key_pair(&[0x42; 64])?;
//!
//! // Single-shot seal and open.
//! let sealed = suite.seal(&pk_r, b"info", b"aad", b"secret message")?;
//! assert_eq!(suite.open(&sk_r, b"info", b"aad", &sealed)?, b"secret message");
//!
//! // Contexts use a sequence number, so each nonce is used once.
//! let (enc, mut sender) = suite.setup_base_s(&pk_r, b"info")?;
//! let mut receiver = suite.setup_base_r(&enc, &sk_r, b"info")?;
//! let ciphertext = sender.seal(b"aad", b"secret message")?;
//! assert_eq!(receiver.open(b"aad", &ciphertext)?, b"secret message");
//! assert!(receiver.open(b"aad", &ciphertext).is_err());
//!
//! // Both sides export the same secrets.
//! assert_eq!(
//!     sender.export(b"exporter context", 32)?,
//!     receiver.export(b"exporter context", 32)?,
//! );
//! # let _ = (HpkeKem::MlKem1024, HpkeKdf::HkdfSha384, HpkeAead::Aes256Gcm);
//! # Ok(())
//! # }
//! ```

use core::fmt;
use core::ops::Deref;

use ml_kem::{Decapsulate, Encapsulate, FromSeed, KeyExport, KeyInit, TryKeyInit};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use zeroize::{Zeroize, Zeroizing};

use crate::error::Error;
use crate::kem::{
    KemCiphertext, KemDecapsulationKey, KemEncapsulationKey, KemScheme, KemSharedSecret,
};
use crate::symmetric::{
    AEAD_TAG_LEN, AeadAlgorithm, AeadNonce, AuthenticationTag, HkdfSha384, HmacSha384Key,
    SymmetricError,
};

/// Dispatch a block generic over the concrete `ml_kem` parameter type `$P` for
/// each KEM, as the KEM module does.
macro_rules! with_ml_kem_params {
    ($kem:expr, |$P:ident| $body:block) => {{
        match $kem {
            HpkeKem::MlKem768 => {
                type $P = ml_kem::MlKem768;
                $body
            }
            HpkeKem::MlKem1024 => {
                type $P = ml_kem::MlKem1024;
                $body
            }
        }
    }};
}

mod error;
pub use error::HpkeError;

/// A KEM algorithm, with the registry identifiers of draft-ietf-hpke-pq.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HpkeKem {
    /// ML-KEM-768.
    #[default]
    MlKem768,
    /// ML-KEM-1024.
    MlKem1024,
}

impl HpkeKem {
    /// Returns the KEM with a registry identifier of draft-ietf-hpke-pq.
    ///
    /// # Errors
    ///
    /// Returns [`HpkeError::UnsupportedKem`] if no supported KEM has this identifier.
    pub fn from_id(id: u16) -> Result<Self, HpkeError> {
        match id {
            0x0041 => Ok(Self::MlKem768),
            0x0042 => Ok(Self::MlKem1024),
            _ => Err(HpkeError::UnsupportedKem(id)),
        }
    }

    /// Returns the registry identifier.
    pub const fn id(self) -> u16 {
        match self {
            Self::MlKem768 => 0x0041,
            Self::MlKem1024 => 0x0042,
        }
    }

    /// Returns the length in bytes of an encapsulated key (`Nenc`).
    pub const fn encapsulated_key_len(self) -> usize {
        match self {
            Self::MlKem768 => 1088,
            Self::MlKem1024 => 1568,
        }
    }

    /// Returns the length in bytes of the private key, the seed (`Nsk`).
    pub const fn private_key_len(self) -> usize {
        ML_KEM_SEED_LEN
    }

    /// Returns the scheme of the KEM module for this KEM.
    pub const fn kem_scheme(self) -> KemScheme {
        match self {
            Self::MlKem768 => KemScheme::MlKem768,
            Self::MlKem1024 => KemScheme::MlKem1024,
        }
    }

    /// Derives a key pair from input key material, as `DeriveKeyPair` of
    /// draft-ietf-hpke-pq.
    ///
    /// The returned pair holds the public key, the encapsulation key, and the
    /// private key, the 64-byte seed from which ML-KEM expands the key pair.
    ///
    /// The input keying material must have at least [`Self::private_key_len`]
    /// bytes, the minimum that RFC 9180 names for `ikm`.
    ///
    /// # Errors
    ///
    /// Returns [`HpkeError::IkmTooShort`] if `ikm` is shorter, and an error if
    /// the KEM rejects the derived key pair.
    pub fn derive_key_pair(
        self,
        ikm: &[u8],
    ) -> Result<(KemEncapsulationKey, KemDecapsulationKey), HpkeError> {
        if ikm.len() < ML_KEM_SEED_LEN {
            return Err(HpkeError::IkmTooShort {
                minimum: ML_KEM_SEED_LEN,
                actual: ikm.len(),
            });
        }

        // dk = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", Nsk). The input
        // is `ikm || "HPKE-v1" || suite_id || I2OSP(len(label), 2) || label ||
        // I2OSP(L, 2) || context`, with the suite id of the KEM alone.
        const LABEL: &[u8] = b"DeriveKeyPair";
        let mut labeled_ikm = Zeroizing::new(Vec::with_capacity(ikm.len() + 32));
        labeled_ikm.extend_from_slice(ikm);
        labeled_ikm.extend_from_slice(b"HPKE-v1KEM");
        labeled_ikm.extend_from_slice(&self.id().to_be_bytes());
        labeled_ikm.extend_from_slice(&(LABEL.len() as u16).to_be_bytes());
        labeled_ikm.extend_from_slice(LABEL);
        labeled_ikm.extend_from_slice(&(ML_KEM_SEED_LEN as u16).to_be_bytes());

        let mut dk = Zeroizing::new([0u8; ML_KEM_SEED_LEN]);
        shake256(&labeled_ikm, dk.as_mut());

        let scheme = self.kem_scheme();
        // The seed is a plain array that is not wiped on drop, so this wipes it
        // after its last use. The shared secrets of `encap` and `decap` likewise.
        let mut seed = ml_kem::Seed::try_from(dk.as_slice())
            .map_err(|_| HpkeError::from("an invalid seed"))?;
        let ek = with_ml_kem_params!(self, |P| {
            let (_, ek) = <P as FromSeed>::from_seed(&seed);
            ek.to_bytes().to_vec()
        });
        seed.zeroize();
        Ok((
            KemEncapsulationKey::from_raw_bytes(scheme, ek.as_slice())?,
            KemDecapsulationKey::from_raw_bytes(scheme, dk.as_slice())?,
        ))
    }

    /// Encapsulates a shared secret to `pk_r` and returns the shared secret
    /// with the ciphertext `enc` that carries it.
    fn encap(
        self,
        pk_r: &KemEncapsulationKey,
    ) -> Result<(KemSharedSecret, KemCiphertext), HpkeError> {
        let scheme = self.kem_scheme();
        with_ml_kem_params!(self, |P| {
            let ek = ml_kem::EncapsulationKey::<P>::new_from_slice(pk_r.as_ref())
                .map_err(|_| HpkeError::from("an invalid encapsulation key"))?;
            let (ct, mut ss) = ek.encapsulate();
            let bytes = Zeroizing::new(ss.to_vec());
            ss.zeroize();
            Ok((
                KemSharedSecret::from_raw_bytes(scheme, bytes.as_slice())?,
                KemCiphertext::from_raw_bytes(scheme, ct.as_slice())?,
            ))
        })
    }

    /// Decapsulates the ciphertext `enc` with `sk_r` and returns the shared
    /// secret.
    fn decap(
        self,
        ctxt: &KemCiphertext,
        sk_r: &KemDecapsulationKey,
    ) -> Result<KemSharedSecret, HpkeError> {
        let scheme = self.kem_scheme();
        with_ml_kem_params!(self, |P| {
            let dk = ml_kem::DecapsulationKey::<P>::new_from_slice(sk_r.as_ref())
                .map_err(|_| HpkeError::from("an invalid decapsulation key"))?;
            let mut ss = dk
                .decapsulate_slice(ctxt.as_ref())
                .map_err(|_| HpkeError::from("an invalid ciphertext"))?;
            let bytes = Zeroizing::new(ss.to_vec());
            ss.zeroize();
            Ok(KemSharedSecret::from_raw_bytes(scheme, bytes.as_slice())?)
        })
    }
}

const ML_KEM_SEED_LEN: usize = 64;

/// Length in bytes of an HPKE nonce (`Nn`), the same for every AEAD of RFC 9180.
const NONCE_LEN: usize = 12;

/// Computes SHAKE256 of `input` and reads `output.len()` bytes of it.
fn shake256(input: &[u8], output: &mut [u8]) {
    let mut hasher = Shake256::default();
    hasher.update(input);
    XofReader::read(&mut ExtendableOutput::finalize_xof(hasher), output);
}

/// A KDF algorithm, with the registry identifiers of RFC 9180.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HpkeKdf {
    /// HKDF-SHA-384.
    #[default]
    HkdfSha384,
}

impl HpkeKdf {
    /// Returns the KDF with a registry identifier of RFC 9180.
    ///
    /// # Errors
    ///
    /// Returns [`HpkeError::UnsupportedKdf`] if no supported KDF has this identifier.
    pub fn from_id(id: u16) -> Result<Self, HpkeError> {
        match id {
            0x0002 => Ok(Self::HkdfSha384),
            _ => Err(HpkeError::UnsupportedKdf(id)),
        }
    }

    /// Returns the registry identifier.
    pub const fn id(self) -> u16 {
        match self {
            Self::HkdfSha384 => 0x0002,
        }
    }

    /// Returns the largest output in bytes of one expand step, `255 * Nh`.
    const fn max_expand_len(self) -> usize {
        match self {
            Self::HkdfSha384 => 255 * 48,
        }
    }

    /// Runs the labeled extract of RFC 9180 and returns the pseudorandom key:
    /// `Extract(salt, "HPKE-v1" || suite_id || label || ikm)`. `ids` is the part
    /// of the suite id that follows its `"HPKE"` prefix, which this adds.
    fn labeled_extract(
        self,
        ids: &[u8],
        salt: &[u8],
        label: &[u8],
        ikm: &[u8],
    ) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            HmacSha384Key::new(salt)
                .sign([b"HPKE-v1HPKE", ids, label, ikm])
                .as_ref()
                .to_vec(),
        )
    }

    /// Runs the labeled expand of RFC 9180 and writes `output.len()` bytes:
    /// `Expand(prk, I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info, L)`,
    /// with the `"HPKE"` prefix added to `ids` as in [`Self::labeled_extract`].
    fn labeled_expand(
        self,
        ids: &[u8],
        prk: &[u8],
        label: &[u8],
        info: &[u8],
        output: &mut [u8],
    ) -> Result<(), SymmetricError> {
        if output.len() > self.max_expand_len() {
            return Err(SymmetricError::InvalidHkdfLength);
        }
        let length = (output.len() as u16).to_be_bytes();
        HkdfSha384::from_prk(prk)?.expand(&[&length, b"HPKE-v1HPKE", ids, label, info], output)
    }
}

/// An AEAD algorithm, with the registry identifiers of RFC 9180.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HpkeAead {
    /// AES-128-GCM.
    Aes128Gcm,
    /// AES-256-GCM.
    #[default]
    Aes256Gcm,
}

impl HpkeAead {
    /// Returns the AEAD with a registry identifier of RFC 9180.
    ///
    /// # Errors
    ///
    /// Returns [`HpkeError::UnsupportedAead`] if no supported AEAD has this identifier.
    pub fn from_id(id: u16) -> Result<Self, HpkeError> {
        match id {
            0x0001 => Ok(Self::Aes128Gcm),
            0x0002 => Ok(Self::Aes256Gcm),
            _ => Err(HpkeError::UnsupportedAead(id)),
        }
    }

    /// Returns the registry identifier.
    pub const fn id(self) -> u16 {
        match self {
            Self::Aes128Gcm => 0x0001,
            Self::Aes256Gcm => 0x0002,
        }
    }

    /// Returns the key length in bytes (`Nk`).
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => AeadAlgorithm::Aes128Gcm.key_len(),
            Self::Aes256Gcm => AeadAlgorithm::Aes256Gcm.key_len(),
        }
    }

    /// Returns the AEAD of the symmetric module.
    const fn algorithm(self) -> AeadAlgorithm {
        match self {
            Self::Aes128Gcm => AeadAlgorithm::Aes128Gcm,
            Self::Aes256Gcm => AeadAlgorithm::Aes256Gcm,
        }
    }
}

/// An HPKE ciphersuite: a KEM, a KDF and an AEAD.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HpkeCiphersuite {
    /// The KEM.
    pub kem: HpkeKem,
    /// The KDF.
    pub kdf: HpkeKdf,
    /// The AEAD.
    pub aead: HpkeAead,
}

impl HpkeCiphersuite {
    /// ML-KEM-768, HKDF-SHA-384 and AES-256-GCM: the HPKE ciphersuite of the MLS
    /// ciphersuite `MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65`.
    pub const MLS_192_MLKEM768_AES256GCM_SHA384: Self = Self {
        kem: HpkeKem::MlKem768,
        kdf: HpkeKdf::HkdfSha384,
        aead: HpkeAead::Aes256Gcm,
    };

    /// ML-KEM-1024, HKDF-SHA-384 and AES-256-GCM: the HPKE ciphersuite of the MLS
    /// ciphersuite `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87`.
    pub const MLS_256_MLKEM1024_AES256GCM_SHA384: Self = Self {
        kem: HpkeKem::MlKem1024,
        kdf: HpkeKdf::HkdfSha384,
        aead: HpkeAead::Aes256Gcm,
    };

    /// Returns the `suite_id` of RFC 9180: `"HPKE" || kem_id || kdf_id || aead_id`.
    pub fn suite_id(self) -> [u8; 10] {
        let [kem, kdf, aead] = [self.kem.id(), self.kdf.id(), self.aead.id()];
        let ids = [
            (kem >> 8) as u8,
            kem as u8,
            (kdf >> 8) as u8,
            kdf as u8,
            (aead >> 8) as u8,
            aead as u8,
        ];
        let mut suite_id = [0; 10];
        suite_id[..4].copy_from_slice(b"HPKE");
        suite_id[4..].copy_from_slice(&ids);
        suite_id
    }

    /// Returns the registry identifiers of the ciphersuite, `kem_id || kdf_id ||
    /// aead_id`, which follow the `"HPKE"` prefix of the [`Self::suite_id`].
    const fn registry_ids(self) -> [u8; 6] {
        let [kem, kdf, aead] = [self.kem.id(), self.kdf.id(), self.aead.id()];
        [
            (kem >> 8) as u8,
            kem as u8,
            (kdf >> 8) as u8,
            kdf as u8,
            (aead >> 8) as u8,
            aead as u8,
        ]
    }

    /// Creates a sender context, as `SetupBaseS`, which encrypts and exports:
    /// encapsulates a shared secret to `pk_r` and returns the encapsulated key
    /// `enc` with the context.
    ///
    /// # Errors
    ///
    /// Returns an error if `pk_r` belongs to another KEM than this ciphersuite
    /// or is rejected by the KEM.
    pub fn setup_base_s(
        &self,
        pk_r: &KemEncapsulationKey,
        info: &[u8],
    ) -> Result<(KemCiphertext, HpkeSenderContext), HpkeError> {
        self.ensure_scheme(pk_r.scheme())?;
        let (shared_secret, enc) = self.kem.encap(pk_r)?;
        let context = self.key_schedule(&shared_secret, info)?;
        Ok((enc, HpkeSenderContext(context)))
    }

    /// Creates a receiver context, as `SetupBaseR`, which decrypts and exports:
    /// decapsulates the ciphertext `enc` with `sk_r`. The receiver builds `enc`
    /// from the bytes of the sender with [`KemCiphertext::from_raw_bytes`] and
    /// the KEM of the ciphersuite, which checks its length.
    ///
    /// # Errors
    ///
    /// Returns an error if `sk_r` or `enc` belongs to another KEM than this
    /// ciphersuite, or if the KEM rejects `sk_r` or `enc`.
    pub fn setup_base_r(
        &self,
        enc: &KemCiphertext,
        sk_r: &KemDecapsulationKey,
        info: &[u8],
    ) -> Result<HpkeReceiverContext, HpkeError> {
        self.ensure_scheme(sk_r.scheme())?;
        self.ensure_scheme(enc.scheme())?;
        let shared_secret = self.kem.decap(enc, sk_r)?;
        Ok(HpkeReceiverContext(
            self.key_schedule(&shared_secret, info)?,
        ))
    }

    /// Encrypts `plaintext` to `pk_r` in one shot, as `Seal`, and returns
    /// `enc || ciphertext`: the encapsulated key, then the ciphertext with the
    /// authentication tag appended. The same ciphersuite can seal any number
    /// of messages.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::setup_base_s`] and
    /// [`HpkeSenderContext::seal`].
    pub fn seal(
        &self,
        pk_r: &KemEncapsulationKey,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, HpkeError> {
        let (enc, mut context) = self.setup_base_s(pk_r, info)?;
        let mut sealed = enc.to_raw_bytes();
        sealed.extend_from_slice(&context.seal(aad, plaintext)?);
        Ok(sealed)
    }

    /// Decrypts a ciphertext of [`Self::seal`] with `sk_r` in one shot, as `Open`.
    ///
    /// # Errors
    ///
    /// Returns an error if `sealed` is too short to hold the encapsulated key
    /// and the authentication tag, and otherwise the errors of
    /// [`Self::setup_base_r`] and [`HpkeReceiverContext::open`]. The same
    /// ciphersuite can open any number of messages.
    pub fn open(
        &self,
        sk_r: &KemDecapsulationKey,
        info: &[u8],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Vec<u8>, HpkeError> {
        let enc_len = self.kem.encapsulated_key_len();
        if sealed.len() < enc_len + AEAD_TAG_LEN {
            return Err(HpkeError::CiphertextTooShort);
        }
        let (enc, ciphertext) = sealed.split_at(enc_len);
        let enc = KemCiphertext::from_raw_bytes(self.kem.kem_scheme(), enc)?;
        let mut context = self.setup_base_r(&enc, sk_r, info)?;
        context.open(aad, ciphertext)
    }

    /// Rejects a key that belongs to another KEM than this ciphersuite.
    fn ensure_scheme(self, actual: KemScheme) -> Result<(), HpkeError> {
        let expected = self.kem.kem_scheme();
        if actual == expected {
            Ok(())
        } else {
            Err(Error::SchemeMismatch {
                expected: expected.to_string(),
                actual: actual.to_string(),
            }
            .into())
        }
    }

    /// Runs the RFC 9180 key schedule for base mode and returns the context.
    fn key_schedule(
        &self,
        shared_secret: &KemSharedSecret,
        info: &[u8],
    ) -> Result<Context, HpkeError> {
        let (kdf, ids) = (self.kdf, self.registry_ids());
        let psk_id_hash = kdf.labeled_extract(&ids, b"", b"psk_id_hash", b"");
        let info_hash = kdf.labeled_extract(&ids, b"", b"info_hash", info);

        let mut key_schedule_context = Zeroizing::new(Vec::with_capacity(1 + 2 * 48));
        key_schedule_context.push(0x00);
        key_schedule_context.extend_from_slice(&psk_id_hash);
        key_schedule_context.extend_from_slice(&info_hash);

        // The shared secret is the salt that extracts the secret of the three
        // expands: the key (Nk), the base nonce (Nn) and the exporter secret (Nh).
        let secret = kdf.labeled_extract(&ids, shared_secret.as_ref(), b"secret", b"");
        let mut key = vec![0u8; self.aead.key_len()];
        let mut base_nonce = [0u8; NONCE_LEN];
        let mut exporter_secret = vec![0u8; secret.len()];
        for (label, output) in [
            (b"key".as_slice(), key.as_mut_slice()),
            (b"base_nonce".as_slice(), &mut base_nonce[..]),
            (b"exp".as_slice(), exporter_secret.as_mut_slice()),
        ] {
            kdf.labeled_expand(&ids, &secret, label, &key_schedule_context, output)?;
        }

        Ok(Context {
            suite: *self,
            key: AeadKey(Zeroizing::new(key)),
            base_nonce: AeadNonce::from(base_nonce),
            exporter_secret: ExporterSecret(Zeroizing::new(exporter_secret)),
            seq: 0,
        })
    }
}

/// The AEAD key of a context, zeroized on drop.
struct AeadKey(Zeroizing<Vec<u8>>);

impl Deref for AeadKey {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// The exporter secret of a context, zeroized on drop.
struct ExporterSecret(Zeroizing<Vec<u8>>);

impl Deref for ExporterSecret {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// The state shared by the two ends of an HPKE setup.
struct Context {
    suite: HpkeCiphersuite,
    key: AeadKey,
    base_nonce: AeadNonce,
    exporter_secret: ExporterSecret,
    seq: u64,
}

impl Context {
    /// Encrypts `plaintext` with `aad` and returns the ciphertext with the
    /// authentication tag appended. Each call uses the next nonce.
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, HpkeError> {
        let nonce = self.nonce()?;
        let mut ciphertext = plaintext.to_vec();
        let tag = self.suite.aead.algorithm().encrypt_in_place_detached(
            &self.key,
            nonce,
            aad,
            &mut ciphertext,
        )?;
        ciphertext.extend_from_slice(tag.as_ref());
        self.seq += 1;
        Ok(ciphertext)
    }

    /// Decrypts a ciphertext of [`Self::seal`] and returns the plaintext. Each
    /// successful call uses the next nonce.
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, HpkeError> {
        let Some((ciphertext, tag)) = ciphertext.split_last_chunk::<AEAD_TAG_LEN>() else {
            return Err(HpkeError::CiphertextTooShort);
        };
        let nonce = self.nonce()?;
        let mut plaintext = ciphertext.to_vec();
        self.suite.aead.algorithm().decrypt_in_place_detached(
            &self.key,
            nonce,
            aad,
            &mut plaintext,
            AuthenticationTag::from(*tag),
        )?;
        self.seq += 1;
        Ok(plaintext)
    }

    /// Exports a secret of `length` bytes bound to `exporter_context`, as
    /// `Export`.
    fn export(&self, exporter_context: &[u8], length: usize) -> Result<Vec<u8>, HpkeError> {
        if length > self.suite.kdf.max_expand_len() {
            return Err(SymmetricError::InvalidHkdfLength.into());
        }
        let mut exported = vec![0u8; length];
        self.suite.kdf.labeled_expand(
            &self.suite.registry_ids(),
            &self.exporter_secret,
            b"sec",
            exporter_context,
            &mut exported,
        )?;
        Ok(exported)
    }

    /// Returns the nonce of the current sequence number, `base_nonce XOR
    /// I2OSP(seq, Nn)`.
    ///
    /// # Errors
    ///
    /// Returns [`HpkeError::SequenceNumberExhausted`] if the sequence number has
    /// reached its largest value; the next one would reuse a nonce.
    fn nonce(&self) -> Result<AeadNonce, HpkeError> {
        if self.seq == u64::MAX {
            return Err(HpkeError::SequenceNumberExhausted);
        }
        let mut nonce = *self.base_nonce.as_array();
        for (byte, counter) in nonce[NONCE_LEN - 8..]
            .iter_mut()
            .zip(self.seq.to_be_bytes())
        {
            *byte ^= counter;
        }
        Ok(nonce.into())
    }
}

/// The context of the sender of an HPKE setup: it encrypts and exports secrets.
///
/// Each encryption uses the next nonce of the sequence number. The receiver gets
/// an [`HpkeReceiverContext`], which only decrypts, because RFC 9180 requires
/// each direction of a setup to have its own sequence of nonces. The key and the
/// exporter secret are zeroized when the context is dropped.
pub struct HpkeSenderContext(Context);

impl fmt::Debug for HpkeSenderContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HpkeSenderContext")
            .field("suite", &self.0.suite)
            .finish_non_exhaustive()
    }
}

impl HpkeSenderContext {
    /// Encrypts `plaintext` with `aad` and returns the ciphertext with the
    /// authentication tag appended. Each call uses the next nonce.
    ///
    /// # Errors
    ///
    /// Returns [`HpkeError::SequenceNumberExhausted`] if the sequence number has
    /// reached its largest value, and a symmetric error if the AEAD fails.
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, HpkeError> {
        self.0.seal(aad, plaintext)
    }

    /// Exports a secret of `length` bytes bound to `exporter_context`, as
    /// `Export`. The receiver exports the same secret with the same arguments.
    ///
    /// # Errors
    ///
    /// Returns a symmetric error if `length` is above `255 * Nh`, which is
    /// 12240 bytes for HKDF-SHA-384.
    pub fn export(&self, exporter_context: &[u8], length: usize) -> Result<Vec<u8>, HpkeError> {
        self.0.export(exporter_context, length)
    }
}

/// The context of the receiver of an HPKE setup: it decrypts and exports secrets.
///
/// Each successful decryption uses the next nonce of the sequence number. The
/// context does not encrypt: the RFC requires each direction of a setup to have
/// its own sequence of nonces, and a key and nonce must not be reused for a
/// second plaintext. The key and the exporter secret are zeroized when the
/// context is dropped.
pub struct HpkeReceiverContext(Context);

impl fmt::Debug for HpkeReceiverContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HpkeReceiverContext")
            .field("suite", &self.0.suite)
            .finish_non_exhaustive()
    }
}

impl HpkeReceiverContext {
    /// Decrypts a ciphertext of [`HpkeSenderContext::seal`] and returns the
    /// plaintext. Each successful call uses the next nonce.
    ///
    /// # Errors
    ///
    /// Returns [`HpkeError::CiphertextTooShort`] if `ciphertext` has no
    /// authentication tag, [`HpkeError::SequenceNumberExhausted`] if the
    /// sequence number has reached its largest value, and a symmetric error if
    /// the ciphertext fails authentication.
    pub fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, HpkeError> {
        self.0.open(aad, ciphertext)
    }

    /// Exports a secret of `length` bytes bound to `exporter_context`, as
    /// `Export`. The sender exports the same secret with the same arguments.
    ///
    /// # Errors
    ///
    /// Returns a symmetric error if `length` is above `255 * Nh`, which is
    /// 12240 bytes for HKDF-SHA-384.
    pub fn export(&self, exporter_context: &[u8], length: usize) -> Result<Vec<u8>, HpkeError> {
        self.0.export(exporter_context, length)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde::Deserialize;

    /// The KEM values of a vector of draft-ietf-hpke-pq-05.
    #[derive(Debug, Deserialize)]
    #[allow(dead_code)]
    struct KemVector {
        kem_id: u16,
        #[serde(rename = "ikmE")]
        ikm_e: String,
        #[serde(rename = "ikmR")]
        ikm_r: String,
        #[serde(rename = "skRm")]
        sk_rm: String,
        #[serde(rename = "pkRm")]
        pk_rm: String,
        enc: String,
        shared_secret: String,
        info: String,
        suite_id: String,
        encryptions: Vec<Encryption>,
    }

    /// One encryption of a vector of draft-ietf-hpke-pq-05.
    #[derive(Debug, Deserialize)]
    #[allow(dead_code)]
    struct Encryption {
        aad: String,
        pt: String,
        ct: String,
    }

    /// A shared secret for a context, as the KEM would return it.
    fn shared_secret() -> KemSharedSecret {
        KemSharedSecret::from_raw_bytes(KemScheme::MlKem768, &[0x42; 32]).unwrap()
    }

    fn draft_vectors() -> Vec<KemVector> {
        serde_json::from_str(include_str!("../tests/data/hpke-pq-draft-05-ml-kem.json")).unwrap()
    }

    #[test]
    fn derive_key_pair_matches_the_draft_vectors() {
        for vector in draft_vectors() {
            let kem = HpkeKem::from_id(vector.kem_id).unwrap();
            let (pk_r, sk_r) = kem
                .derive_key_pair(&hex::decode(&vector.ikm_r).unwrap())
                .unwrap();
            assert_eq!(pk_r.scheme(), kem.kem_scheme());
            assert_eq!(pk_r.as_ref(), hex::decode(&vector.pk_rm).unwrap());
            assert_eq!(sk_r.scheme(), kem.kem_scheme());
            assert_eq!(sk_r.as_ref(), hex::decode(&vector.sk_rm).unwrap());
        }
    }

    #[test]
    fn decap_matches_the_draft_vectors() {
        for vector in draft_vectors() {
            let kem = HpkeKem::from_id(vector.kem_id).unwrap();
            let (_, sk_r) = kem
                .derive_key_pair(&hex::decode(&vector.ikm_r).unwrap())
                .unwrap();
            let ctxt =
                KemCiphertext::from_raw_bytes(kem.kem_scheme(), &hex::decode(&vector.enc).unwrap())
                    .unwrap();
            let shared_secret = kem.decap(&ctxt, &sk_r).unwrap();
            assert_eq!(
                shared_secret.as_ref(),
                hex::decode(&vector.shared_secret).unwrap()
            );
        }
    }

    /// The draft defines `Encap` as FIPS 203 `ML-KEM.Encaps`, whose randomness is the vector's
    /// `ikmE`. The backend's encapsulation with that randomness must produce the vector's `enc`
    /// and shared secret.
    #[test]
    fn ml_kem_encaps_with_ikm_e_matches_the_draft_vectors() {
        for vector in draft_vectors() {
            let kem = HpkeKem::from_id(vector.kem_id).unwrap();
            let pk_r = hex::decode(&vector.pk_rm).unwrap();
            let m_bytes: [u8; 32] = hex::decode(&vector.ikm_e).unwrap().try_into().unwrap();
            let m = ml_kem::B32::from(m_bytes);
            with_ml_kem_params!(kem, |P| {
                let ek = ml_kem::EncapsulationKey::<P>::new_from_slice(&pk_r).unwrap();
                let (ct, ss) = ek.encapsulate_deterministic(&m);
                assert_eq!(ct.as_slice(), hex::decode(&vector.enc).unwrap());
                assert_eq!(ss.as_slice(), hex::decode(&vector.shared_secret).unwrap());
            });
        }
    }

    /// The receiver context of the ML-KEM-1024, HKDF-SHA-384 and AES-256-GCM
    /// vector seals every encryption of the vector, in order. A matching ciphertext
    /// shows that the key schedule produced the key and the base nonce of the vector.
    #[test]
    fn draft_vector_ml_kem_1024_seals_the_published_ciphertexts() {
        let [vector] = draft_vectors()
            .into_iter()
            .filter(|vector| vector.kem_id == HpkeKem::MlKem1024.id())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();

        let suite = HpkeCiphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384;
        assert_eq!(
            suite.suite_id().as_slice(),
            hex::decode(&vector.suite_id).unwrap()
        );
        let (_, sk_r) = HpkeKem::MlKem1024
            .derive_key_pair(&hex::decode(&vector.ikm_r).unwrap())
            .unwrap();
        let ctxt = KemCiphertext::from_raw_bytes(
            HpkeKem::MlKem1024.kem_scheme(),
            &hex::decode(&vector.enc).unwrap(),
        )
        .unwrap();
        let shared_secret = HpkeKem::MlKem1024.decap(&ctxt, &sk_r).unwrap();
        let mut context = suite
            .key_schedule(&shared_secret, &hex::decode(&vector.info).unwrap())
            .unwrap();

        for encryption in &vector.encryptions {
            let ciphertext = context
                .seal(
                    &hex::decode(&encryption.aad).unwrap(),
                    &hex::decode(&encryption.pt).unwrap(),
                )
                .unwrap();
            assert_eq!(ciphertext, hex::decode(&encryption.ct).unwrap());
        }
    }

    #[test]
    fn nonce_is_the_base_nonce_xored_with_the_sequence_number() {
        for suite in [
            HpkeCiphersuite::MLS_192_MLKEM768_AES256GCM_SHA384,
            HpkeCiphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384,
        ] {
            let mut context = suite.key_schedule(&shared_secret(), b"info").unwrap();
            context.seq = 1;
            let ciphertext = context.seal(b"aad", b"plaintext").unwrap();

            let mut nonce = *context.base_nonce.as_array();
            nonce[11] ^= 1;
            let mut expected = b"plaintext".to_vec();
            let tag = AeadAlgorithm::Aes256Gcm
                .encrypt_in_place_detached(
                    &context.key,
                    AeadNonce::from(nonce),
                    b"aad",
                    &mut expected,
                )
                .unwrap();
            expected.extend_from_slice(tag.as_ref());
            assert_eq!(ciphertext, expected);
            assert_eq!(context.seq, 2);
        }
    }

    #[test]
    fn exhausted_sequence_number_is_an_error() {
        let suite = HpkeCiphersuite::MLS_192_MLKEM768_AES256GCM_SHA384;
        let mut context = suite.key_schedule(&shared_secret(), b"").unwrap();
        context.seq = u64::MAX;
        assert!(matches!(
            context.seal(b"", b""),
            Err(HpkeError::SequenceNumberExhausted)
        ));
        assert!(matches!(
            context.open(b"", &[0; AEAD_TAG_LEN]),
            Err(HpkeError::SequenceNumberExhausted)
        ));
    }

    #[test]
    fn failed_open_keeps_the_sequence_number() {
        let suite = HpkeCiphersuite::MLS_192_MLKEM768_AES256GCM_SHA384;
        let mut context = suite.key_schedule(&shared_secret(), b"").unwrap();
        let mut sender = suite.key_schedule(&shared_secret(), b"").unwrap();

        // A tampered ciphertext of sequence number 0 fails and does not advance.
        let mut ciphertext = sender.seal(b"aad", b"plaintext").unwrap();
        let tag = ciphertext.pop().unwrap();
        ciphertext.push(tag ^ 1);
        assert!(matches!(
            context.open(b"aad", &ciphertext),
            Err(HpkeError::Symmetric(SymmetricError::AuthenticationFailed))
        ));
        assert_eq!(context.seq, 0);

        // A ciphertext without its authentication tag is too short and does not
        // advance either.
        let mut ciphertext = sender.seal(b"aad", b"plaintext").unwrap();
        ciphertext.truncate(AEAD_TAG_LEN - 1);
        assert!(matches!(
            context.open(b"aad", &ciphertext),
            Err(HpkeError::CiphertextTooShort)
        ));
        assert_eq!(context.seq, 0);

        // The ciphertexts of sequence numbers 0, 1 and 2 then open, in order.
        let mut sender = suite.key_schedule(&shared_secret(), b"").unwrap();
        let plaintexts = [b"plaintext".as_slice(), b"second", b"third"];
        let ciphertexts = plaintexts.map(|plaintext| sender.seal(b"aad", plaintext).unwrap());
        for (plaintext, ciphertext) in plaintexts.iter().zip(&ciphertexts) {
            assert_eq!(context.open(b"aad", ciphertext).unwrap(), *plaintext);
        }
        assert_eq!(context.seq, 3);
    }

    #[test]
    fn export_is_bounded_by_255_blocks() {
        let suite = HpkeCiphersuite::MLS_192_MLKEM768_AES256GCM_SHA384;
        let context = suite.key_schedule(&shared_secret(), b"").unwrap();
        assert_eq!(context.export(b"", 255 * 48).unwrap().len(), 255 * 48);
        assert!(matches!(
            context.export(b"", 255 * 48 + 1),
            Err(HpkeError::Symmetric(SymmetricError::InvalidHkdfLength))
        ));
    }

    #[test]
    fn short_input_keying_material_is_rejected() {
        assert!(matches!(
            HpkeKem::MlKem768.derive_key_pair(&[0x42; 63]),
            Err(HpkeError::IkmTooShort {
                minimum: 64,
                actual: 63
            })
        ));
        assert!(HpkeKem::MlKem768.derive_key_pair(&[0x42; 64]).is_ok());
    }

    #[test]
    fn debug_does_not_show_key_material() {
        let suite = HpkeCiphersuite::MLS_192_MLKEM768_AES256GCM_SHA384;
        let (pk_r, sk_r) = HpkeKem::MlKem768.derive_key_pair(&[7; 64]).unwrap();
        let (enc, sender) = suite.setup_base_s(&pk_r, b"").unwrap();
        let receiver = suite.setup_base_r(&enc, &sk_r, b"").unwrap();
        let suite = "HpkeCiphersuite { kem: MlKem768, kdf: HkdfSha384, aead: Aes256Gcm }";
        assert_eq!(
            format!("{sender:?}"),
            format!("HpkeSenderContext {{ suite: {suite}, .. }}")
        );
        assert_eq!(
            format!("{receiver:?}"),
            format!("HpkeReceiverContext {{ suite: {suite}, .. }}")
        );
    }

    #[test]
    fn keys_of_another_kem_and_wrong_lengths_are_rejected() {
        let suites = [
            HpkeCiphersuite::MLS_192_MLKEM768_AES256GCM_SHA384,
            HpkeCiphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384,
        ];
        let keys: Vec<_> = draft_vectors()
            .iter()
            .map(|vector| {
                HpkeKem::from_id(vector.kem_id)
                    .unwrap()
                    .derive_key_pair(&[7; 64])
                    .unwrap()
            })
            .collect();
        for (suite, other) in [(suites[0], &keys[1]), (suites[1], &keys[0])] {
            let (pk_r, sk_r) = other;
            assert!(matches!(
                suite.setup_base_s(pk_r, b""),
                Err(HpkeError::Kem(Error::SchemeMismatch { .. }))
            ));
            // A decapsulation key of the other ML-KEM has the same length, so
            // only its scheme tells it apart. A ciphertext has the length of
            // its KEM; its length in bytes is 1088 for ML-KEM-768 and 1568 for ML-KEM-1024.
            let len = match pk_r.scheme() {
                KemScheme::MlKem768 => 1088,
                _ => 1568,
            };
            let ctxt = KemCiphertext::from_raw_bytes(pk_r.scheme(), &vec![0; len]).unwrap();
            assert!(matches!(
                suite.setup_base_r(&ctxt, sk_r, b""),
                Err(HpkeError::Kem(Error::SchemeMismatch { .. }))
            ));
        }
        let suite = suites[0];
        let (_, sk_r) = &keys[0];
        // A ciphertext of the other ML-KEM is rejected by its scheme, even with
        // a key of this ciphersuite.
        let ctxt = KemCiphertext::from_raw_bytes(KemScheme::MlKem1024, &[0; 1568]).unwrap();
        assert!(matches!(
            suite.setup_base_r(&ctxt, sk_r, b""),
            Err(HpkeError::Kem(Error::SchemeMismatch { .. }))
        ));
        assert!(matches!(
            suite.open(sk_r, b"", b"", &[0; 1088 + AEAD_TAG_LEN - 1]),
            Err(HpkeError::CiphertextTooShort)
        ));
        assert!(matches!(
            HpkeKem::from_id(0x0040),
            Err(HpkeError::UnsupportedKem(0x0040))
        ));
        assert!(matches!(
            HpkeKdf::from_id(0x0001),
            Err(HpkeError::UnsupportedKdf(0x0001))
        ));
        assert_eq!(HpkeAead::from_id(0x0001).unwrap(), HpkeAead::Aes128Gcm);
        assert!(matches!(
            HpkeAead::from_id(0x0003),
            Err(HpkeError::UnsupportedAead(0x0003))
        ));
    }
}
