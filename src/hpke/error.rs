//! The error type of the HPKE module.

use thiserror::Error as ThisError;

use crate::error::Error;
use crate::symmetric::SymmetricError;

/// Errors returned by HPKE operations.
#[derive(Debug, ThisError)]
#[non_exhaustive]
pub enum HpkeError {
    /// The KEM rejected a key or a ciphertext, or a key or ciphertext belongs to
    /// a different scheme than the ciphersuite.
    #[error(transparent)]
    Kem(#[from] Error),
    /// A symmetric operation failed, or a ciphertext failed authentication.
    #[error(transparent)]
    Symmetric(#[from] SymmetricError),
    /// The input keying material of `DeriveKeyPair` is shorter than the private
    /// key of the KEM (`Nsk`), the minimum that RFC 9180 names.
    #[error(
        "the input keying material is too short: expected at least {minimum} bytes, got {actual}"
    )]
    IkmTooShort {
        /// The private key length of the KEM in bytes (`Nsk`).
        minimum: usize,
        /// The length of the supplied input keying material in bytes.
        actual: usize,
    },
    /// No supported KEM of draft-ietf-hpke-pq has this registry identifier.
    #[error("unsupported HPKE KEM identifier: 0x{0:04x}")]
    UnsupportedKem(u16),
    /// No supported KDF of RFC 9180 has this registry identifier.
    #[error("unsupported HPKE KDF identifier: 0x{0:04x}")]
    UnsupportedKdf(u16),
    /// No supported AEAD of RFC 9180 has this registry identifier.
    #[error("unsupported HPKE AEAD identifier: 0x{0:04x}")]
    UnsupportedAead(u16),
    /// The ciphertext is too short to hold an authentication tag, or, for
    /// single-shot decryption, also the encapsulated key.
    #[error("ciphertext is too short")]
    CiphertextTooShort,
    /// The sequence number has reached its largest value, so no nonce can be
    /// derived without reusing one.
    #[error("HPKE sequence number exhausted")]
    SequenceNumberExhausted,
}

impl From<&'static str> for HpkeError {
    fn from(message: &'static str) -> Self {
        Error::MlKemError(message.to_string()).into()
    }
}
