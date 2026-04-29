mod commitment;
pub mod bbsplus;

pub use bbsplus::{BBSPlus, BbsPresentationFsWire, BbsSignatureProof};
pub use commitment::{commit_with_generators, commit_with_generators_scalar0, PedersenCommitment};

use crate::core::PublicParams as CorePublicParams;
use crate::predicate::ParametricPredicate;

use rand_core::{RngCore, CryptoRng};

/// Trait for signature schemes that support signing committed values.
///
/// This trait defines the interface for cryptographic signature schemes
/// that can sign values that have been committed to, allowing for
/// privacy-preserving signatures.
///
/// The trait is generic over `PP`, which represents the public parameters
/// type shared across the library. This type should implement `core::PublicParams`.
///
/// Each implementation must provide concrete types for all associated types.
/// These types are implementation-specific, allowing different schemes to use
/// different cryptographic primitives.
pub trait SigC<PP: CorePublicParams> {
    /// The type of public keys (implementation-specific)
    type SigCPublicKey: Clone + Send + Sync;
    
    /// The type of secret/private keys (implementation-specific)
    type SigCSecretKey: Clone + Send + Sync;
    
    /// The type of signatures (implementation-specific)
    type SigCSignature: Clone + Send + Sync;
    
    /// The type of commitments (implementation-specific)
    type SigCCommitment: Clone + Send + Sync;
    
    /// The type of messages/values being signed (implementation-specific)
    type SigCMessage: Clone + Send + Sync;
    
    /// The type of randomness used for commitments (implementation-specific)
    type SigCRandomness: Clone + Send + Sync;

    /// The type of offsets used for hidden signing (implementation-specific)
    type SigCOffset: Clone + Send + Sync;

    /// Serialized selective-disclosure / proof-of-possession data for [`SigC::verify_signature_proof`].
    type SigCSignatureProof: Clone + Send + Sync;

    /// The header of the signature scheme
    const HEADER: &[u8];

    /// The API ID of the signature scheme
    const API_ID: &[u8];

    /// Generates a key pair (public key, secret key) given public parameters
    /// 
    /// Returns `Ok((public_key, secret_key))` on success, or `Err(...)` if key generation fails.
    fn keygen<R: RngCore + CryptoRng>(
        rng: &mut R, 
        pp: &PP
    ) -> Result<(Self::SigCPublicKey, Self::SigCSecretKey), &'static str>;

    /// Signs a vector of messages with the secret key
    /// 
    /// Returns `Ok(signature)` on success, or `Err(...)` if signing fails.
    fn sign(
        sk: &Self::SigCSecretKey, 
        messages: &Vec<Self::SigCMessage>
    ) -> Result<Self::SigCSignature, &'static str>;

    /// Verifies a signature on a vector of messages using the public key
    /// 
    /// Returns `Ok(true)` if the signature is valid, `Ok(false)` if invalid,
    /// or `Err(...)` if an error occurs during verification.
    fn verify(
        pk: &Self::SigCPublicKey, 
        messages: &Vec<Self::SigCMessage>, 
        signature: &Self::SigCSignature
    ) -> Result<bool, &'static str>;

    /// Creates a commitment to a message using randomness
    fn commit(
        message: &Self::SigCMessage, 
        randomness: &Self::SigCRandomness
    ) -> Self::SigCCommitment;

    /// Signs a committed value without revealing the underlying message
    /// Can also sign plain messages along with committed messages
    /// # Arguments
    /// * `sk` - The secret key
    /// * `commitment` - The commitment to committed messages, e.g. with PedersenCommitment: r*H_1 + committed_message_1*H_2 + ... + committed_message_m*H_(m+1)
    /// * `messages` - Plain messages to sign (can be empty if only committed messages)
    /// * `offset` - The offset to add to committed messages
    /// # Returns
    /// * `Ok(signature)` on success
    /// * `Err(error)` if an error occurs
    /// `issuance_nizk` binds the blind-sign scalar `e` to an issuance NIZK (encoded bytes; may be empty).
    fn hidden_sign(
        sk: &Self::SigCSecretKey, 
        commitment: &Self::SigCCommitment, 
        messages: &Vec<Self::SigCMessage>,
        offset: &Self::SigCOffset,
        issuance_nizk: &[u8],
    ) -> Result<Self::SigCSignature, &'static str>;

    /// User side for verifying a signature on a committed value and returning the full message vector
    /// # Arguments
    /// * `pk` - The public key
    /// * `commitment` - The commitment to committed messages
    /// * `randomness` - The randomness used in the commitment
    /// * `committed_messages` - The committed messages
    /// * `messages` - Plain messages (can be empty)
    /// * `signature` - The signature to verify
    /// * `offset` - The offset applied to committed messages
    /// # Returns
    /// * `Ok((full_messages, signature))` where full_messages = [message_1, ..., message_n, r, committed_message_1+offset_1, ..., committed_message_m+offset_m]
    /// * `Err(error)` if verification fails
    fn hidden_recv(
        pk: &Self::SigCPublicKey,
        commitment: &Self::SigCCommitment,
        randomness: &Self::SigCRandomness,
        committed_messages: &Vec<Self::SigCMessage>,
        messages: &Vec<Self::SigCMessage>,
        signature: &Self::SigCSignature,
        offset: &Self::SigCOffset,
    ) -> Result<(Vec<Self::SigCMessage>, Self::SigCSignature), &'static str>;

    fn prove_signature(
        pk: &Self::SigCPublicKey,
        signature: &Self::SigCSignature,
        hidden_messages_indices: &Vec<usize>,
        hidden_messages_values: &Vec<Self::SigCMessage>,
        disclosed_messages_indices: &Vec<usize>,
        disclosed_messages_values: &Vec<Self::SigCMessage>,
    ) -> Result<(ParametricPredicate, Self::SigCSignatureProof), &'static str>;

    /// **CoreProofVerify**-style check (IETF §3.6.4): **ProofVerifyInit** + challenge + pairing.
    fn verify_signature_proof(
        pk: &Self::SigCPublicKey,
        signature_proof: &Self::SigCSignatureProof,
        disclosed_messages_indices: &Vec<usize>,
        disclosed_messages_values: &Vec<Self::SigCMessage>,
    ) -> Result<bool, &'static str>;

}

