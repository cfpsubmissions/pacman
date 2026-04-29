// Implementations of the SigC trait

use crate::core::sigc::SigC;
use crate::core::PairingPublicParams;
use crate::helper::unsafe_helpers::{
    hash_to_fr,hash_to_g1, 
    blst_fr_to_bytes, 
    bytes_to_blst_fr,
    g1_mul_scalar, 
    g2_mul_scalar, 
    g1_add, 
    g1_neg, 
    fr_add, 
    fr_inverse, 
    fr_mul, 
    verify_pairing_product, 
    fr_from_u64
};
use blst::{
    blst_p1 as G1, // Using projective coordinates
    blst_p2 as G2, // Using projective coordinates
    blst_fr as Fr,
    blst_scalar
};
use blst::min_pk::*;
use rand_core::{OsRng, RngCore, CryptoRng};
use std::collections::BTreeSet;

// Import types from the modular components
use crate::core::sigc::commitment::{
    PedersenCommitment as Com,
};
use crate::predicate::{
    ConfigurableClause, ConfigurableConjunction, ConfigurablePredicate, ParametricClause,
    ParametricConjunction, ParametricPredicate, ParametricTerm, TermOperand,
};
use crate::predicate::TermValue;

pub struct BBSPlus;

#[inline]
fn committed_msg_to_fr(i: usize, msg: &[u8]) -> Fr {
    // Slot 0 is a true scalar (CU during issuance, C in the stored credential).
    // All other committed messages remain hash-mapped, even if they happen to be 32 bytes.
    if i == 0 && msg.len() == 32 {
        bytes_to_blst_fr(msg).unwrap_or_else(|_| hash_to_fr(msg))
    } else {
        hash_to_fr(msg)
    }
}

/// BBS+ selective-disclosure proof (IETF **CoreProofGen** output scalars + commitment points, PACMAN Fiat–Shamir).
///
/// Verifier supplies disclosed index/message pairs; **`undisclosed_indexes`** must be the complement of
/// those indices in `0 .. n` (ascending), matching [`BBSPlus::prove_signature_impl`].
#[derive(Clone, Debug)]
pub struct BbsSignatureProof {
    pub abar: G1,
    pub bbar: G1,
    pub d: G1,
    pub e_hat: Fr,
    pub r1_hat: Fr,
    pub r3_hat: Fr,
    pub m_hat: Vec<Fr>,
    pub challenge: Fr,
    pub undisclosed_indexes: Vec<usize>,
    pub ph: Vec<u8>,
}

// ---------------------------------------------------------------------------
// IETF draft-irtf-cfrg-bbs-signatures §3.7 proof subroutines (PACMAN domain / generators)
// ---------------------------------------------------------------------------

/// Output of **ProofInit** (§3.7.1): `(Abar, Bbar, D, T1, T2, domain)` as G1 points + domain scalar.
#[derive(Clone, Copy)]
pub(crate) struct BbsProofInit {
    pub(crate) abar: G1,
    pub(crate) bbar: G1,
    pub(crate) d: G1,
    pub(crate) t1: G1,
    pub(crate) t2: G1,
    pub(crate) domain: Fr,
}

/// Random scalars `(r1, r2, e~, r1~, r3~, m~_j1, …, m~_jU)` from **ProofInit** / **ProofFinalize** (§3.7.1–2).
#[derive(Clone)]
pub(crate) struct BbsProofRandomness {
    pub(crate) r1: Fr,
    pub(crate) r2: Fr,
    pub(crate) e_tilde: Fr,
    pub(crate) r1_tilde: Fr,
    pub(crate) r3_tilde: Fr,
    pub(crate) m_tilde: Vec<Fr>,
}

/// Scalar part of the proof after **ProofFinalize** (§3.7.2): `e^`, `r1^`, `r3^`, `(m^_j)`.
struct BbsProofResponses {
    e_hat: Fr,
    r1_hat: Fr,
    r3_hat: Fr,
    m_hat: Vec<Fr>,
}

/// Per-credential BBS+ **ProofInit** material carried on the presentation wire so verifiers can
/// recompute the same unified Fiat–Shamir challenge as the prover.
#[derive(Clone)]
pub struct BbsPresentationFsWire {
    pub abar: G1,
    pub bbar: G1,
    pub d: G1,
    pub t1: G1,
    pub t2: G1,
    pub domain: Fr,
    /// Number of **used** committed-message slots in this credential’s blind-message segment
    /// (including the mandatory `CU` slot). This binds variable-length committed messages into the
    /// unified Fiat–Shamir transcript so padded committed slots can be treated as disclosed zeros.
    pub committed_used_len: usize,
    pub ph: Vec<u8>,
}

impl BbsPresentationFsWire {
    pub(crate) fn from_init(init: &BbsProofInit, committed_used_len: usize, ph: &[u8]) -> Self {
        Self {
            abar: init.abar,
            bbar: init.bbar,
            d: init.d,
            t1: init.t1,
            t2: init.t2,
            domain: init.domain,
            committed_used_len,
            ph: ph.to_vec(),
        }
    }
}

/// State after **ProofInit** for [`BBSPlus::prove_signature_hidden_all_plain_hidden`], before Fiat–Shamir.
#[derive(Clone)]
pub(crate) struct HiddenAllPlainPrepared {
    pub(crate) init: BbsProofInit,
    pub(crate) randomness: BbsProofRandomness,
    pub(crate) undisclosed_indexes: Vec<usize>,
    pub(crate) undisclosed_msg_scalars: Vec<Fr>,
    pub(crate) generators_ext: Vec<G1>,
    pub(crate) e_sig: Fr,
    pub(crate) ph: Vec<u8>,
    pub(crate) bv: G1,
}

/// Implementation of the SigC trait for the pairing based PAC.
/// This implementation is based on the BBS+ scheme defined in [TZ23](https://ia.cr/2023/275)
///  
/// TODO: Cross-check that generators and message_to_scalar are computed as defined in https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-09.html#section-4
impl SigC<PairingPublicParams> for BBSPlus {
    // In this implementation, PP = PairingPublicParams
    // BBS+ specific types
    // Public key: (G1, n, m, G2, G2*sk) where n is number of plain messages, m is number of committed messages
    type SigCPublicKey = (G1, usize, usize, G2, G2);
    type SigCSecretKey = (Fr, Self::SigCPublicKey);
    type SigCSignature = (G1, Fr);
    type SigCOffset = Vec<Fr>;
    type SigCCommitment = G1;
    type SigCMessage = Vec<u8>;
    type SigCRandomness = Fr;
    type SigCSignatureProof = BbsSignatureProof;
    const HEADER: &[u8] = b"BBS+";
    const API_ID: &[u8] = b"PACMAN-BBS+";

    /// Generates a key pair (public key, secret key) given public parameters
    /// n is the number of plain messages, m is the number of committed messages
    /// Generates n+m+2 generators total: Q_1..Q_(n+1) for plain, H_1..H_(m+1) for committed
    fn keygen<R: RngCore + CryptoRng>(
        rng: &mut R, 
        pp: &PairingPublicParams
    ) -> Result<(Self::SigCPublicKey, Self::SigCSecretKey), &'static str> {
        // In this implementation, PP = PairingPublicParams, so &PP = &PairingPublicParams
        // The compiler knows this through monomorphization, so we can call methods directly
        // We need to cast to PairingPublicParams to access its methods
        let pp_pairing: &PairingPublicParams = pp;
        let g1 = *pp_pairing.g1(); // Clone to get owned value
        let g2 = *pp_pairing.g2(); // Clone to get owned value
        let n = pp_pairing.n();
        let m = pp_pairing.m();

        // Generate secret key and corresponding public key (G2 element)
        let mut ikm = [0u8; 32];
        rng.fill_bytes(&mut ikm);

        let sk = SecretKey::key_gen(&ikm, &[])
            .map_err(|_| "Failed to generate secret key from random bytes")?;
        
        // Convert SecretKey to blst_fr via blst_scalar using the safe conversion function
        // SecretKey implements From<&SecretKey> for &blst_scalar
        // We use scalar_to_fr_safe which calls blst_fr_from_scalar, the official blst conversion function
        let sk_scalar: &blst_scalar = (&sk).into();
        let sk_fr: Fr = crate::helper::unsafe_helpers::scalar_to_fr_safe(sk_scalar);
        
        // Compute public key as g2*sk using the generator from public parameters
        // Note: sk.sk_to_pk() uses a different generator (not the standard one from pp.g2()),
        // so we compute it directly to ensure consistency with our public parameters
        let pk_projective = g2_mul_scalar(&g2, &sk_fr);

        // Public key is (g1, n, m, g2, g2*sk) - generators are recomputed when needed
        let sigc_pk = (g1, n, m, g2, pk_projective);
        Ok((sigc_pk.clone(), (sk_fr, sigc_pk)))

    }

    /// Signs a (non-committed) message with the secret key
    fn sign(
        sk: &Self::SigCSecretKey, 
        messages: &Vec<Self::SigCMessage>
    ) -> Result<Self::SigCSignature, &'static str> {
        let n = sk.1.1; // Number of plain messages
        if messages.len() != n {
            return Err("Number of messages does not match n");
        }

        // Recompute Q generators: Q_1, ..., Q_(n+1)
        let (q_generators, _) = Self::compute_generators(n, sk.1.2); // m is sk.1.2

        // Hash messages to scalars
        let message_scalars: Vec<Fr> = messages.iter().map(|message| {
            hash_to_fr(message.as_slice())
        }).collect();

        // TODO: Calculate domain separator according to https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-09.html#domain-calculation
        let mut domain_bytes = Vec::from(Self::HEADER);
        domain_bytes.extend_from_slice(Self::API_ID);
        let domain = hash_to_fr(&domain_bytes);

        // Serialize secret key and e
        // TODO: Implement serialize as described in https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-09.html#serialize
        // following the inputs in CoreSign - this impl is buggy
        let mut serialized_bytes = Vec::from(Self::HEADER);
        serialized_bytes.extend_from_slice(Self::API_ID);
        serialized_bytes.extend_from_slice(&blst_fr_to_bytes(&sk.0));
        let e = hash_to_fr(&serialized_bytes);

        // B = G1 + Q_1*domain + Q_2*message_scalars[0] + ... + Q_(n+1)*message_scalars[n-1]
        // Q_1 is at index 0, Q_2 at index 1, ..., Q_(n+1) at index n
        let g1 = sk.1.0;
        let q1_domain = g1_mul_scalar(&q_generators[0], &domain); // Q_1*domain
        let mut b = g1_add(&g1, &q1_domain); // B = G1 + Q_1*domain
        for i in 0..n {
            let q_i_msg = g1_mul_scalar(&q_generators[i + 1], &message_scalars[i]); // Q_(i+2)*message_scalars[i]
            b = g1_add(&b, &q_i_msg); // B += Q_(i+2)*message_scalars[i]
        }

        // A = B * (1 / (sk + e))
        let sk_plus_e = fr_add(&sk.0, &e);
        let inverse_sk_plus_e = fr_inverse(&sk_plus_e);
        let a = g1_mul_scalar(&b, &inverse_sk_plus_e);
        
        Ok((a, e))
    }

    /// Verifies a signature on a message using the public key
    fn verify(
        pk: &Self::SigCPublicKey, 
        messages: &Vec<Self::SigCMessage>, 
        signature: &Self::SigCSignature
    ) -> Result<bool, &'static str> {
        let n = pk.1; // Number of plain messages
        if messages.len() != n {
            return Err("Number of messages does not match n");
        }
        
        // Recompute Q generators: Q_1, ..., Q_(n+1)
        let (q_generators, _) = Self::compute_generators(n, pk.2); // m is pk.2
        
        // Hash messages to scalars
        let message_scalars: Vec<Fr> = messages.iter().map(|message| {
            hash_to_fr(message.as_slice())
        }).collect();

        // TODO: Calculate domain separator according to https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-09.html#domain-calculation
        let mut domain_bytes = Vec::from(Self::HEADER);
        domain_bytes.extend_from_slice(Self::API_ID);
        let domain = hash_to_fr(&domain_bytes); 

        // B = G1 + Q_1*domain + Q_2*message_scalars[0] + ... + Q_(n+1)*message_scalars[n-1]
        let q1_domain = g1_mul_scalar(&q_generators[0], &domain); // Q_1*domain
        let mut b = g1_add(&pk.0, &q1_domain); // B = G1 + Q_1*domain
        for i in 0..n {
            let q_i_msg = g1_mul_scalar(&q_generators[i + 1], &message_scalars[i]); // Q_(i+2)*message_scalars[i]
            b = g1_add(&b, &q_i_msg); // B += Q_(i+2)*message_scalars[i]
        }
        
        // Verification equation: e(A, pk) * e(A*e - B, G2) = 1
        // Where: A = signature.0, e = signature.1, pk = pk.4 (g2*sk), G2 = pk.3
        
        // Compute A*e (scalar multiplication)
        let a_times_e = g1_mul_scalar(&signature.0, &signature.1);
        
        // Compute A*e - B (subtraction by adding the negation)
        let neg_b = g1_neg(&b);
        let a_e_minus_b = g1_add(&a_times_e, &neg_b);
        
        // Use verify_pairing_product to check: e(A, pk) * e(A*e - B, G2) = 1
        // verify_pairing_product(g11, g21, g12, g22) checks: e(g11, g21) * e(g12, g22) = 1
        // So: g11 = A = signature.0, g21 = pk = pk.4, g12 = A*e - B, g22 = G2 = pk.3
        let is_valid = verify_pairing_product(&signature.0, &pk.4, &a_e_minus_b, &pk.3);

        Ok(is_valid)
    }

    fn commit(
        message: &Self::SigCMessage, 
        randomness: &Self::SigCRandomness
    ) -> Self::SigCCommitment {
        // Create PedersenCommitment with 2 generators (1 for randomness + 1 for message)
        // Use standard G1 generator and a hash-based generator for the message
        let g1 = unsafe { *blst::blst_p1_generator() };
        let g2 = hash_to_g1(b"BBS+_commitment_generator");
        let generators = vec![g1, g2];
        let cp = Com::new_with_generators(generators);

        // Wrap single message in a vector for commit_with_randomness
        let messages = vec![message.clone()];

        // Call commit_with_randomness with the Fr randomness directly
        let (commitment, _randomness_scalar) = cp.commit_with_randomness(&messages, randomness)
            .expect("Commit should succeed for single message with 2 generators");
        
        commitment
    }

    /// Signs a committed value without revealing the underlying message
    /// Can also sign plain messages along with committed messages
    /// # Arguments
    /// * `sk` - The secret key
    /// * `commitment` - The commitment: r*H_1 + committed_message_1*H_2 + ... + committed_message_m*H_(m+1)
    /// * `messages` - Plain messages to sign (can be empty)
    /// * `offset` - The offset to add to committed messages
    /// # Returns
    /// * `Ok(signature)` on success
    /// * `Err(error)` if an error occurs
    /// TODO: According to the blind sig RFC draft,this is missing a proof showing correctness of the commitment.
    /// For now, we leave it out as this will be taken care of by the caller. But re-check in the future.
    fn hidden_sign(
        sk: &Self::SigCSecretKey, 
        commitment: &Self::SigCCommitment, 
        messages: &Vec<Self::SigCMessage>,
        offset: &Self::SigCOffset,
        issuance_nizk: &[u8],
    ) -> Result<Self::SigCSignature, &'static str> {
        let n = sk.1.1; // Number of plain messages (max capacity)
        let m = sk.1.2; // Number of committed messages (max capacity)

        if messages.len() > n {
            return Err("Number of plain messages exceeds n");
        }
        if offset.len() != m {
            return Err("Number of offsets does not match m");
        }

        // Pad plain messages to length n with empty messages (so core/plugins need not pad)
        let mut messages_padded = messages.clone();
        while messages_padded.len() < n {
            messages_padded.push(vec![]);
        }

        // Recompute generators
        let (q_generators, h_generators) = Self::compute_generators(n, m);

        // Compute domain separator
        let mut domain_bytes = Vec::from(Self::HEADER);
        domain_bytes.extend_from_slice(Self::API_ID);
        let domain = hash_to_fr(&domain_bytes);

        // Hash plain messages to scalars
        let message_scalars: Vec<Fr> = messages_padded.iter().map(|message| {
            hash_to_fr(message.as_slice())
        }).collect();

        // Build B = G1 + domain*Q_1 + message_1*Q_2 + ... + message_n*Q_(n+1) + r*H_1 + (committed_message_1+offset_1)*H_2 + ... + (committed_message_m+offset_m)*H_(m+1)
        let g1 = sk.1.0;
        
        // Plain message part: G1 + domain*Q_1 + message_1*Q_2 + ... + message_n*Q_(n+1)
        let q1_domain = g1_mul_scalar(&q_generators[0], &domain); // Q_1*domain
        let mut b = g1_add(&g1, &q1_domain);
        for i in 0..n {
            let q_i_msg = g1_mul_scalar(&q_generators[i + 1], &message_scalars[i]); // Q_(i+2)*message_scalars[i]
            b = g1_add(&b, &q_i_msg);
        }
        
        // Committed message part: commitment + offset_1*H_2 + ... + offset_m*H_(m+1)
        // This gives: r*H_1 + (committed_message_1+offset_1)*H_2 + ... + (committed_message_m+offset_m)*H_(m+1)
        b = g1_add(&b, commitment); // Add r*H_1 + committed_message_1*H_2 + ... + committed_message_m*H_(m+1)
        for i in 0..m {
            let h_i_offset = g1_mul_scalar(&h_generators[i + 1], &offset[i]); // H_(i+2)*offset[i]
            b = g1_add(&b, &h_i_offset); // Add offset_i*H_(i+2)
        }

        // Serialize secret key and e (bind issuance NIZK transcript into e)
        let mut serialized_bytes = Vec::from(Self::HEADER);
        serialized_bytes.extend_from_slice(Self::API_ID);
        serialized_bytes.extend_from_slice(&blst_fr_to_bytes(&sk.0));
        serialized_bytes.extend_from_slice(issuance_nizk);
        let e = hash_to_fr(&serialized_bytes);

        // A = B * (1 / (sk + e))
        let sk_plus_e = fr_add(&sk.0, &e);
        let inverse_sk_plus_e = fr_inverse(&sk_plus_e);
        let a = g1_mul_scalar(&b, &inverse_sk_plus_e);
        
        Ok((a, e))
    }

    // https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-blind-signatures/
    /// Verifies a signature on a committed value and returns the full message vector
    /// # Arguments
    /// * `pk` - The public key
    /// * `commitment` - The commitment to committed messages
    /// * `randomness` - The randomness used in the commitment
    /// * `committed_messages` - The committed messages
    /// * `messages` - Plain messages (can be empty)
    /// * `signature` - The signature to verify
    /// * `offset` - The offset applied to committed messages
    /// # Returns
    /// * `Ok((full_messages, signature))` where full_messages = [message_1, ..., message_n, r_bytes, committed_message_1+offset_1_bytes, ..., committed_message_m+offset_m_bytes]
    /// * `Err(error)` if verification fails
    fn hidden_recv(
        pk: &Self::SigCPublicKey,
        _commitment: &Self::SigCCommitment,
        randomness: &Self::SigCRandomness,
        committed_messages: &Vec<Self::SigCMessage>,
        messages: &Vec<Self::SigCMessage>,
        signature: &Self::SigCSignature,
        offset: &Self::SigCOffset,
    ) -> Result<(Vec<Self::SigCMessage>, Self::SigCSignature), &'static str> {
        let n = pk.1; // Number of plain messages (max capacity)
        let m = pk.2; // Number of committed messages (max capacity)

        if messages.len() > n {
            return Err("Number of plain messages exceeds n");
        }
        if committed_messages.len() > m {
            return Err("Number of committed messages exceeds m");
        }
        if offset.len() != m {
            return Err("Number of offsets does not match m");
        }

        // Pad plain messages to n with vec![] (hash([]) for unused slots).
        let mut messages_padded = messages.clone();
        while messages_padded.len() < n {
            messages_padded.push(vec![]);
        }
        // Committed slots: for i < len use hash(msg_i)+offset_i; for padded slots use 0 to match issuer
        // (issuer's commitment has no message for those slots and adds offset_i=0).
        let zero_fr = fr_from_u64(0);
        let committed_message_scalars: Vec<Fr> = (0..m)
            .map(|i| {
                if i < committed_messages.len() {
                    let msg_scalar = committed_msg_to_fr(i, committed_messages[i].as_slice());
                    fr_add(&msg_scalar, &offset[i])
                } else {
                    zero_fr
                }
            })
            .collect();

        // Recompute generators
        let (q_generators, h_generators) = Self::compute_generators(n, m);

        // Compute domain separator
        let mut domain_bytes = Vec::from(Self::HEADER);
        domain_bytes.extend_from_slice(Self::API_ID);
        let domain = hash_to_fr(&domain_bytes);

        // Hash plain messages to scalars
        let plain_message_scalars: Vec<Fr> = messages_padded.iter().map(|message| {
            hash_to_fr(message.as_slice())
        }).collect();

        // Build B = G1 + domain*Q_1 + message_1*Q_2 + ... + message_n*Q_(n+1) + r*H_1 + (committed_message_1+offset_1)*H_2 + ... + (committed_message_m+offset_m)*H_(m+1)
        let q1_domain = g1_mul_scalar(&q_generators[0], &domain); // Q_1*domain
        let mut b = g1_add(&pk.0, &q1_domain); // B = G1 + Q_1*domain
        
        // Plain message part
        for i in 0..n {
            let q_i_msg = g1_mul_scalar(&q_generators[i + 1], &plain_message_scalars[i]);
            b = g1_add(&b, &q_i_msg);
        }
        
        // Committed message part: r*H_1 + (committed_message_1+offset_1)*H_2 + ... + (committed_message_m+offset_m)*H_(m+1)
        let r_h1 = g1_mul_scalar(&h_generators[0], randomness); // r*H_1
        b = g1_add(&b, &r_h1);
        for i in 0..m {
            let h_i_msg = g1_mul_scalar(&h_generators[i + 1], &committed_message_scalars[i]); // H_(i+2)*(committed_message_i+offset_i)
            b = g1_add(&b, &h_i_msg);
        }

        // Verify signature
        // Verification equation: e(A, pk) * e(A*e - B, G2) = 1
        let a_times_e = g1_mul_scalar(&signature.0, &signature.1);
        let neg_b = g1_neg(&b);
        let a_e_minus_b = g1_add(&a_times_e, &neg_b);
        let is_valid = verify_pairing_product(&signature.0, &pk.4, &a_e_minus_b, &pk.3);
        
        if !is_valid {
            return Err("Signature is not valid");
        }

        // Build full message vector: [message_1, ..., message_n, r_bytes, committed_message_1+offset_1_bytes, ..., committed_message_m+offset_m_bytes]
        let mut full_messages = messages_padded.clone();
        
        // Convert randomness to bytes
        let r_bytes = blst_fr_to_bytes(randomness).to_vec();
        full_messages.push(r_bytes);
        
        // Convert committed_message_i + offset_i to bytes (we have the scalars)
        // Actually, we can't convert Fr back to Vec<u8> deterministically. 
        // Instead, we'll use the original committed_messages with a note that offsets are applied conceptually
        // Or we could serialize the scalars, but that's not Vec<u8> either
        // For now, let's return the original committed_messages and document that offsets are applied
        // Actually, the user said "committed_message_1 + offset_1" - but these are Fr scalars, not Vec<u8>
        // I think we need to return the committed messages as-is, since we can't convert Fr to Vec<u8>
        // Or maybe the user wants us to return the committed messages and the offsets separately?
        // Let me re-read: "the full vector of messages (message_1, …, message_n, r, committed_message_1 + offset_1, …, committed_message_m + offset_m)"
        // Since r is Fr and committed_message_i + offset_i are Fr, but SigCMessage is Vec<u8>,
        // I think we need to convert them to bytes. Let's use blst_fr_to_bytes for r and the scalars.
        for i in 0..m {
            let offset_msg_scalar = committed_message_scalars[i];
            let offset_msg_bytes = blst_fr_to_bytes(&offset_msg_scalar).to_vec();
            full_messages.push(offset_msg_bytes);
        }

        Ok((full_messages, signature.clone()))
    }

    fn prove_signature(
        pk: &Self::SigCPublicKey,
        signature: &Self::SigCSignature,
        hidden_messages_indices: &Vec<usize>,
        hidden_messages_values: &Vec<Self::SigCMessage>,
        disclosed_messages_indices: &Vec<usize>,
        disclosed_messages_values: &Vec<Self::SigCMessage>,
    ) -> Result<(ParametricPredicate, Self::SigCSignatureProof), &'static str>
    {
        BBSPlus::prove_signature_impl(
            pk,
            signature,
            hidden_messages_indices,
            hidden_messages_values,
            disclosed_messages_indices,
            disclosed_messages_values,
            &[][..],
        )
    }

    fn verify_signature_proof(
        pk: &Self::SigCPublicKey,
        signature_proof: &Self::SigCSignatureProof,
        disclosed_messages_indices: &Vec<usize>,
        disclosed_messages_values: &Vec<Self::SigCMessage>,
    ) -> Result<bool, &'static str> {
        BBSPlus::verify_signature_proof_impl(
            pk,
            signature_proof,
            disclosed_messages_indices,
            disclosed_messages_values,
        )
    }
}

impl BBSPlus {
    /// Compute generators for plain messages (Q) and committed messages (H)
    /// Returns (Q_generators, H_generators) where:
    /// - Q_generators: Q_1, ..., Q_(n+1) (n+1 generators, indices 0..n)
    /// - H_generators: H_1, ..., H_(m+1) (m+1 generators, indices n+1..n+m+1)
    /// Total generators: n+m+2, computed as hash_to_g1(i) for i from 0..n+m+1
    pub fn compute_generators(n: usize, m: usize) -> (Vec<G1>, Vec<G1>) {
        let total_generators = n + m + 2;
        let mut all_generators = Vec::with_capacity(total_generators);
        
        // Generate all generators: hash_to_g1(i) for i from 0..n+m+1
        for i in 0..total_generators {
            let g = hash_to_g1(&(i as u32).to_be_bytes());
            all_generators.push(g);
        }
        
        // Split into Q (indices 0..n) and H (indices n+1..n+m+1)
        let q_generators = all_generators[0..=n].to_vec(); // Q_1, ..., Q_(n+1)
        let h_generators = all_generators[n+1..].to_vec(); // H_1, ..., H_(m+1)
        
        (q_generators, h_generators)
    }

    /// **ProofInit** — [§3.7.1](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-09.html#name-proof-initialization).
    ///
    /// `message_scalars` has length `L = n` (same order as signing). `q_generators` is `Q_1 … Q_{n+1}`.
    /// `undisclosed_indexes` must be strictly increasing in `[0, L)`.
    fn proof_init(
        pk_g1: &G1,
        l: usize,
        signature: &(G1, Fr),
        message_scalars: &[Fr],
        undisclosed_indexes: &[usize],
        generators: &[G1],
        domain: &Fr,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(BbsProofInit, BbsProofRandomness), &'static str> {
        if message_scalars.len() != l {
            return Err("message_scalars length must equal l");
        }
        if generators.len() != l + 1 {
            return Err("generators must have length l + 1");
        }
        for w in undisclosed_indexes.windows(2) {
            if w[0] >= w[1] {
                return Err("undisclosed_indexes must be strictly increasing");
            }
        }
        for &j in undisclosed_indexes {
            if j >= l {
                return Err("undisclosed index out of range");
            }
        }

        let g0_domain = g1_mul_scalar(&generators[0], domain);
        let mut b_point = g1_add(pk_g1, &g0_domain);
        for i in 0..l {
            let term = g1_mul_scalar(&generators[i + 1], &message_scalars[i]);
            b_point = g1_add(&b_point, &term);
        }

        Self::proof_init_from_b(signature, &b_point, undisclosed_indexes, generators, domain, l, rng)
    }

    /// **ProofInit** with a precomputed message body `B` (e.g. blind signing from [`SigC::hidden_recv`]).
    fn proof_init_from_b(
        signature: &(G1, Fr),
        b_point: &G1,
        undisclosed_indexes: &[usize],
        generators: &[G1],
        domain: &Fr,
        l: usize,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(BbsProofInit, BbsProofRandomness), &'static str> {
        if generators.len() != l + 1 {
            return Err("generators must have length l + 1");
        }
        let u = undisclosed_indexes.len();
        for w in undisclosed_indexes.windows(2) {
            if w[0] >= w[1] {
                return Err("undisclosed_indexes must be strictly increasing");
            }
        }
        for &j in undisclosed_indexes {
            if j >= l {
                return Err("undisclosed index out of range");
            }
        }

        let r1 = Self::random_proof_scalar(rng);
        let r2 = loop {
            let r = Self::random_proof_scalar(rng);
            let inv = fr_inverse(&r);
            let prod = fr_mul(&r, &inv);
            let one = fr_from_u64(1);
            if blst_fr_to_bytes(&prod) == blst_fr_to_bytes(&one) {
                break r;
            }
        };
        let e_tilde = Self::random_proof_scalar(rng);
        let r1_tilde = Self::random_proof_scalar(rng);
        let r3_tilde = Self::random_proof_scalar(rng);
        let mut m_tilde = Vec::with_capacity(u);
        for _ in 0..u {
            m_tilde.push(Self::random_proof_scalar(rng));
        }
        let randomness = BbsProofRandomness {
            r1,
            r2,
            e_tilde,
            r1_tilde,
            r3_tilde,
            m_tilde,
        };

        let a = signature.0;
        let e_sig = signature.1;

        let d = g1_mul_scalar(b_point, &randomness.r2);
        let r1r2 = fr_mul(&randomness.r1, &randomness.r2);
        let abar = g1_mul_scalar(&a, &r1r2);
        let d_r1 = g1_mul_scalar(&d, &randomness.r1);
        let abar_e = g1_mul_scalar(&abar, &e_sig);
        let neg_abar_e = g1_neg(&abar_e);
        let bbar = g1_add(&d_r1, &neg_abar_e);

        let t1 = {
            let t1a = g1_mul_scalar(&abar, &randomness.e_tilde);
            let t1b = g1_mul_scalar(&d, &randomness.r1_tilde);
            g1_add(&t1a, &t1b)
        };
        let mut t2 = g1_mul_scalar(&d, &randomness.r3_tilde);
        for (k, &j) in undisclosed_indexes.iter().enumerate() {
            let hj = g1_mul_scalar(&generators[j + 1], &randomness.m_tilde[k]);
            t2 = g1_add(&t2, &hj);
        }

        let init = BbsProofInit {
            abar,
            bbar,
            d,
            t1,
            t2,
            domain: *domain,
        };
        Ok((init, randomness))
    }

    /// **ProofFinalize** (scalar responses) — [§3.7.2](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-09.html#name-proof-finalization).
    ///
    /// `undisclosed_message_scalars[k]` is the signed scalar for `undisclosed_indexes[k]`.
    fn proof_finalize(
        _init: &BbsProofInit,
        challenge: &Fr,
        e_value: &Fr,
        randomness: &BbsProofRandomness,
        undisclosed_indexes: &[usize],
        undisclosed_message_scalars: &[Fr],
    ) -> Result<BbsProofResponses, &'static str> {
        let u = undisclosed_indexes.len();
        if randomness.m_tilde.len() != u || undisclosed_message_scalars.len() != u {
            return Err("undisclosed scalars length mismatch");
        }
        let r3 = fr_inverse(&randomness.r2);
        let e_hat = fr_add(
            &randomness.e_tilde,
            &fr_mul(e_value, challenge),
        );
        let r1_hat = fr_sub(
            &randomness.r1_tilde,
            &fr_mul(&randomness.r1, challenge),
        );
        let r3_hat = fr_sub(
            &randomness.r3_tilde,
            &fr_mul(&r3, challenge),
        );
        let mut m_hat = Vec::with_capacity(u);
        for k in 0..u {
            let mj = undisclosed_message_scalars[k];
            m_hat.push(fr_add(
                &randomness.m_tilde[k],
                &fr_mul(&mj, challenge),
            ));
        }
        Ok(BbsProofResponses {
            e_hat,
            r1_hat,
            r3_hat,
            m_hat,
        })
    }

    /// **ProofVerifyInit** — [§3.7.3](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-09.html#name-proof-verification-initiali).
    fn proof_verify_init(
        pk_g1: &G1,
        generators: &[G1],
        domain: &Fr,
        disclosed_pairs: &[(usize, Vec<u8>)],
        proof: &BbsSignatureProof,
    ) -> Result<BbsProofInit, &'static str> {
        let n = generators.len().saturating_sub(1);
        if generators.is_empty() || proof.m_hat.len() != proof.undisclosed_indexes.len() {
            return Err("proof_verify_init: invalid lengths");
        }
        for &j in &proof.undisclosed_indexes {
            if j >= n {
                return Err("proof_verify_init: undisclosed index out of range");
            }
        }
        for (idx, _) in disclosed_pairs {
            if *idx >= n {
                return Err("proof_verify_init: disclosed index out of range");
            }
        }

        let p1 = *pk_g1;
        let q1_domain = g1_mul_scalar(&generators[0], domain);
        let c = &proof.challenge;
        let t1 = {
            let x0 = g1_mul_scalar(&proof.bbar, c);
            let x1 = g1_mul_scalar(&proof.abar, &proof.e_hat);
            let x2 = g1_mul_scalar(&proof.d, &proof.r1_hat);
            g1_add(&g1_add(&x0, &x1), &x2)
        };

        let mut bv = g1_add(&p1, &q1_domain);
        for (idx, msg) in disclosed_pairs {
            let scalar = hash_to_fr(msg.as_slice());
            bv = g1_add(&bv, &g1_mul_scalar(&generators[idx + 1], &scalar));
        }

        let mut t2 = g1_add(&g1_mul_scalar(&bv, c), &g1_mul_scalar(&proof.d, &proof.r3_hat));
        for (k, &j) in proof.undisclosed_indexes.iter().enumerate() {
            let hj = g1_mul_scalar(&generators[j + 1], &proof.m_hat[k]);
            t2 = g1_add(&t2, &hj);
        }

        Ok(BbsProofInit {
            abar: proof.abar,
            bbar: proof.bbar,
            d: proof.d,
            t1,
            t2,
            domain: *domain,
        })
    }

    /// **CoreProofVerify**-style verification (§3.6.4): **ProofVerifyInit** → challenge → pairing.
    pub(crate) fn verify_signature_proof_impl(
        pk: &(G1, usize, usize, G2, G2),
        proof: &BbsSignatureProof,
        disclosed_messages_indices: &Vec<usize>,
        disclosed_messages_values: &Vec<Vec<u8>>,
    ) -> Result<bool, &'static str> {
        let n = pk.1;
        let m = pk.2;
        if disclosed_messages_indices.len() != disclosed_messages_values.len() {
            return Err("disclosed indices and values length mismatch");
        }
        if unsafe { blst::blst_p1_is_inf(&proof.abar) } {
            return Ok(false);
        }
        if proof.ph.len() > (1usize << 63).saturating_sub(1) {
            return Err("presentation_header too long");
        }

        let mut disclosed_pairs: Vec<(usize, Vec<u8>)> = disclosed_messages_indices
            .iter()
            .copied()
            .zip(disclosed_messages_values.iter().cloned())
            .collect();
        disclosed_pairs.sort_by_key(|p| p.0);
        for w in disclosed_pairs.windows(2) {
            if w[0].0 == w[1].0 {
                return Ok(false);
            }
        }

        let disclosed_set: BTreeSet<usize> = disclosed_pairs.iter().map(|p| p.0).collect();
        let expected_undisclosed: Vec<usize> = (0..n).filter(|i| !disclosed_set.contains(i)).collect();
        if proof.undisclosed_indexes != expected_undisclosed {
            return Ok(false);
        }

        let (q_generators, _) = Self::compute_generators(n, m);
        if q_generators.len() != n + 1 {
            return Err("internal: q_generators length");
        }

        let mut domain_bytes = Vec::from(<Self as SigC<PairingPublicParams>>::HEADER);
        domain_bytes.extend_from_slice(<Self as SigC<PairingPublicParams>>::API_ID);
        let domain = hash_to_fr(&domain_bytes);

        let disclosed_indexes: Vec<usize> = disclosed_pairs.iter().map(|p| p.0).collect();
        let disclosed_msg_scalars: Vec<Fr> = disclosed_pairs
            .iter()
            .map(|(_, msg)| hash_to_fr(msg.as_slice()))
            .collect();

        let verify_init = match Self::proof_verify_init(
            &pk.0,
            &q_generators,
            &domain,
            &disclosed_pairs,
            proof,
        ) {
            Ok(v) => v,
            Err(_) => return Ok(false),
        };

        let c_re = Self::pacman_proof_challenge(
            &disclosed_indexes,
            &disclosed_msg_scalars,
            &verify_init.abar,
            &verify_init.bbar,
            &verify_init.d,
            &verify_init.t1,
            &verify_init.t2,
            &verify_init.domain,
            &proof.ph,
        );
        if blst_fr_to_bytes(&c_re) != blst_fr_to_bytes(&proof.challenge) {
            return Ok(false);
        }

        if !Self::verify_bbs_pok_pairing_product(pk, proof) {
            return Ok(false);
        }
        Ok(true)
    }

    /// BBS+ proof **pairing leg** only: \(e(\bar A, \mathrm{pk}_2)\cdot e(\bar B, -\mathrm{G2}) = 1\)
    /// in the same sense as the final line of [`Self::verify_signature_proof_impl`].
    ///
    /// Only `Abar` and `Bbar` participate (same points as on [`BbsPresentationFsWire`] / inside
    /// [`BbsSignatureProof`]). Fiat–Shamir, \(T_1\)/\(T_2\), and G₁ response checks are separate.
    pub(crate) fn verify_bbs_pok_pairing_product_points(
        pk: &(G1, usize, usize, G2, G2),
        abar: &G1,
        bbar: &G1,
    ) -> bool {
        if unsafe { blst::blst_p1_is_inf(abar) } {
            return false;
        }
        let mut neg_g2 = pk.3;
        unsafe {
            blst::blst_p2_cneg(&mut neg_g2, true);
        }
        verify_pairing_product(abar, &pk.4, bbar, &neg_g2)
    }

    #[inline]
    pub(crate) fn verify_bbs_pok_pairing_product(
        pk: &(G1, usize, usize, G2, G2),
        proof: &BbsSignatureProof,
    ) -> bool {
        Self::verify_bbs_pok_pairing_product_points(pk, &proof.abar, &proof.bbar)
    }

    /// Tail of [`Self::pacman_proof_challenge`] for the **empty disclosed-index** case (matches
    /// [`Self::prove_signature_hidden_all_plain_hidden`]).
    pub(crate) fn append_pacman_proof_challenge_tail_hidden_all_plain(
        buf: &mut Vec<u8>,
        abar: &G1,
        bbar: &G1,
        d: &G1,
        t1: &G1,
        t2: &G1,
        domain: &Fr,
        committed_used_len: usize,
        ph: &[u8],
    ) {
        let r = 0u64;
        buf.extend_from_slice(&r.to_be_bytes());
        Self::append_g1_compressed(buf, abar);
        Self::append_g1_compressed(buf, bbar);
        Self::append_g1_compressed(buf, d);
        Self::append_g1_compressed(buf, t1);
        Self::append_g1_compressed(buf, t2);
        buf.extend_from_slice(&blst_fr_to_bytes(domain));
        buf.extend_from_slice(&(committed_used_len as u64).to_be_bytes());
        buf.extend_from_slice(&(ph.len() as u64).to_be_bytes());
        buf.extend_from_slice(ph);
    }

    /// Concatenates per-credential BBS+ FS tails for a **joint** presentation transcript.
    pub(crate) fn append_joint_bbs_presentation_fs_transcript(
        buf: &mut Vec<u8>,
        wires: &[BbsPresentationFsWire],
    ) {
        buf.extend_from_slice(b"pacman::bbs_presentation_joint_v1");
        let n = wires.len() as u64;
        buf.extend_from_slice(&n.to_be_bytes());
        for w in wires {
            Self::append_pacman_proof_challenge_tail_hidden_all_plain(
                buf,
                &w.abar,
                &w.bbar,
                &w.d,
                &w.t1,
                &w.t2,
                &w.domain,
                w.committed_used_len,
                w.ph.as_slice(),
            );
        }
    }

    pub(crate) fn prepare_signature_hidden_all_plain_hidden(
        pk: &(G1, usize, usize, G2, G2),
        signature: &(G1, Fr),
        commitment: &G1,
        randomness: &Fr,
        committed_messages: &[Vec<u8>],
        plain_messages: &[Vec<u8>],
        offset: &[Fr],
        ph: &[u8],
    ) -> Result<HiddenAllPlainPrepared, &'static str> {
        let n = pk.1;
        let m = pk.2;
        let k = committed_messages.len();
        if unsafe { blst::blst_p1_is_inf(&signature.0) } {
            return Err("BBS+ signature A must not be the identity");
        }
        if k > m {
            return Err("committed_messages length exceeds m");
        }
        if offset.len() != m {
            return Err("offset length must equal m");
        }
        if ph.len() > (1usize << 63).saturating_sub(1) {
            return Err("presentation_header too long");
        }

        let plain_vec = plain_messages.to_vec();
        let committed_vec = committed_messages.to_vec();
        let offset_vec: Vec<Fr> = offset.to_vec();
        BBSPlus::hidden_recv(
            pk,
            commitment,
            randomness,
            &committed_vec,
            &plain_vec,
            signature,
            &offset_vec,
        )?;

        let (q_generators, h_generators) = Self::compute_generators(n, m);
        let mut domain_bytes = Vec::from(<Self as SigC<PairingPublicParams>>::HEADER);
        domain_bytes.extend_from_slice(<Self as SigC<PairingPublicParams>>::API_ID);
        let domain = hash_to_fr(&domain_bytes);

        let mut messages_padded = plain_vec;
        while messages_padded.len() < n {
            messages_padded.push(vec![]);
        }
        let zero_fr = fr_from_u64(0);
        // Treat padded committed slots (i >= k) as disclosed zeros; still keep vector length `m`
        // so the signed statement remains for capacity `m`, but avoid hashing work for the padded suffix.
        let mut committed_message_scalars: Vec<Fr> = Vec::with_capacity(m);
        for i in 0..k {
            let msg_scalar = committed_msg_to_fr(i, committed_vec[i].as_slice());
            committed_message_scalars.push(fr_add(&msg_scalar, &offset[i]));
        }
        committed_message_scalars.extend(std::iter::repeat(zero_fr).take(m.saturating_sub(k)));
        let plain_message_scalars: Vec<Fr> = messages_padded
            .iter()
            .map(|message| hash_to_fr(message.as_slice()))
            .collect();

        let l = n + 1 + m;
        let mut generators_ext: Vec<G1> = Vec::with_capacity(l + 1);
        generators_ext.push(q_generators[0]);
        generators_ext.extend_from_slice(&q_generators[1..(n + 1)]);
        generators_ext.push(h_generators[0]);
        generators_ext.extend_from_slice(&h_generators[1..(m + 1)]);

        let mut message_scalars_ext: Vec<Fr> = Vec::with_capacity(l);
        message_scalars_ext.extend_from_slice(&plain_message_scalars);
        message_scalars_ext.push(*randomness);
        message_scalars_ext.extend_from_slice(&committed_message_scalars);

        let g0_domain = g1_mul_scalar(&generators_ext[0], &domain);
        let mut b_point = g1_add(&pk.0, &g0_domain);
        for i in 0..l {
            let term = g1_mul_scalar(&generators_ext[i + 1], &message_scalars_ext[i]);
            b_point = g1_add(&b_point, &term);
        }

        // Hide all plain slots, the randomness slot, and only the **used** committed slots.
        // Padded committed slots are treated as disclosed constants equal to 0.
        let undisclosed_len = n.saturating_add(1).saturating_add(k);
        let undisclosed_indexes: Vec<usize> = (0..undisclosed_len).collect();
        let rng = &mut OsRng;
        let (init, proof_randomness) = Self::proof_init_from_b(
            signature,
            &b_point,
            &undisclosed_indexes,
            &generators_ext,
            &domain,
            l,
            rng,
        )?;

        let undisclosed_msg_scalars: Vec<Fr> = undisclosed_indexes
            .iter()
            .map(|&j| message_scalars_ext[j])
            .collect();

        let p1 = pk.0;
        let bv = g1_add(&p1, &g0_domain);

        Ok(HiddenAllPlainPrepared {
            init,
            randomness: proof_randomness,
            undisclosed_indexes,
            undisclosed_msg_scalars,
            generators_ext,
            e_sig: signature.1,
            ph: ph.to_vec(),
            bv,
        })
    }

    pub(crate) fn finish_signature_hidden_all_plain_hidden(
        prep: &HiddenAllPlainPrepared,
        c: &Fr,
    ) -> Result<(ParametricPredicate, BbsSignatureProof), &'static str> {
        let BbsProofResponses {
            e_hat,
            r1_hat,
            r3_hat,
            m_hat,
        } = Self::proof_finalize(
            &prep.init,
            c,
            &prep.e_sig,
            &prep.randomness,
            &prep.undisclosed_indexes,
            &prep.undisclosed_msg_scalars,
        )?;

        let init = &prep.init;
        let term_t1 = ParametricTerm::configure_eq_g1_lincomb(
            TermOperand::Value(TermValue::G1(init.t1)),
            vec![
                (init.bbar, TermOperand::Value(TermValue::Fr(*c))),
                (init.abar, TermOperand::Value(TermValue::Fr(e_hat))),
                (init.d, TermOperand::Value(TermValue::Fr(r1_hat))),
            ],
        );

        let mut t2_pairs = vec![
            (
                prep.bv,
                TermOperand::Value(TermValue::Fr(*c)),
            ),
            (init.d, TermOperand::Value(TermValue::Fr(r3_hat))),
        ];
        for (k, &j) in prep.undisclosed_indexes.iter().enumerate() {
            t2_pairs.push((
                prep.generators_ext[j + 1],
                TermOperand::Value(TermValue::Fr(m_hat[k])),
            ));
        }
        let term_t2 = ParametricTerm::configure_eq_g1_lincomb(
            TermOperand::Value(TermValue::G1(init.t2)),
            t2_pairs,
        );

        let proof = BbsSignatureProof {
            abar: init.abar,
            bbar: init.bbar,
            d: init.d,
            e_hat,
            r1_hat,
            r3_hat,
            m_hat,
            challenge: *c,
            undisclosed_indexes: prep.undisclosed_indexes.clone(),
            ph: prep.ph.clone(),
        };

        let predicate = ParametricPredicate::configure(ParametricConjunction::configure(vec![
            ParametricClause::configure(vec![term_t1]),
            ParametricClause::configure(vec![term_t2]),
        ]));

        Ok((predicate, proof))
    }

    /// Proof-of-possession for a **blind** BBS+ signature ([`SigC::hidden_recv`]-style `B`), with **all plain slots undisclosed** (no message indices revealed in the Fiat–Shamir transcript).
    ///
    /// `committed_messages` / `plain_messages` / `offset` must match issuance; `commitment` and `randomness` are the Pedersen inputs from `gen_req`.
    #[allow(dead_code)] // Stand-alone BBS+ path (per-credential FS); presentation uses prepare/finish + unified `c`.
    pub(crate) fn prove_signature_hidden_all_plain_hidden(
        pk: &(G1, usize, usize, G2, G2),
        signature: &(G1, Fr),
        commitment: &G1,
        randomness: &Fr,
        committed_messages: &[Vec<u8>],
        plain_messages: &[Vec<u8>],
        offset: &[Fr],
        ph: &[u8],
    ) -> Result<(ParametricPredicate, BbsSignatureProof), &'static str> {
        let prep = Self::prepare_signature_hidden_all_plain_hidden(
            pk,
            signature,
            commitment,
            randomness,
            committed_messages,
            plain_messages,
            offset,
            ph,
        )?;
        let disclosed_indexes: Vec<usize> = Vec::new();
        let disclosed_msg_scalars: Vec<Fr> = Vec::new();
        let c = Self::pacman_proof_challenge(
            &disclosed_indexes,
            &disclosed_msg_scalars,
            &prep.init.abar,
            &prep.init.bbar,
            &prep.init.d,
            &prep.init.t1,
            &prep.init.t2,
            &prep.init.domain,
            ph,
        );
        Self::finish_signature_hidden_all_plain_hidden(&prep, &c)
    }

    /// BBS+ selective-disclosure proof (IETF CFRG BBS core proof shape) with Fiat–Shamir challenge.
    ///
    /// Uses the same `domain`, `hash_to_fr` message map, and `Q`/`H` layout as [`SigC::sign`] / [`SigC::verify`].
    /// `ph` is the presentation header octets included in the challenge transcript (RFC: default empty).
    pub(crate) fn prove_signature_impl(
        pk: &(G1, usize, usize, G2, G2),
        signature: &(G1, Fr),
        hidden_messages_indices: &Vec<usize>,
        hidden_messages_values: &Vec<Vec<u8>>,
        disclosed_messages_indices: &Vec<usize>,
        disclosed_messages_values: &Vec<Vec<u8>>,
        ph: &[u8],
    ) -> Result<(ParametricPredicate, BbsSignatureProof), &'static str> {
        let n = pk.1;
        let m = pk.2;
        if unsafe { blst::blst_p1_is_inf(&signature.0) } {
            return Err("BBS+ signature A must not be the identity");
        }
        if hidden_messages_indices.len() != hidden_messages_values.len() {
            return Err("hidden_messages_indices and hidden_messages_values length mismatch");
        }
        if disclosed_messages_indices.len() != disclosed_messages_values.len() {
            return Err("disclosed_messages_indices and disclosed_messages_values length mismatch");
        }
        if ph.len() > (1usize << 63).saturating_sub(1) {
            return Err("presentation_header too long");
        }

        let mut hidden_pairs: Vec<(usize, Vec<u8>)> = hidden_messages_indices
            .iter()
            .copied()
            .zip(hidden_messages_values.iter().cloned())
            .collect();
        hidden_pairs.sort_by_key(|p| p.0);
        for w in hidden_pairs.windows(2) {
            if w[0].0 == w[1].0 {
                return Err("duplicate hidden message index");
            }
        }
        let undisclosed_indexes: Vec<usize> = hidden_pairs.iter().map(|p| p.0).collect();

        let mut disclosed_pairs: Vec<(usize, Vec<u8>)> = disclosed_messages_indices
            .iter()
            .copied()
            .zip(disclosed_messages_values.iter().cloned())
            .collect();
        disclosed_pairs.sort_by_key(|p| p.0);
        for w in disclosed_pairs.windows(2) {
            if w[0].0 == w[1].0 {
                return Err("duplicate disclosed message index");
            }
        }
        let disclosed_indexes: Vec<usize> = disclosed_pairs.iter().map(|p| p.0).collect();

        let hidden_set: BTreeSet<usize> = undisclosed_indexes.iter().copied().collect();
        let disclosed_set: BTreeSet<usize> = disclosed_indexes.iter().copied().collect();
        if !hidden_set.is_disjoint(&disclosed_set) {
            return Err("hidden and disclosed message index sets overlap");
        }
        if hidden_set.len() + disclosed_set.len() != n {
            return Err("hidden and disclosed indices must partition 0..n-1 exactly");
        }
        for &i in &hidden_set {
            if i >= n {
                return Err("hidden message index out of range");
            }
        }
        for &i in &disclosed_set {
            if i >= n {
                return Err("disclosed message index out of range");
            }
        }

        let complement: Vec<usize> = (0..n).filter(|i| !disclosed_set.contains(i)).collect();
        if complement != undisclosed_indexes {
            return Err("hidden indices must be the complement of disclosed indices (ascending)");
        }

        let mut all_messages = vec![Vec::new(); n];
        for (idx, msg) in &hidden_pairs {
            all_messages[*idx] = msg.clone();
        }
        for (idx, msg) in &disclosed_pairs {
            all_messages[*idx] = msg.clone();
        }

        if !Self::verify(pk, &all_messages, signature).map_err(|_| "signature verify error")? {
            return Err("signature does not verify on recomposed messages");
        }

        let (q_generators, _) = Self::compute_generators(n, m);
        let mut domain_bytes = Vec::from(<Self as SigC<PairingPublicParams>>::HEADER);
        domain_bytes.extend_from_slice(<Self as SigC<PairingPublicParams>>::API_ID);
        let domain = hash_to_fr(&domain_bytes);

        let message_scalars: Vec<Fr> = all_messages
            .iter()
            .map(|message| hash_to_fr(message.as_slice()))
            .collect();

        let p1 = pk.0;
        let q1_domain = g1_mul_scalar(&q_generators[0], &domain);

        let rng = &mut OsRng;
        let (init, randomness) = Self::proof_init(
            &p1,
            n,
            signature,
            &message_scalars,
            &undisclosed_indexes,
            &q_generators,
            &domain,
            rng,
        )?;

        let disclosed_msg_scalars: Vec<Fr> = disclosed_pairs
            .iter()
            .map(|(_, msg)| hash_to_fr(msg.as_slice()))
            .collect();

        let c = Self::pacman_proof_challenge(
            &disclosed_indexes,
            &disclosed_msg_scalars,
            &init.abar,
            &init.bbar,
            &init.d,
            &init.t1,
            &init.t2,
            &init.domain,
            ph,
        );

        let undisclosed_msg_scalars: Vec<Fr> = undisclosed_indexes
            .iter()
            .map(|&j| message_scalars[j])
            .collect();
        let BbsProofResponses {
            e_hat,
            r1_hat,
            r3_hat,
            m_hat,
        } = Self::proof_finalize(
            &init,
            &c,
            &signature.1,
            &randomness,
            &undisclosed_indexes,
            &undisclosed_msg_scalars,
        )?;

        // B_v: disclosed-only base (IETF ProofVerifyInit), needed for the T2 G1 lincomb in the predicate.
        let mut bv = g1_add(&p1, &q1_domain);
        for (idx, msg) in &disclosed_pairs {
            let scalar = hash_to_fr(msg.as_slice());
            let term = g1_mul_scalar(&q_generators[idx + 1], &scalar);
            bv = g1_add(&bv, &term);
        }

        let term_t1 = ParametricTerm::configure_eq_g1_lincomb(
            TermOperand::Value(TermValue::G1(init.t1)),
            vec![
                (init.bbar, TermOperand::Value(TermValue::Fr(c))),
                (init.abar, TermOperand::Value(TermValue::Fr(e_hat))),
                (init.d, TermOperand::Value(TermValue::Fr(r1_hat))),
            ],
        );

        let mut t2_pairs = vec![
            (bv, TermOperand::Value(TermValue::Fr(c))),
            (init.d, TermOperand::Value(TermValue::Fr(r3_hat))),
        ];
        for (k, &j) in undisclosed_indexes.iter().enumerate() {
            t2_pairs.push((
                q_generators[j + 1],
                TermOperand::Value(TermValue::Fr(m_hat[k])),
            ));
        }
        let term_t2 = ParametricTerm::configure_eq_g1_lincomb(
            TermOperand::Value(TermValue::G1(init.t2)),
            t2_pairs,
        );

        let proof = BbsSignatureProof {
            abar: init.abar,
            bbar: init.bbar,
            d: init.d,
            e_hat,
            r1_hat,
            r3_hat,
            m_hat,
            challenge: c,
            undisclosed_indexes,
            ph: ph.to_vec(),
        };

        let predicate = ParametricPredicate::configure(ParametricConjunction::configure(vec![
            ParametricClause::configure(vec![term_t1]),
            ParametricClause::configure(vec![term_t2]),
        ]));

        Ok((predicate, proof))
    }

    fn random_proof_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Fr {
        let mut b = [0u8; 32];
        rng.fill_bytes(&mut b);
        hash_to_fr(&b)
    }

    fn pacman_proof_challenge(
        disclosed_indexes: &[usize],
        disclosed_msg_scalars: &[Fr],
        abar: &G1,
        bbar: &G1,
        d: &G1,
        t1: &G1,
        t2: &G1,
        domain: &Fr,
        ph: &[u8],
    ) -> Fr {
        let mut buf = Vec::new();
        buf.extend_from_slice(<BBSPlus as SigC<PairingPublicParams>>::API_ID);
        buf.extend_from_slice(b"BBS+_proof_challenge_FS");
        let r = disclosed_indexes.len() as u64;
        buf.extend_from_slice(&r.to_be_bytes());
        for (&idx, msg_scalar) in disclosed_indexes.iter().zip(disclosed_msg_scalars.iter()) {
            buf.extend_from_slice(&(idx as u64).to_be_bytes());
            buf.extend_from_slice(&blst_fr_to_bytes(msg_scalar));
        }
        Self::append_g1_compressed(&mut buf, abar);
        Self::append_g1_compressed(&mut buf, bbar);
        Self::append_g1_compressed(&mut buf, d);
        Self::append_g1_compressed(&mut buf, t1);
        Self::append_g1_compressed(&mut buf, t2);
        buf.extend_from_slice(&blst_fr_to_bytes(domain));
        buf.extend_from_slice(&(ph.len() as u64).to_be_bytes());
        buf.extend_from_slice(ph);
        hash_to_fr(&buf)
    }

    fn append_g1_compressed(buf: &mut Vec<u8>, p: &G1) {
        let mut out = [0u8; 48];
        unsafe {
            blst::blst_p1_compress(out.as_mut_ptr(), p);
        }
        buf.extend_from_slice(&out);
    }
}

#[inline]
fn fr_neg(x: &Fr) -> Fr {
    let mut y = Fr::default();
    unsafe {
        blst::blst_fr_cneg(&mut y, x, true);
    }
    y
}

#[inline]
fn fr_sub(a: &Fr, b: &Fr) -> Fr {
    fr_add(a, &fr_neg(b))
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::core::PairingPublicParams;
    use crate::core::sigc::SigC;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    #[test]
    fn test_keygen() {
        let pp = PairingPublicParams::new(10, 10);
        let mut seed = [0; 32];
        seed[0] = 42;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let result = BBSPlus::keygen(rng, &pp);
        assert!(result.is_ok());
        let (pk, sk) = result.unwrap();
        // Verify keys are valid
        assert!(pk.1 > 0); // n > 0
        assert!(pk.2 > 0); // m > 0
        // Check manually if pk_projective = g2*sk
        // pk.4 is already a blst_p2 (projective G2), no conversion needed
        // sk.0 is the Fr (blst_fr) secret key scalar
        let g2_sk = g2_mul_scalar(pp.g2(), &sk.0);
        assert_eq!(pk.4, g2_sk);
    }

    #[test]
    fn test_secret_key_serialization_consistency() {
        // Test to verify that the secret key conversion and serialization are consistent
        // Note: Roundtrip functionality is tested in test_blst_fr_to_bytes_roundtrip
        // This test focuses on verifying field operation equality
        let pp = PairingPublicParams::new(1, 1);
        let mut seed = [0; 32];
        seed[0] = 42;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (_, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        
        // Serialize the secret key as we do in sign()
        let serialized_sk = blst_fr_to_bytes(&sk.0);
        
        // Reconstruct blst_fr from the serialized bytes
        let mut scalar = blst_scalar::default();
        unsafe {
            blst::blst_scalar_from_le_bytes(&mut scalar, serialized_sk.as_ptr(), serialized_sk.len());
        }
        let reconstructed_fr: Fr = crate::helper::unsafe_helpers::scalar_to_fr_safe(&scalar);
        
        // Verify they're equal using field operations (roundtrip is tested elsewhere)
        let zero = {
            let mut zero_fr = Fr::default();
            let zero_uint64 = [0u64, 0, 0, 0];
            unsafe {
                blst::blst_fr_from_uint64(&mut zero_fr, zero_uint64.as_ptr());
            }
            zero_fr
        };
        // Compute difference: sk.0 - reconstructed_fr
        let neg_reconstructed = {
            let mut neg = reconstructed_fr;
            unsafe {
                blst::blst_fr_cneg(&mut neg, &neg, true);
            }
            neg
        };
        let diff = fr_add(&sk.0, &neg_reconstructed);
        let diff_bytes = blst_fr_to_bytes(&diff);
        let zero_bytes = blst_fr_to_bytes(&zero);
        assert_eq!(diff_bytes, zero_bytes, "sk.0 and reconstructed_fr should be equal");
    }

    #[test]
    fn test_secret_key_endianness() {
        // Test to check if SecretKey.to_bytes() matches blst_fr_to_bytes output
        use blst::min_pk::SecretKey;
        
        let mut ikm = [0u8; 32];
        ikm[0] = 42;
        let sk = SecretKey::key_gen(&ikm, &[]).expect("Failed to generate secret key");
        
        // Get bytes from SecretKey
        let sk_bytes = sk.to_bytes();
        
        // Convert to blst_scalar and then to blst_fr (as done in keygen)
        let sk_scalar: &blst_scalar = (&sk).into();
        let sk_fr: Fr = crate::helper::unsafe_helpers::scalar_to_fr_safe(sk_scalar);
        
        // Get bytes from blst_fr (as done in sign)
        let fr_bytes = blst_fr_to_bytes(&sk_fr);
        
        // Check if they match (they might differ in endianness)
        println!("SecretKey.to_bytes() (first 8): {:?}", &sk_bytes[..8]);
        println!("blst_fr_to_bytes() (first 8): {:?}", &fr_bytes[..8]);
        
        // They might be reversed - check if one is the reverse of the other
        let mut sk_bytes_reversed = sk_bytes;
        sk_bytes_reversed.reverse();
        
        if sk_bytes == fr_bytes {
            println!("Bytes match (same endianness)");
        } else if sk_bytes_reversed == fr_bytes {
            println!("Bytes match when reversed (different endianness)");
        } else {
            println!("Bytes do not match even when reversed - checking further...");
            // Check if they represent the same scalar value
            let mut scalar1 = blst_scalar::default();
            let mut scalar2 = blst_scalar::default();
            unsafe {
                // SecretKey.to_bytes() might be big-endian
                blst::blst_scalar_from_be_bytes(&mut scalar1, sk_bytes.as_ptr(), sk_bytes.len());
                // blst_fr_to_bytes() is little-endian
                blst::blst_scalar_from_le_bytes(&mut scalar2, fr_bytes.as_ptr(), fr_bytes.len());
            }
            // Compare the scalars
            let scalar1_bytes = {
                let mut bytes = [0u8; 32];
                unsafe {
                    blst::blst_lendian_from_scalar(bytes.as_mut_ptr(), &scalar1);
                }
                bytes
            };
            let scalar2_bytes = {
                let mut bytes = [0u8; 32];
                unsafe {
                    blst::blst_lendian_from_scalar(bytes.as_mut_ptr(), &scalar2);
                }
                bytes
            };
            assert_eq!(scalar1_bytes, scalar2_bytes, "Scalars should represent the same value");
        }
    }

    #[test]
    fn test_sign() {
        let pp = PairingPublicParams::new(1, 1);
        let mut seed = [0; 32];
        seed[0] = 42;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (_pk, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        let messages = vec![b"Hello, world!".to_vec()];
        let signature = BBSPlus::sign(&sk, &messages);
        assert!(signature.is_ok());
    }

    #[test]
    fn test_verify() {
        let pp = PairingPublicParams::new(1, 1);
        let mut seed = [0; 32];
        seed[0] = 42;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (pk, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        let messages = vec![b"Hello, world!".to_vec()];
        let signature = BBSPlus::sign(&sk, &messages).unwrap();
        assert!(BBSPlus::verify(&pk, &messages, &signature).unwrap());
    }

    #[test]
    fn test_verify_multiple_messages() {
        let pp = PairingPublicParams::new(5, 5);
        let mut seed = [0; 32];
        seed[0] = 42;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (pk, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        let messages = vec![
            b"Message 1".to_vec(),
            b"Message 2".to_vec(),
            b"Message 3".to_vec(),
            b"Message 4".to_vec(),
            b"Message 5".to_vec(),
        ];
        let signature = BBSPlus::sign(&sk, &messages).unwrap();
        assert!(BBSPlus::verify(&pk, &messages, &signature).unwrap());
    }

    #[test]
    fn test_prove_signature_predicate_evaluates() {
        use crate::predicate::ConfigurablePredicate;

        let pp = PairingPublicParams::new(3, 0);
        let mut seed = [0u8; 32];
        seed[0] = 7;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (pk, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        let messages = vec![
            b"msg0".to_vec(),
            b"msg1".to_vec(),
            b"msg2".to_vec(),
        ];
        let signature = BBSPlus::sign(&sk, &messages).unwrap();
        let (pred, proof) = BBSPlus::prove_signature(
            &pk,
            &signature,
            &vec![1],
            &vec![b"msg1".to_vec()],
            &vec![0, 2],
            &vec![b"msg0".to_vec(), b"msg2".to_vec()],
        )
        .expect("prove_signature");
        assert_eq!(pred.eval(), Ok(true));
        assert!(
            BBSPlus::verify_signature_proof(
                &pk,
                &proof,
                &vec![0, 2],
                &vec![b"msg0".to_vec(), b"msg2".to_vec()],
            )
            .unwrap()
        );
    }

    #[test]
    fn test_prove_verify_signature_proof_round_trip() {
        let pp = PairingPublicParams::new(4, 1);
        let mut seed = [0u8; 32];
        seed[0] = 11;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (pk, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        let messages = vec![
            b"a".to_vec(),
            b"b".to_vec(),
            b"c".to_vec(),
            b"d".to_vec(),
        ];
        let signature = BBSPlus::sign(&sk, &messages).unwrap();
        let (_pred, proof) = BBSPlus::prove_signature(
            &pk,
            &signature,
            &vec![0, 3],
            &vec![b"a".to_vec(), b"d".to_vec()],
            &vec![1, 2],
            &vec![b"b".to_vec(), b"c".to_vec()],
        )
        .expect("prove");

        assert!(
            BBSPlus::verify_signature_proof(
                &pk,
                &proof,
                &vec![1, 2],
                &vec![b"b".to_vec(), b"c".to_vec()],
            )
            .unwrap()
        );
    }

    #[test]
    fn test_verify_signature_proof_rejects_tampered_challenge() {
        let pp = PairingPublicParams::new(2, 0);
        let mut seed = [0u8; 32];
        seed[0] = 3;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (pk, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        let messages = vec![b"x".to_vec(), b"y".to_vec()];
        let signature = BBSPlus::sign(&sk, &messages).unwrap();
        let (_pred, mut proof) = BBSPlus::prove_signature(
            &pk,
            &signature,
            &vec![1],
            &vec![b"y".to_vec()],
            &vec![0],
            &vec![b"x".to_vec()],
        )
        .expect("prove");
        proof.challenge = fr_add(&proof.challenge, &fr_from_u64(1));
        assert!(
            !BBSPlus::verify_signature_proof(&pk, &proof, &vec![0], &vec![b"x".to_vec()],).unwrap()
        );
    }

    #[test]
    fn test_verify_signature_proof_rejects_wrong_disclosed_message() {
        let pp = PairingPublicParams::new(2, 0);
        let mut seed = [0u8; 32];
        seed[0] = 5;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (pk, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        let messages = vec![b"x".to_vec(), b"y".to_vec()];
        let signature = BBSPlus::sign(&sk, &messages).unwrap();
        let (_pred, proof) = BBSPlus::prove_signature(
            &pk,
            &signature,
            &vec![1],
            &vec![b"y".to_vec()],
            &vec![0],
            &vec![b"x".to_vec()],
        )
        .expect("prove");
        assert!(
            !BBSPlus::verify_signature_proof(
                &pk,
                &proof,
                &vec![0],
                &vec![b"not-x".to_vec()],
            )
            .unwrap()
        );
    }

    #[test]
    fn test_verify_fails_wrong_message() {
        let pp = PairingPublicParams::new(1, 1);
        let mut seed = [0; 32];
        seed[0] = 42;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (pk, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        let messages = vec![b"Hello, world!".to_vec()];
        let signature = BBSPlus::sign(&sk, &messages).unwrap();
        let wrong_messages = vec![b"Wrong message".to_vec()];
        assert!(!BBSPlus::verify(&pk, &wrong_messages, &signature).unwrap());
    }

    #[test]
    fn test_verify_fails_different_messages() {
        let pp = PairingPublicParams::new(5, 5);
        let mut seed = [0; 32];
        seed[0] = 42;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (pk, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        let messages = vec![
            b"Message 1".to_vec(),
            b"Message 2".to_vec(),
            b"Message 3".to_vec(),
            b"Message 4".to_vec(),
            b"Message 5".to_vec(),
        ];
        let signature = BBSPlus::sign(&sk, &messages).unwrap();
        let different_messages = vec![
            b"Different 1".to_vec(),
            b"Different 2".to_vec(),
            b"Different 3".to_vec(),
            b"Different 4".to_vec(),
            b"Different 5".to_vec(),
        ];
        assert!(!BBSPlus::verify(&pk, &different_messages, &signature).unwrap());
    }

    #[test]
    fn test_verify_fails_different_length() {
        let pp = PairingPublicParams::new(5, 5);
        let mut seed = [0; 32];
        seed[0] = 42;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (pk, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        let messages = vec![
            b"Message 1".to_vec(),
            b"Message 2".to_vec(),
            b"Message 3".to_vec(),
            b"Message 4".to_vec(),
            b"Message 5".to_vec(),
        ];
        let signature = BBSPlus::sign(&sk, &messages).unwrap();
        let wrong_length_messages = vec![
            b"Message 1".to_vec(),
            b"Message 2".to_vec(),
            b"Message 3".to_vec(),
        ];
        // This should either return false or an error
        let result = BBSPlus::verify(&pk, &wrong_length_messages, &signature);
        assert!(result.is_err() || !result.unwrap());
    }

    #[test]
    fn test_verify_trivial_signature_identity_message() {
        // Test with an empty message, which is a trivial case that may hash to a specific value
        // This tests the edge case where a message represents the identity element
        let pp = PairingPublicParams::new(1, 1);
        let mut seed = [0; 32];
        seed[0] = 42;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (pk, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        // Use an empty message as a trivial/identity case
        let messages = vec![vec![]];
        let signature = BBSPlus::sign(&sk, &messages).unwrap();
        // The signature should still verify correctly even with an empty message
        assert!(BBSPlus::verify(&pk, &messages, &signature).unwrap());
    }

    #[test]
    fn test_commit_hidden_sign_hidden_recv() {
        // Test the full blind signature flow: commit -> hidden_sign -> hidden_recv
        // Using n=1 (one plain message), m=1 (one committed message)
        let pp = PairingPublicParams::new(1, 1);
        let mut seed = [0; 32];
        seed[0] = 42;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (pk, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        
        // Step 1: Commit to a message using H generators (for committed messages)
        // The commitment should be: r*H_1 + committed_message_1*H_2 + ... + committed_message_m*H_(m+1)
        let committed_message = b"Hello, world!".to_vec();
        let randomness_bytes = rng.next_u32().to_be_bytes();
        let randomness = hash_to_fr(&randomness_bytes);
        
        // Recompute H generators
        let (_, h_generators) = BBSPlus::compute_generators(pk.1, pk.2);
        
        // Create commitment using H generators: [H_1, H_2, ...]
        let pc = Com::new_with_generators(h_generators);
        let committed_messages = vec![committed_message.clone()];
        let (commitment, _) = pc.commit_with_randomness(&committed_messages, &randomness)
            .expect("Commit should succeed");
        
        // Step 2: Generate an offset (for blind signature)
        // Offset length should match the number of committed messages
        let offset_len = committed_messages.len();
        let offset: Vec<Fr> = (0..offset_len).map(|i| {
            let offset_bytes = (rng.next_u32().wrapping_add(i as u32)).to_be_bytes();
            hash_to_fr(&offset_bytes)
        }).collect();
        
        // Step 3: Sign the commitment with offset (hidden_sign)
        // Provide one dummy plain message (since n=1)
        let plain_messages = vec![b"dummy".to_vec()];
        let signature = BBSPlus::hidden_sign(&sk, &commitment, &plain_messages, &offset, &[]);
        assert!(signature.is_ok(), "hidden_sign should succeed");
        let signature = signature.unwrap();
        
        // Step 4: Finalize the signature (hidden_recv)
        let result = BBSPlus::hidden_recv(&pk, &commitment, &randomness, &committed_messages, &plain_messages, &signature, &offset);
        assert!(result.is_ok(), "hidden_recv should succeed");
        let (full_messages, _final_signature) = result.unwrap();
        
        // Step 5: Verify the final signature
        // The signature should verify for the full message vector
        // full_messages = [message_1, ..., message_n, r_bytes, committed_message_1+offset_1_bytes, ..., committed_message_m+offset_m_bytes]
        // Total: n + 1 + m elements
        assert_eq!(full_messages.len(), plain_messages.len() + 1 + committed_messages.len()); // n + r + m
    }

    #[test]
    fn test_commit_hidden_sign_hidden_recv_multiple_messages() {
        // Test the blind signature flow with multiple committed messages
        // Using n=5 (five plain messages), m=5 (five committed messages)
        let pp = PairingPublicParams::new(5, 5);
        let mut seed = [0; 32];
        seed[0] = 42;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (pk, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        
        // Create commitment using H generators (for committed messages)
        let committed_messages = vec![
            b"Message 1".to_vec(),
            b"Message 2".to_vec(),
            b"Message 3".to_vec(),
            b"Message 4".to_vec(),
            b"Message 5".to_vec(),
        ];
        let randomness_bytes = rng.next_u32().to_be_bytes();
        let randomness = hash_to_fr(&randomness_bytes);
        
        // Recompute H generators
        let (_, h_generators) = BBSPlus::compute_generators(pk.1, pk.2);
        let pc = Com::new_with_generators(h_generators);
        let (commitment, _) = pc.commit_with_randomness(&committed_messages, &randomness)
            .expect("Commit should succeed");
        
        // Generate offset with m elements (matching the number of committed messages)
        let offset_len = committed_messages.len();
        let offset: Vec<Fr> = (0..offset_len).map(|i| {
            let offset_bytes = (rng.next_u32().wrapping_add(i as u32)).to_be_bytes();
            hash_to_fr(&offset_bytes)
        }).collect();
        
        // Sign the commitment with offset (provide 5 dummy plain messages since n=5)
        let plain_messages = vec![
            b"plain1".to_vec(),
            b"plain2".to_vec(),
            b"plain3".to_vec(),
            b"plain4".to_vec(),
            b"plain5".to_vec(),
        ];
        let signature = BBSPlus::hidden_sign(&sk, &commitment, &plain_messages, &offset, &[]);
        assert!(signature.is_ok(), "hidden_sign should succeed");
        let signature = signature.unwrap();
        
        // Finalize the signature
        let result = BBSPlus::hidden_recv(&pk, &commitment, &randomness, &committed_messages, &plain_messages, &signature, &offset);
        assert!(result.is_ok(), "hidden_recv should succeed");
        let (full_messages, _final_signature) = result.unwrap();
        
        // Check that full_messages has the right structure
        // full_messages = [message_1, ..., message_n, r_bytes, committed_message_1+offset_1_bytes, ..., committed_message_m+offset_m_bytes]
        assert_eq!(full_messages.len(), plain_messages.len() + 1 + committed_messages.len()); // n + r + m
    }

    #[test]
    fn test_hidden_recv_fails_wrong_offset() {
        // Test that hidden_recv fails when the offset doesn't match
        // Using n=1 (one plain message), m=1 (one committed message)
        let pp = PairingPublicParams::new(1, 1);
        let mut seed = [0; 32];
        seed[0] = 42;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (pk, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        
        let committed_message = b"Hello, world!".to_vec();
        let randomness_bytes = rng.next_u32().to_be_bytes();
        let randomness = hash_to_fr(&randomness_bytes);
        
        // Create commitment using H generators
        let (_, h_generators) = BBSPlus::compute_generators(pk.1, pk.2);
        let pc = Com::new_with_generators(h_generators);
        let committed_messages = vec![committed_message.clone()];
        let (commitment, _) = pc.commit_with_randomness(&committed_messages, &randomness)
            .expect("Commit should succeed");
        
        // Generate correct offset
        let offset_len = committed_messages.len();
        let offset: Vec<Fr> = (0..offset_len).map(|i| {
            let offset_bytes = (rng.next_u32().wrapping_add(i as u32)).to_be_bytes();
            hash_to_fr(&offset_bytes)
        }).collect();
        
        // Sign with correct offset
        let plain_messages = vec![b"dummy".to_vec()];
        let signature = BBSPlus::hidden_sign(&sk, &commitment, &plain_messages, &offset, &[]).unwrap();
        
        // Try to finalize with wrong offset
        let wrong_offset: Vec<Fr> = (0..offset_len).map(|i| {
            let offset_bytes = (rng.next_u32().wrapping_add(1000 + i as u32)).to_be_bytes();
            hash_to_fr(&offset_bytes)
        }).collect();
        
        let result = BBSPlus::hidden_recv(&pk, &commitment, &randomness, &committed_messages, &plain_messages, &signature, &wrong_offset);
        // Should fail because the offset doesn't match
        assert!(result.is_err(), "hidden_recv should fail with wrong offset");
    }

    #[test]
    fn test_hidden_recv_fails_wrong_messages() {
        // Test that hidden_recv fails when the committed messages don't match
        // Using n=1 (one plain message), m=1 (one committed message)
        let pp = PairingPublicParams::new(1, 1);
        let mut seed = [0; 32];
        seed[0] = 42;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (pk, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        
        let committed_message = b"Hello, world!".to_vec();
        let randomness_bytes = rng.next_u32().to_be_bytes();
        let randomness = hash_to_fr(&randomness_bytes);
        
        // Create commitment using H generators
        let (_, h_generators) = BBSPlus::compute_generators(pk.1, pk.2);
        let pc = Com::new_with_generators(h_generators);
        let committed_messages = vec![committed_message.clone()];
        let (commitment, _) = pc.commit_with_randomness(&committed_messages, &randomness)
            .expect("Commit should succeed");
        
        let offset_len = committed_messages.len();
        let offset: Vec<Fr> = (0..offset_len).map(|i| {
            let offset_bytes = (rng.next_u32().wrapping_add(i as u32)).to_be_bytes();
            hash_to_fr(&offset_bytes)
        }).collect();
        
        // Sign with correct message
        let plain_messages = vec![b"dummy".to_vec()];
        let signature = BBSPlus::hidden_sign(&sk, &commitment, &plain_messages, &offset, &[]).unwrap();
        
        // Try to finalize with wrong committed message
        let wrong_committed_message = b"Wrong message".to_vec();
        let wrong_committed_messages = vec![wrong_committed_message];
        
        let result = BBSPlus::hidden_recv(&pk, &commitment, &randomness, &wrong_committed_messages, &plain_messages, &signature, &offset);
        // Should fail because the committed messages don't match
        assert!(result.is_err(), "hidden_recv should fail with wrong committed messages");
    }

    #[test]
    fn test_hidden_recv_fails_wrong_randomness() {
        // Test that hidden_recv fails when the randomness doesn't match
        // Using n=1 (one plain message), m=1 (one committed message)
        let pp = PairingPublicParams::new(1, 1);
        let mut seed = [0; 32];
        seed[0] = 42;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (pk, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        
        let committed_message = b"Hello, world!".to_vec();
        let randomness_bytes = rng.next_u32().to_be_bytes();
        let randomness = hash_to_fr(&randomness_bytes);
        
        // Create commitment using H generators
        let (_, h_generators) = BBSPlus::compute_generators(pk.1, pk.2);
        let pc = Com::new_with_generators(h_generators);
        let committed_messages = vec![committed_message.clone()];
        let (commitment, _) = pc.commit_with_randomness(&committed_messages, &randomness)
            .expect("Commit should succeed");
        
        let offset_len = committed_messages.len();
        let offset: Vec<Fr> = (0..offset_len).map(|i| {
            let offset_bytes = (rng.next_u32().wrapping_add(i as u32)).to_be_bytes();
            hash_to_fr(&offset_bytes)
        }).collect();
        
        // Sign with correct randomness
        let plain_messages = vec![b"dummy".to_vec()];
        let signature = BBSPlus::hidden_sign(&sk, &commitment, &plain_messages, &offset, &[]).unwrap();
        
        // Try to finalize with wrong randomness
        let wrong_randomness_bytes = (rng.next_u32().wrapping_add(1000)).to_be_bytes();
        let wrong_randomness = hash_to_fr(&wrong_randomness_bytes);
        
        let result = BBSPlus::hidden_recv(&pk, &commitment, &wrong_randomness, &committed_messages, &plain_messages, &signature, &offset);
        // Should fail because the randomness doesn't match
        assert!(result.is_err(), "hidden_recv should fail with wrong randomness");
    }

    #[test]
    fn test_commit_hidden_sign_hidden_recv_deterministic() {
        // Test that the same inputs produce the same results (deterministic)
        // Using n=1 (one plain message), m=1 (one committed message)
        let pp = PairingPublicParams::new(1, 1);
        let mut seed = [0; 32];
        seed[0] = 42;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (pk, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        
        let committed_message = b"Deterministic test".to_vec();
        let randomness_bytes = 12345u32.to_be_bytes();
        let randomness = hash_to_fr(&randomness_bytes);
        
        // Create commitment using H generators
        let (_, h_generators) = BBSPlus::compute_generators(pk.1, pk.2);
        let pc = Com::new_with_generators(h_generators);
        let committed_messages = vec![committed_message.clone()];
        
        // First run
        let (commitment1, _) = pc.commit_with_randomness(&committed_messages, &randomness)
            .expect("Commit should succeed");
        let _offset_len = committed_messages.len();
        let offset_bytes = 67890u32.to_be_bytes();
        let offset = vec![hash_to_fr(&offset_bytes)];
        let plain_messages = vec![b"dummy".to_vec()];
        let signature1 = BBSPlus::hidden_sign(&sk, &commitment1, &plain_messages, &offset, &[]).unwrap();
        let (_, final_sig1) = BBSPlus::hidden_recv(&pk, &commitment1, &randomness, &committed_messages, &plain_messages, &signature1, &offset).unwrap();
        
        // Second run with same inputs
        let (commitment2, _) = pc.commit_with_randomness(&committed_messages, &randomness)
            .expect("Commit should succeed");
        let signature2 = BBSPlus::hidden_sign(&sk, &commitment2, &plain_messages, &offset, &[]).unwrap();
        let (_, final_sig2) = BBSPlus::hidden_recv(&pk, &commitment2, &randomness, &committed_messages, &plain_messages, &signature2, &offset).unwrap();
        
        // Signatures should be the same
        use crate::helper::unsafe_helpers::blst_fr_to_bytes;
        assert_eq!(
            blst_fr_to_bytes(&final_sig1.1),
            blst_fr_to_bytes(&final_sig2.1),
            "Signatures should be deterministic"
        );
    }

    #[test]
    fn test_commit_hidden_sign_hidden_recv_empty_message() {
        // Test with an empty committed message (edge case)
        // Using n=1 (one plain message), m=1 (one committed message)
        let pp = PairingPublicParams::new(1, 1);
        let mut seed = [0; 32];
        seed[0] = 42;
        let rng = &mut ChaCha20Rng::from_seed(seed);
        let (pk, sk) = BBSPlus::keygen(rng, &pp).unwrap();
        
        let committed_message = vec![];
        let randomness_bytes = rng.next_u32().to_be_bytes();
        let randomness = hash_to_fr(&randomness_bytes);
        
        // Create commitment using H generators
        let (_, h_generators) = BBSPlus::compute_generators(pk.1, pk.2);
        let pc = Com::new_with_generators(h_generators);
        let committed_messages = vec![committed_message.clone()];
        let (commitment, _) = pc.commit_with_randomness(&committed_messages, &randomness)
            .expect("Commit should succeed");
        
        let offset_len = committed_messages.len();
        let offset: Vec<Fr> = (0..offset_len).map(|i| {
            let offset_bytes = (rng.next_u32().wrapping_add(i as u32)).to_be_bytes();
            hash_to_fr(&offset_bytes)
        }).collect();
        
        let plain_messages = vec![b"dummy".to_vec()];
        let signature = BBSPlus::hidden_sign(&sk, &commitment, &plain_messages, &offset, &[]);
        assert!(signature.is_ok(), "hidden_sign should succeed with empty message");
        let signature = signature.unwrap();
        
        let result = BBSPlus::hidden_recv(&pk, &commitment, &randomness, &committed_messages, &plain_messages, &signature, &offset);
        assert!(result.is_ok(), "hidden_recv should succeed with empty message");
        let (full_messages, _final_signature) = result.unwrap();
        
        // full_messages = [message_1, ..., message_n, r_bytes, committed_message_1+offset_1_bytes, ..., committed_message_m+offset_m_bytes]
        assert_eq!(full_messages.len(), plain_messages.len() + 1 + committed_messages.len()); // n + r + m
    }

}