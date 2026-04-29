// Commitment scheme components and utilities
use blst::{
    blst_p1 as G1, // Using projective coordinates
    blst_fr as Fr,
};

use crate::helper::unsafe_helpers::{
    hash_to_fr,
    hash_to_g1,
    g1_mul_scalar, 
    g1_add
};

use rand_core::{RngCore, CryptoRng};

use crate::predicate::{
    ConfigurableClause, ConfigurableConjunction, ConfigurablePredicate, OperandKind, ParametricClause,
    ParametricConjunction, ParametricPredicate, ParametricTerm, SlotId, TermOperand,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitmentError {
    InvalidMessageCount {
        expected: usize,
        actual: usize,
    },
}

impl std::fmt::Display for CommitmentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CommitmentError::InvalidMessageCount { expected, actual } => {
                write!(
                    f,
                    "Invalid message count: expected {}, got {}",
                    expected, actual
                )
            }
        }
    }
}

impl std::error::Error for CommitmentError {}

#[allow(dead_code)]
pub trait Commitment {
    type Commitment: Clone + Send + Sync;
    type Message: Clone + Send + Sync;
    type Randomness: Clone + Send + Sync;

    fn commit<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        messages: &Vec<Self::Message>, 
    ) -> Result<(Self::Commitment, Self::Randomness), CommitmentError>;

    fn verify(
        &self,
        commitment: &Self::Commitment,
        messages: &Vec<Self::Message>,
        randomness: &Self::Randomness
    ) -> Result<bool, CommitmentError>;
}

#[derive(Clone)]
pub struct PedersenCommitment {
    generators: Vec<G1>,
}

// Helper function to compare G1 points by converting to affine
#[allow(dead_code)]
fn g1_eq(a: &G1, b: &G1) -> bool {
    let mut a_aff = blst::blst_p1_affine::default();
    let mut b_aff = blst::blst_p1_affine::default();
    unsafe {
        blst::blst_p1_to_affine(&mut a_aff, a);
        blst::blst_p1_to_affine(&mut b_aff, b);
        blst::blst_p1_affine_is_equal(&a_aff, &b_aff)
    }
}

// Helper function to compute the commitment: com = g_0^r * g_1^m_0 * ... * g_n^m_(n-1)
fn compute_commitment(
    generators: &[G1],
    message_scalars: &[Fr],
    randomness_scalar: &Fr,
) -> G1 {
    let mut com = g1_mul_scalar(&generators[0], randomness_scalar);
    for i in 1..generators.len() {
        let g_i_msg = g1_mul_scalar(&generators[i], &message_scalars[i-1]);
        com = g1_add(&g_i_msg, &com);
    }
    com
}

/// Compute a Pedersen commitment with explicitly given generators.
/// commitment = generators[0]*randomness + generators[1]*hash(msg_0) + ... + generators[k]*hash(msg_{k-1}).
/// So `generators.len()` must equal `messages.len() + 1`.
pub fn commit_with_generators(
    generators: &[G1],
    messages: &[Vec<u8>],
    randomness: &Fr,
) -> Result<G1, CommitmentError> {
    let expected_generators = messages.len() + 1;
    if generators.len() != expected_generators {
        return Err(CommitmentError::InvalidMessageCount {
            expected: expected_generators,
            actual: generators.len(),
        });
    }
    let message_scalars: Vec<Fr> = messages
        .iter()
        .map(|m| hash_to_fr(m.as_slice()))
        .collect();
    Ok(compute_commitment(generators, &message_scalars, randomness))
}

/// Pedersen commitment with a **scalar** in slot 0 and hash-mapped messages thereafter.
///
/// This matches the "CU (and later C) is a true scalar" layout used by BBS blind issuance:
/// `m_0` is interpreted as a serialized `Fr` (little-endian), and `m_i` for `i>0` uses `hash_to_fr`.
pub fn commit_with_generators_scalar0(
    generators: &[G1],
    messages: &[Vec<u8>],
    randomness: &Fr,
) -> Result<G1, CommitmentError> {
    use crate::helper::unsafe_helpers::bytes_to_blst_fr;
    let expected_generators = messages.len() + 1;
    if generators.len() != expected_generators {
        return Err(CommitmentError::InvalidMessageCount {
            expected: expected_generators,
            actual: generators.len(),
        });
    }
    if messages.is_empty() {
        return Ok(g1_mul_scalar(&generators[0], randomness));
    }
    let mut message_scalars: Vec<Fr> = Vec::with_capacity(messages.len());
    let m0 = bytes_to_blst_fr(messages[0].as_slice()).map_err(|_| {
        CommitmentError::InvalidMessageCount {
            expected: 32,
            actual: messages[0].len(),
        }
    })?;
    message_scalars.push(m0);
    for m in messages.iter().skip(1) {
        message_scalars.push(hash_to_fr(m.as_slice()));
    }
    Ok(compute_commitment(generators, &message_scalars, randomness))
}

impl Commitment for PedersenCommitment {

    type Message = Vec<u8>;
    type Randomness = Fr;
    type Commitment = G1;

    fn commit<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        messages: &Vec<Self::Message>,
    ) -> Result<(Self::Commitment, Self::Randomness), CommitmentError> {
        // Check that the number of messages is equal to the number of generators - 1
        let expected_count = self.generators.len() - 1;
        if messages.len() != expected_count {
            return Err(CommitmentError::InvalidMessageCount {
                expected: expected_count,
                actual: messages.len(),
            });
        }

        // Hash messages to scalars
        let message_scalars: Vec<Fr> = messages.iter().map(|message| {
            hash_to_fr(message.as_slice())
        }).collect();

        // TODO: Add domain separator to randomness
        let randomness = rng.next_u32().to_be_bytes();
        let randomness_scalar = hash_to_fr(&randomness);

        // Compute the commitment using the helper function
        let com = compute_commitment(&self.generators, &message_scalars, &randomness_scalar);
        Ok((com.into(), randomness_scalar))
    }

    fn verify(
        &self,
        commitment: &Self::Commitment,
        messages: &Vec<Self::Message>,
        randomness: &Self::Randomness
    ) -> Result<bool, CommitmentError> {
        // Check that the number of messages is equal to the number of generators - 1
        let expected_count = self.generators.len() - 1;
        if messages.len() != expected_count {
            return Err(CommitmentError::InvalidMessageCount {
                expected: expected_count,
                actual: messages.len(),
            });
        }

        // Recompute the commitment from the messages and randomness

        // Hash messages to scalars
        let message_scalars: Vec<Fr> = messages.iter().map(|message| {
            hash_to_fr(message.as_slice())
        }).collect();

        // Compute the commitment using the helper function
        let com = compute_commitment(&self.generators, &message_scalars, randomness);
         
        Ok(g1_eq(&com, commitment))
    }
}

impl PedersenCommitment {
    /// Create a new PedersenCommitment instance with randomly generated generators
    pub fn new_with_length<R: RngCore + CryptoRng>(
        rng: &mut R,
        length: usize,
    ) -> Self {
        let mut generators = Vec::with_capacity(length);
        for _ in 0..length {
            let mut seed = [0u8; 32];
            rng.fill_bytes(&mut seed);
            let g = hash_to_g1(&seed);
            generators.push(g);
        }
        Self { generators }
    }

    /// Create a new PedersenCommitment instance with provided generators
    pub fn new_with_generators(generators: Vec<G1>) -> Self {
        Self { generators }
    }

    /// Get a reference to the generators vector
    pub fn generators(&self) -> &Vec<G1> {
        &self.generators
    }

    /// Commits to messages using a caller-provided Fr randomness scalar.
    /// 
    /// # Arguments
    /// * `messages` - Vector of messages to commit to
    /// * `randomness` - The randomness value as an Fr scalar
    /// 
    /// # Returns
    /// * `Ok((commitment, randomness_scalar))` on success
    /// * `Err(CommitmentError)` if the number of messages doesn't match the expected count
    pub fn commit_with_randomness(
        &self,
        messages: &Vec<Vec<u8>>,
        randomness: &Fr,
    ) -> Result<(G1, Fr), CommitmentError> {
        // Check that the number of messages is equal to the number of generators - 1
        let expected_count = self.generators.len() - 1;
        if messages.len() != expected_count {
            return Err(CommitmentError::InvalidMessageCount {
                expected: expected_count,
                actual: messages.len(),
            });
        }

        // Hash messages to scalars
        let message_scalars: Vec<Fr> = messages.iter().map(|message| {
            hash_to_fr(message.as_slice())
        }).collect();

        // Compute the commitment using the helper function
        let com = compute_commitment(&self.generators, &message_scalars, randomness);
        Ok((com.into(), *randomness))
    }

    /// Commits to messages using caller-provided Fr message scalars and Fr randomness scalar.
    /// 
    /// # Arguments
    /// * `message_scalars` - Vector of message scalars (Fr elements) to commit to
    /// * `randomness` - The randomness value as an Fr scalar
    /// 
    /// # Returns
    /// * `Ok((commitment, randomness_scalar))` on success
    /// * `Err(CommitmentError)` if the number of messages doesn't match the expected count
    pub fn commit_with_message_scalars(
        &self,
        message_scalars: &Vec<Fr>,
        randomness: &Fr,
    ) -> Result<(G1, Fr), CommitmentError> {
        // Check that the number of messages is equal to the number of generators - 1
        let expected_count = self.generators.len() - 1;
        if message_scalars.len() != expected_count {
            return Err(CommitmentError::InvalidMessageCount {
                expected: expected_count,
                actual: message_scalars.len(),
            });
        }

        // Compute the commitment using the helper function (no hashing needed, messages are already scalars)
        let com = compute_commitment(&self.generators, message_scalars, randomness);
        Ok((com.into(), *randomness))
    }

    pub fn add_offset(
        &self,
        com: &G1, 
        offset: &Vec<Fr>
    ) -> Result<G1, CommitmentError> {

        // Check that the number of offset is equal to the number of generators - 1
        let expected_count = self.generators.len() - 1;
        if offset.len() != expected_count {
            return Err(CommitmentError::InvalidMessageCount {
                expected: expected_count,
                actual: offset.len(),
            });
        }

        // com = com + self.generators[1] * offset[0] + self.generators[2] * offset[1] + ... + self.generators[n] * offset[n-1]
        // Note: generators[0] is for randomness, so offsets start from generators[1] (message generators)
        let mut com = com.clone();
        for i in 0..offset.len() {
            let gen_offset = g1_mul_scalar(&self.generators[i + 1], &offset[i]);
            com = g1_add(&com, &gen_offset);
        }
        Ok(com)
    }

    /// Sub-predicate for the Pedersen opening: one clause, one equation (placeholders until assigned).
    ///
    /// \[C = g_0 \cdot r + \sum_{j=0}^{n-1} g_{j+1} \cdot m_j\]
    /// where \(C\) is the commitment (`commitment_slot`, G1), \(r\) is `randomness_slot`, and each
    /// \(m_j\) is `message_scalar_slots[j]` (Fr). The \(g_i\) are this instance's generators.
    /// `message_scalar_slots.len()` must equal `self.generators().len() - 1`.
    pub fn commit_add_predicate(
        &self,
        commitment_slot: SlotId,
        randomness_slot: SlotId,
        message_scalar_slots: &[SlotId],
    ) -> Result<ParametricPredicate, CommitmentError> {
        let expected_messages = self.generators.len().saturating_sub(1);
        if message_scalar_slots.len() != expected_messages {
            return Err(CommitmentError::InvalidMessageCount {
                expected: expected_messages,
                actual: message_scalar_slots.len(),
            });
        }

        let mut rhs_pairs: Vec<(G1, TermOperand)> =
            Vec::with_capacity(self.generators.len());
        rhs_pairs.push((
            self.generators[0],
            TermOperand::placeholder(randomness_slot, OperandKind::Fr),
        ));
        for (g, slot) in self.generators.iter().skip(1).zip(message_scalar_slots.iter()) {
            rhs_pairs.push((*g, TermOperand::placeholder(*slot, OperandKind::Fr)));
        }

        let term = ParametricTerm::configure_eq_g1_lincomb(
            TermOperand::placeholder(commitment_slot, OperandKind::G1),
            rhs_pairs,
        );
        let clause = ParametricClause::configure(vec![term]);
        Ok(ParametricPredicate::configure(ParametricConjunction::configure(vec![
            clause,
        ])))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper::unsafe_helpers::hash_to_g1;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    // Helper function to compare G1 points by converting to affine
    fn g1_eq(a: &G1, b: &G1) -> bool {
        let mut a_aff = blst::blst_p1_affine::default();
        let mut b_aff = blst::blst_p1_affine::default();
        unsafe {
            blst::blst_p1_to_affine(&mut a_aff, a);
            blst::blst_p1_to_affine(&mut b_aff, b);
            blst::blst_p1_affine_is_equal(&a_aff, &b_aff)
        }
    }

    // Helper function to create generators for testing
    fn create_generators(count: usize) -> Vec<G1> {
        let mut generators = Vec::with_capacity(count);
        for i in 0..count {
            let seed = format!("generator_{}", i);
            let g = hash_to_g1(seed.as_bytes());
            generators.push(g);
        }
        generators
    }

    // Helper function to create a wrong randomness (different from the original)
    fn create_wrong_randomness(original: &Fr) -> Fr {
        use crate::helper::unsafe_helpers::fr_add;
        use crate::helper::unsafe_helpers::fr_from_u64;
        // Add 1 to the original randomness to make it wrong
        fr_add(original, &fr_from_u64(1))
    }

    #[test]
    fn commit_add_predicate_opening_equation() {
        use crate::helper::unsafe_helpers::fr_from_u64;
        use crate::predicate::{ConfigurablePredicate, TermValue};

        let generators = create_generators(3); // r + 2 messages
        let pc = PedersenCommitment::new_with_generators(generators.clone());
        let mut p = pc
            .commit_add_predicate(
                SlotId(10001),
                SlotId(10002),
                &[SlotId(10003), SlotId(10004)],
            )
            .unwrap();

        assert_eq!(p.conjunction().clauses().len(), 1);
        let clause = &p.conjunction().clauses()[0];
        assert_eq!(clause.terms().len(), 1);

        let r = fr_from_u64(8);
        let m0 = fr_from_u64(11);
        let m1 = fr_from_u64(13);
        let (com, _) = pc
            .commit_with_message_scalars(&vec![m0, m1], &r)
            .unwrap();

        p.assign(SlotId(10001), TermValue::G1(com)).unwrap();
        p.assign(SlotId(10002), TermValue::Fr(r)).unwrap();
        p.assign(SlotId(10003), TermValue::Fr(m0)).unwrap();
        p.assign(SlotId(10004), TermValue::Fr(m1)).unwrap();
        assert_eq!(p.eval(), Ok(true));

        // Wrong opening makes the new conjunct false → whole conjunction false
        let mut p2 = pc
            .commit_add_predicate(
                SlotId(10001),
                SlotId(10002),
                &[SlotId(10003), SlotId(10004)],
            )
            .unwrap();
        p2.assign(SlotId(10001), TermValue::G1(com)).unwrap();
        p2.assign(SlotId(10002), TermValue::Fr(r)).unwrap();
        p2.assign(SlotId(10003), TermValue::Fr(m0)).unwrap();
        p2.assign(SlotId(10004), TermValue::Fr(fr_from_u64(999))).unwrap();
        assert_eq!(p2.eval(), Ok(false));
    }

    #[test]
    fn test_commit_rejects_mismatched_generators_and_messages() {
        // Negative test: commit should fail when number of generators doesn't match number of messages
        let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
        
        // Test case 1: Too few messages (generators = 4, messages = 1, expected = 3)
        let generators = create_generators(4); // 1 for randomness + 3 for messages
        let cp = PedersenCommitment::new_with_generators(generators);
        let messages = vec![vec![1, 2, 3]]; // Only 1 message, but need 3
        let result = cp.commit( &mut rng, &messages);
        assert!(result.is_err(), "Commit should reject when too few messages provided");
        match result {
            Err(CommitmentError::InvalidMessageCount { expected, actual }) => {
                assert_eq!(expected, 3, "Expected 3 messages for 4 generators");
                assert_eq!(actual, 1, "Got 1 message");
            }
            _ => panic!("Expected InvalidMessageCount error"),
        }

        // Test case 2: Too many messages (generators = 2, messages = 3, expected = 1)
        let generators = create_generators(2); // 1 for randomness + 1 for message
        let cp = PedersenCommitment::new_with_generators(generators);
        let messages = vec![vec![1, 2], vec![3, 4], vec![5, 6]]; // 3 messages, but need 1
        let result = cp.commit( &mut rng, &messages);
        assert!(result.is_err(), "Commit should reject when too many messages provided");
        match result {
            Err(CommitmentError::InvalidMessageCount { expected, actual }) => {
                assert_eq!(expected, 1, "Expected 1 message for 2 generators");
                assert_eq!(actual, 3, "Got 3 messages");
            }
            _ => panic!("Expected InvalidMessageCount error"),
        }

        // Test case 3: Empty messages (generators = 2, messages = 0, expected = 1)
        let generators = create_generators(2); // 1 for randomness + 1 for message
        let cp = PedersenCommitment::new_with_generators(generators);
        let messages: Vec<Vec<u8>> = vec![]; // 0 messages, but need 1
        let result = cp.commit( &mut rng, &messages);
        assert!(result.is_err(), "Commit should reject when no messages provided");
        match result {
            Err(CommitmentError::InvalidMessageCount { expected, actual }) => {
                assert_eq!(expected, 1, "Expected 1 message for 2 generators");
                assert_eq!(actual, 0, "Got 0 messages");
            }
            _ => panic!("Expected InvalidMessageCount error"),
        }
    }

    #[test]
    fn test_commit_message_size_1() {
        // Compute some commitment of a message vector of size 1
        let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
        let generators = create_generators(2); // 1 for randomness + 1 for message
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let messages = vec![vec![1, 2, 3, 4, 5]];
        let (commitment, _randomness) = cp.commit( &mut rng, &messages).expect("Commit should succeed");
        
        // Verify the commitment is not the identity point
        let identity = G1::default();
        assert!(!g1_eq(&commitment, &identity), "Commitment should not be identity");
    }

    #[test]
    fn test_commit_message_size_n() {
        // Compute some commitment of a message vector of size n (randomly picked, larger than 1)
        let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
        let n = 5; // Randomly picked size > 1
        let generators = create_generators(n + 1); // 1 for randomness + n for messages
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let messages: Vec<Vec<u8>> = (0..n).map(|i| vec![i as u8, (i * 2) as u8, (i * 3) as u8]).collect();
        let (commitment, _randomness) = cp.commit( &mut rng, &messages).expect("Commit should succeed");
        
        // Verify the commitment is not the identity point
        let identity = G1::default();
        assert!(!g1_eq(&commitment, &identity), "Commitment should not be identity");
    }

    #[test]
    fn test_verify_accepts_valid_message_size_1() {
        // Compute a commitment over a message vector of size 1 and verify it against the valid randomness (verify accepts)
        let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
        let generators = create_generators(2); // 1 for randomness + 1 for message
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let messages = vec![vec![1, 2, 3, 4, 5]];
        let (commitment, randomness) = cp.commit( &mut rng, &messages).expect("Commit should succeed");
        
        // Verify with correct messages and randomness
        let result = cp.verify( &commitment, &messages, &randomness).expect("Verify should not return error");
        assert!(result, "Verify should accept valid commitment with correct messages and randomness");
    }

    #[test]
    fn test_verify_accepts_valid_message_size_n() {
        // Compute a commitment over a message vector of size n (randomly picked, larger than 1) and verify it against the valid randomness (verify accepts)
        let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
        let n = 7; // Randomly picked size > 1
        let generators = create_generators(n + 1); // 1 for randomness + n for messages
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let messages: Vec<Vec<u8>> = (0..n).map(|i| vec![i as u8, (i * 2) as u8, (i * 3) as u8]).collect();
        let (commitment, randomness) = cp.commit( &mut rng, &messages).expect("Commit should succeed");
        
        // Verify with correct messages and randomness
        let result = cp.verify( &commitment, &messages, &randomness).expect("Verify should not return error");
        assert!(result, "Verify should accept valid commitment with correct messages and randomness");
    }

    #[test]
    fn test_verify_rejects_wrong_message_size_1() {
        // Compute a commitment and verify it against a wrong message of size 1 (verify must reject)
        let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
        let generators = create_generators(2); // 1 for randomness + 1 for message
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let messages = vec![vec![1, 2, 3, 4, 5]];
        let (commitment, randomness) = cp.commit( &mut rng, &messages).expect("Commit should succeed");
        
        // Verify with wrong message
        let wrong_messages = vec![vec![9, 9, 9, 9, 9]];
        let result = cp.verify( &commitment, &wrong_messages, &randomness).expect("Verify should not return error");
        assert!(!result, "Verify should reject commitment with wrong message");
    }

    #[test]
    fn test_verify_rejects_wrong_message_size_n() {
        // Compute a commitment and verify it against a wrong message of size n (randomly picked, larger than 1) (verify must reject)
        let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
        let n = 4; // Randomly picked size > 1
        let generators = create_generators(n + 1); // 1 for randomness + n for messages
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let messages: Vec<Vec<u8>> = (0..n).map(|i| vec![i as u8, (i * 2) as u8, (i * 3) as u8]).collect();
        let (commitment, randomness) = cp.commit( &mut rng, &messages).expect("Commit should succeed");
        
        // Verify with wrong messages (different content)
        let wrong_messages: Vec<Vec<u8>> = (0..n).map(|i| vec![(i + 100) as u8, (i + 200) as u8, (i + 300) as u8]).collect();
        let result = cp.verify( &commitment, &wrong_messages, &randomness).expect("Verify should not return error");
        assert!(!result, "Verify should reject commitment with wrong messages");
    }

    #[test]
    fn test_verify_rejects_wrong_randomness_size_1() {
        // Compute a commitment and verify it against a valid message of size 1, but wrong randomness (verify must reject)
        let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
        let generators = create_generators(2); // 1 for randomness + 1 for message
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let messages = vec![vec![1, 2, 3, 4, 5]];
        let (commitment, randomness) = cp.commit( &mut rng, &messages).expect("Commit should succeed");
        
        // Verify with correct messages but wrong randomness
        let wrong_randomness = create_wrong_randomness(&randomness);
        let result = cp.verify( &commitment, &messages, &wrong_randomness).expect("Verify should not return error");
        assert!(!result, "Verify should reject commitment with wrong randomness");
    }

    #[test]
    fn test_verify_rejects_wrong_randomness_size_n() {
        // Compute a commitment and verify it against a valid message of size n (randomly picked, larger than 1), but wrong randomness (verify must reject)
        let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
        let n = 6; // Randomly picked size > 1
        let generators = create_generators(n + 1); // 1 for randomness + n for messages
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let messages: Vec<Vec<u8>> = (0..n).map(|i| vec![i as u8, (i * 2) as u8, (i * 3) as u8]).collect();
        let (commitment, randomness) = cp.commit( &mut rng, &messages).expect("Commit should succeed");
        
        // Verify with correct messages but wrong randomness
        let wrong_randomness = create_wrong_randomness(&randomness);
        let result = cp.verify( &commitment, &messages, &wrong_randomness).expect("Verify should not return error");
        assert!(!result, "Verify should reject commitment with wrong randomness");
    }

    #[test]
    fn test_commit_rejects_invalid_message_count() {
        // Test that commit returns an error when message count doesn't match generators
        let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
        let generators = create_generators(3); // 1 for randomness + 2 for messages
        let cp = PedersenCommitment::new_with_generators(generators);
        
        // Try to commit with wrong number of messages (1 instead of 2)
        let messages = vec![vec![1, 2, 3]];
        let result = cp.commit( &mut rng, &messages);
        
        assert!(result.is_err(), "Commit should return error for invalid message count");
        match result {
            Err(CommitmentError::InvalidMessageCount { expected, actual }) => {
                assert_eq!(expected, 2, "Expected 2 messages");
                assert_eq!(actual, 1, "Got 1 message");
            }
            _ => panic!("Expected InvalidMessageCount error"),
        }
    }

    #[test]
    fn test_verify_rejects_invalid_message_count() {
        // Test that verify returns an error when message count doesn't match generators
        let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
        let generators = create_generators(3); // 1 for randomness + 2 for messages
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let messages = vec![vec![1, 2, 3], vec![4, 5, 6]];
        let (commitment, randomness) = cp.commit( &mut rng, &messages).expect("Commit should succeed");
        
        // Try to verify with wrong number of messages (1 instead of 2)
        let wrong_messages = vec![vec![1, 2, 3]];
        let result = cp.verify( &commitment, &wrong_messages, &randomness);
        
        assert!(result.is_err(), "Verify should return error for invalid message count");
        match result {
            Err(CommitmentError::InvalidMessageCount { expected, actual }) => {
                assert_eq!(expected, 2, "Expected 2 messages");
                assert_eq!(actual, 1, "Got 1 message");
            }
            _ => panic!("Expected InvalidMessageCount error"),
        }
    }

    #[test]
    fn test_commit_with_randomness_success() {
        // Test that commit_with_randomness works with an Fr randomness value
        let generators = create_generators(2); // 1 for randomness + 1 for message
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let messages = vec![vec![1, 2, 3, 4, 5]];
        let randomness_u32 = 42u32;
        // Convert u32 to Fr via hashing (same method as before)
        let randomness_bytes = randomness_u32.to_be_bytes();
        let randomness_fr = hash_to_fr(&randomness_bytes);
        
        let (commitment, randomness_scalar) = cp.commit_with_randomness( &messages, &randomness_fr)
            .expect("Commit should succeed");
        
        // Verify the commitment is not the identity point
        let identity = G1::default();
        assert!(!g1_eq(&commitment, &identity), "Commitment should not be identity");
        
        // Verify that the commitment can be verified with the returned randomness
        let result = cp.verify( &commitment, &messages, &randomness_scalar)
            .expect("Verify should not return error");
        assert!(result, "Commitment should verify correctly");
    }

    #[test]
    fn test_commit_with_randomness_deterministic() {
        // Test that commit_with_randomness is deterministic (same inputs produce same outputs)
        let generators = create_generators(3); // 1 for randomness + 2 for messages
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let messages = vec![vec![1, 2, 3], vec![4, 5, 6]];
        let randomness_u32 = 12345u32;
        // Convert u32 to Fr via hashing
        let randomness_bytes = randomness_u32.to_be_bytes();
        let randomness_fr = hash_to_fr(&randomness_bytes);
        
        let (commitment1, randomness_scalar1) = cp.commit_with_randomness( &messages, &randomness_fr)
            .expect("Commit should succeed");
        let (commitment2, randomness_scalar2) = cp.commit_with_randomness( &messages, &randomness_fr)
            .expect("Commit should succeed");
        
        // Same inputs should produce same outputs
        assert!(g1_eq(&commitment1, &commitment2), "Commitments should be identical for same inputs");
        
        // Randomness scalars should also be the same
        use crate::helper::unsafe_helpers::blst_fr_to_bytes;
        assert_eq!(
            blst_fr_to_bytes(&randomness_scalar1),
            blst_fr_to_bytes(&randomness_scalar2),
            "Randomness scalars should be identical for same Fr input"
        );
    }

    #[test]
    fn test_commit_with_randomness_different_values() {
        // Test that different Fr randomness values produce different commitments
        let generators = create_generators(2); // 1 for randomness + 1 for message
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let messages = vec![vec![1, 2, 3, 4, 5]];
        
        // Convert u32 to Fr via hashing
        let randomness_fr1 = hash_to_fr(&100u32.to_be_bytes());
        let randomness_fr2 = hash_to_fr(&200u32.to_be_bytes());
        
        let (commitment1, _randomness1) = cp.commit_with_randomness( &messages, &randomness_fr1)
            .expect("Commit should succeed");
        let (commitment2, _randomness2) = cp.commit_with_randomness( &messages, &randomness_fr2)
            .expect("Commit should succeed");
        
        // Different randomness values should produce different commitments
        assert!(!g1_eq(&commitment1, &commitment2), "Different randomness values should produce different commitments");
    }

    #[test]
    fn test_commit_with_randomness_matches_regular_commit() {
        // Test that commit_with_randomness produces verifiable commitments
        let generators = create_generators(2); // 1 for randomness + 1 for message
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let messages = vec![vec![1, 2, 3, 4, 5]];
        let randomness_u32 = 999u32;
        // Convert u32 to Fr via hashing
        let randomness_bytes = randomness_u32.to_be_bytes();
        let randomness_fr = hash_to_fr(&randomness_bytes);
        
        // Use commit_with_randomness
        let (commitment1, randomness_scalar1) = cp.commit_with_randomness( &messages, &randomness_fr)
            .expect("Commit should succeed");
        
        // Verify the commitment can be verified
        let result = cp.verify( &commitment1, &messages, &randomness_scalar1)
            .expect("Verify should not return error");
        assert!(result, "Commitment from commit_with_randomness should verify correctly");
    }

    #[test]
    fn test_commit_with_randomness_rejects_invalid_message_count() {
        // Test that commit_with_randomness returns an error when message count doesn't match generators
        let generators = create_generators(4); // 1 for randomness + 3 for messages
        let cp = PedersenCommitment::new_with_generators(generators);
        
        // Try to commit with wrong number of messages (1 instead of 3)
        let messages = vec![vec![1, 2, 3]];
        // Convert u32 to Fr via hashing
        let randomness_fr = hash_to_fr(&42u32.to_be_bytes());
        let result = cp.commit_with_randomness( &messages, &randomness_fr);
        
        assert!(result.is_err(), "Commit should return error for invalid message count");
        match result {
            Err(CommitmentError::InvalidMessageCount { expected, actual }) => {
                assert_eq!(expected, 3, "Expected 3 messages for 4 generators");
                assert_eq!(actual, 1, "Got 1 message");
            }
            _ => panic!("Expected InvalidMessageCount error"),
        }
    }

    #[test]
    fn test_commit_with_randomness_size_n() {
        // Test commit_with_randomness with multiple messages
        let n = 5;
        let generators = create_generators(n + 1); // 1 for randomness + n for messages
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let messages: Vec<Vec<u8>> = (0..n).map(|i| vec![i as u8, (i * 2) as u8, (i * 3) as u8]).collect();
        let randomness_u32 = 54321u32;
        // Convert u32 to Fr via hashing
        let randomness_bytes = randomness_u32.to_be_bytes();
        let randomness_fr = hash_to_fr(&randomness_bytes);
        
        let (commitment, randomness_scalar) = cp.commit_with_randomness( &messages, &randomness_fr)
            .expect("Commit should succeed");
        
        // Verify the commitment is not the identity point
        let identity = G1::default();
        assert!(!g1_eq(&commitment, &identity), "Commitment should not be identity");
        
        // Verify that the commitment can be verified
        let result = cp.verify( &commitment, &messages, &randomness_scalar)
            .expect("Verify should not return error");
        assert!(result, "Commitment should verify correctly");
    }

    #[test]
    fn test_commit_with_message_scalars_success() {
        // Test that commit_with_message_scalars works with Fr message scalars and Fr randomness
        let generators = create_generators(2); // 1 for randomness + 1 for message
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let message_scalars = vec![hash_to_fr(&[1, 2, 3, 4, 5])];
        let randomness_fr = hash_to_fr(&42u32.to_be_bytes());
        
        let (commitment, randomness_scalar) = cp.commit_with_message_scalars( &message_scalars, &randomness_fr)
            .expect("Commit should succeed");
        
        // Verify the commitment is not the identity point
        let identity = G1::default();
        assert!(!g1_eq(&commitment, &identity), "Commitment should not be identity");
        
        // Verify that the commitment matches what we'd get from commit_with_randomness with the same scalars
        let messages = vec![vec![1, 2, 3, 4, 5]];
        let (commitment2, randomness_scalar2) = cp.commit_with_randomness( &messages, &randomness_fr)
            .expect("Commit should succeed");
        
        assert!(g1_eq(&commitment, &commitment2), "Commitments should match when using same message scalars");
        use crate::helper::unsafe_helpers::blst_fr_to_bytes;
        assert_eq!(
            blst_fr_to_bytes(&randomness_scalar),
            blst_fr_to_bytes(&randomness_scalar2),
            "Randomness scalars should match"
        );
    }

    #[test]
    fn test_commit_with_message_scalars_deterministic() {
        // Test that commit_with_message_scalars is deterministic (same inputs produce same outputs)
        let generators = create_generators(3); // 1 for randomness + 2 for messages
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let message_scalars = vec![hash_to_fr(&[1, 2, 3]), hash_to_fr(&[4, 5, 6])];
        let randomness_fr = hash_to_fr(&12345u32.to_be_bytes());
        
        let (commitment1, randomness_scalar1) = cp.commit_with_message_scalars( &message_scalars, &randomness_fr)
            .expect("Commit should succeed");
        let (commitment2, randomness_scalar2) = cp.commit_with_message_scalars( &message_scalars, &randomness_fr)
            .expect("Commit should succeed");
        
        // Same inputs should produce same outputs
        assert!(g1_eq(&commitment1, &commitment2), "Commitments should be identical for same inputs");
        
        // Randomness scalars should also be the same
        use crate::helper::unsafe_helpers::blst_fr_to_bytes;
        assert_eq!(
            blst_fr_to_bytes(&randomness_scalar1),
            blst_fr_to_bytes(&randomness_scalar2),
            "Randomness scalars should be identical for same Fr input"
        );
    }

    #[test]
    fn test_commit_with_message_scalars_different_values() {
        // Test that different Fr message scalars produce different commitments
        let generators = create_generators(2); // 1 for randomness + 1 for message
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let randomness_fr = hash_to_fr(&100u32.to_be_bytes());
        
        let message_scalars1 = vec![hash_to_fr(&[1, 2, 3, 4, 5])];
        let message_scalars2 = vec![hash_to_fr(&[6, 7, 8, 9, 10])];
        
        let (commitment1, _randomness1) = cp.commit_with_message_scalars( &message_scalars1, &randomness_fr)
            .expect("Commit should succeed");
        let (commitment2, _randomness2) = cp.commit_with_message_scalars( &message_scalars2, &randomness_fr)
            .expect("Commit should succeed");
        
        // Different message scalars should produce different commitments
        assert!(!g1_eq(&commitment1, &commitment2), "Different message scalars should produce different commitments");
    }

    #[test]
    fn test_commit_with_message_scalars_different_randomness() {
        // Test that different Fr randomness values produce different commitments
        let generators = create_generators(2); // 1 for randomness + 1 for message
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let message_scalars = vec![hash_to_fr(&[1, 2, 3, 4, 5])];
        
        let randomness_fr1 = hash_to_fr(&100u32.to_be_bytes());
        let randomness_fr2 = hash_to_fr(&200u32.to_be_bytes());
        
        let (commitment1, _randomness1) = cp.commit_with_message_scalars( &message_scalars, &randomness_fr1)
            .expect("Commit should succeed");
        let (commitment2, _randomness2) = cp.commit_with_message_scalars( &message_scalars, &randomness_fr2)
            .expect("Commit should succeed");
        
        // Different randomness values should produce different commitments
        assert!(!g1_eq(&commitment1, &commitment2), "Different randomness values should produce different commitments");
    }

    #[test]
    fn test_commit_with_message_scalars_matches_commit_with_randomness() {
        // Test that commit_with_message_scalars produces the same result as commit_with_randomness
        // when using the same message scalars (after hashing)
        let generators = create_generators(2); // 1 for randomness + 1 for message
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let messages = vec![vec![1, 2, 3, 4, 5]];
        let message_scalars = vec![hash_to_fr(&[1, 2, 3, 4, 5])];
        let randomness_fr = hash_to_fr(&999u32.to_be_bytes());
        
        // Use commit_with_message_scalars
        let (commitment1, randomness_scalar1) = cp.commit_with_message_scalars( &message_scalars, &randomness_fr)
            .expect("Commit should succeed");
        
        // Use commit_with_randomness (which hashes messages internally)
        let (commitment2, randomness_scalar2) = cp.commit_with_randomness( &messages, &randomness_fr)
            .expect("Commit should succeed");
        
        // They should produce the same commitment since message_scalars are the hashed versions of messages
        assert!(g1_eq(&commitment1, &commitment2), "Commitments should match when using same message scalars");
        use crate::helper::unsafe_helpers::blst_fr_to_bytes;
        assert_eq!(
            blst_fr_to_bytes(&randomness_scalar1),
            blst_fr_to_bytes(&randomness_scalar2),
            "Randomness scalars should match"
        );
    }

    #[test]
    fn test_commit_with_message_scalars_rejects_invalid_message_count() {
        // Test that commit_with_message_scalars returns an error when message count doesn't match generators
        let generators = create_generators(4); // 1 for randomness + 3 for messages
        let cp = PedersenCommitment::new_with_generators(generators);
        
        // Try to commit with wrong number of message scalars (1 instead of 3)
        let message_scalars = vec![hash_to_fr(&[1, 2, 3])];
        let randomness_fr = hash_to_fr(&42u32.to_be_bytes());
        let result = cp.commit_with_message_scalars( &message_scalars, &randomness_fr);
        
        assert!(result.is_err(), "Commit should return error for invalid message count");
        match result {
            Err(CommitmentError::InvalidMessageCount { expected, actual }) => {
                assert_eq!(expected, 3, "Expected 3 message scalars for 4 generators");
                assert_eq!(actual, 1, "Got 1 message scalar");
            }
            _ => panic!("Expected InvalidMessageCount error"),
        }
    }

    #[test]
    fn test_commit_with_message_scalars_size_n() {
        // Test commit_with_message_scalars with multiple message scalars
        let n = 5;
        let generators = create_generators(n + 1); // 1 for randomness + n for messages
        let cp = PedersenCommitment::new_with_generators(generators);
        
        let message_scalars: Vec<Fr> = (0..n).map(|i| hash_to_fr(&[i as u8, (i * 2) as u8, (i * 3) as u8])).collect();
        let randomness_fr = hash_to_fr(&54321u32.to_be_bytes());
        
        let (commitment, randomness_scalar) = cp.commit_with_message_scalars( &message_scalars, &randomness_fr)
            .expect("Commit should succeed");
        
        // Verify the commitment is not the identity point
        let identity = G1::default();
        assert!(!g1_eq(&commitment, &identity), "Commitment should not be identity");
        
        // Verify that we can recompute the same commitment using compute_commitment directly
        let recomputed = compute_commitment(cp.generators(), &message_scalars, &randomness_scalar);
        assert!(g1_eq(&commitment, &recomputed), "Recomputed commitment should match");
    }
}