use blst::{blst_fr, blst_scalar};

/*pub(crate) fn random_scalar_with_rng<R: RngCore>(rng: &mut R) -> blst_scalar {
    let mut ikm = [0u8; 32];
    rng.fill_bytes(&mut ikm);

    let sk = SecretKey::key_gen(&ikm, &[])
        .expect("key_gen failed");

    sk.as_scalar().clone()
}*/

/// Converts a SecretKey to blst_fr exactly, preserving the scalar value.
/// 
/// SecretKey.to_bytes() returns big-endian bytes, so we convert them to blst_scalar
/// using blst_scalar_from_be_bytes, then convert to blst_fr (they have the same memory layout).
#[allow(dead_code)]
pub(crate) fn secret_key_to_fr_exact(sk: &blst::min_pk::SecretKey) -> blst_fr {
    let bytes = sk.to_bytes();
    
    // Convert big-endian bytes to blst_scalar
    let mut scalar = blst_scalar::default();
    unsafe {
        blst::blst_scalar_from_be_bytes(&mut scalar, bytes.as_ptr(), bytes.len());
    }
    
    // Convert blst_scalar to blst_fr using the proper blst API function
    use crate::helper::unsafe_helpers::scalar_to_fr_safe;
    scalar_to_fr_safe(&scalar)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper::unsafe_helpers::blst_fr_to_bytes;
    use blst::blst_fr;

    // Helper function to check if two blst_fr are equal
    fn fr_eq(a: &blst_fr, b: &blst_fr) -> bool {
        blst_fr_to_bytes(a) == blst_fr_to_bytes(b)
    }

    // Helper function to create blst_fr from u64
    fn fr_from_u64(val: u64) -> blst_fr {
        let mut fr = blst_fr::default();
        let uint64_array = [val, 0, 0, 0];
        unsafe {
            blst::blst_fr_from_uint64(&mut fr, uint64_array.as_ptr());
        }
        fr
    }

    #[test]
    fn test_secret_key_to_fr_exact() {
        use blst::min_pk::SecretKey;
        
        // Create a secret key from fixed bytes
        let mut ikm = [0u8; 32];
        ikm[0] = 42;
        let sk = SecretKey::key_gen(&ikm, &[]).expect("Failed to generate secret key");
        
        // Convert to blst_fr
        let fr = secret_key_to_fr_exact(&sk);
        
        // Verify it's not zero (secret keys should be non-zero)
        let zero = fr_from_u64(0);
        assert!(!fr_eq(&fr, &zero), "secret_key_to_fr_exact should produce non-zero scalar");
    }

    #[test]
    fn test_secret_key_to_fr_exact_consistency() {
        use blst::min_pk::SecretKey;
        
        // Create a secret key from fixed bytes
        let mut ikm = [0u8; 32];
        ikm[0] = 42;
        let sk = SecretKey::key_gen(&ikm, &[]).expect("Failed to generate secret key");
        
        // Convert twice - should produce same result
        let fr1 = secret_key_to_fr_exact(&sk);
        let fr2 = secret_key_to_fr_exact(&sk);
        
        assert!(fr_eq(&fr1, &fr2), "secret_key_to_fr_exact should be deterministic");
    }

    #[test]
    fn test_secret_key_to_fr_exact_different_keys() {
        use blst::min_pk::SecretKey;
        
        // Create two different secret keys
        let mut ikm1 = [0u8; 32];
        ikm1[0] = 1;
        let sk1 = SecretKey::key_gen(&ikm1, &[]).expect("Failed to generate secret key");
        
        let mut ikm2 = [0u8; 32];
        ikm2[0] = 2;
        let sk2 = SecretKey::key_gen(&ikm2, &[]).expect("Failed to generate secret key");
        
        // Different secret keys should produce different scalars
        let fr1 = secret_key_to_fr_exact(&sk1);
        let fr2 = secret_key_to_fr_exact(&sk2);
        
        assert!(!fr_eq(&fr1, &fr2), "Different secret keys should produce different scalars");
    }

    #[test]
    fn test_secret_key_to_fr_exact_roundtrip() {
        use blst::min_pk::SecretKey;
        use crate::helper::unsafe_helpers::blst_fr_to_bytes_be;
        
        // Create a secret key
        let mut ikm = [0u8; 32];
        ikm[0] = 42;
        let sk = SecretKey::key_gen(&ikm, &[]).expect("Failed to generate secret key");
        
        // Convert to blst_fr
        let fr = secret_key_to_fr_exact(&sk);
        
        // Convert back to bytes using big-endian (to match SecretKey.to_bytes() format)
        let fr_bytes_be = blst_fr_to_bytes_be(&fr);
        let sk_bytes = sk.to_bytes();
        
        // The bytes should match since SecretKey.to_bytes() is big-endian
        assert_eq!(fr_bytes_be, sk_bytes, "Roundtrip conversion should preserve bytes (big-endian)");
    }
}
