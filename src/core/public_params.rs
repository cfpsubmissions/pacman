use blst::{
    blst_p1 as G1, // Using projective coordinates
    blst_p2 as G2, // Using projective coordinates
};

/// Trait for public parameters shared across cryptographic schemes.
/// 
/// Different implementations may have different internal structures,
/// but they all implement this trait to ensure interoperability.
pub trait PublicParams: Clone + Send + Sync {
    // Public parameters are implementation-specific, so this trait
    // serves as a marker trait. Implementations can add methods
    // as needed through trait bounds or associated types.
}

/// Public parameters for pairing-based PAC
#[derive(Clone)]
pub struct PairingPublicParams {
    g1: G1,
    g2: G2,
    n: usize, // Number of plain messages
    m: usize, // Number of committed messages
}

impl PairingPublicParams {
    /// Create new public parameters with standard generators
    /// 
    /// # Arguments
    /// * `n` - Number of generators for signing plain messages
    /// * `m` - Number of committed messages
    pub fn new(n: usize, m: usize) -> Self {
        // Get standard G1 generator (returns a pointer to the generator)
        let g1 = unsafe { *blst::blst_p1_generator() };

        // Get standard G2 generator (returns a pointer to the generator)
        let g2 = unsafe { *blst::blst_p2_generator() };

        Self {
            g1,
            g2,
            n,
            m,
        }
    }

    /// Get the G1 generator
    pub fn g1(&self) -> &G1 {
        &self.g1
    }

    /// Get the G2 generator
    pub fn g2(&self) -> &G2 {
        &self.g2
    }

    /// Get the number of plain messages
    pub fn n(&self) -> usize {
        self.n
    }

    /// Get the number of committed messages
    pub fn m(&self) -> usize {
        self.m
    }
}

impl PublicParams for PairingPublicParams {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new() {
        // Test creating public parameters with different n and m values
        let pp1 = PairingPublicParams::new(1, 1);
        let pp2 = PairingPublicParams::new(5, 3);
        let pp3 = PairingPublicParams::new(10, 10);
        
        // Verify n and m values are set correctly
        assert_eq!(pp1.n(), 1, "new(1, 1) should set n to 1");
        assert_eq!(pp1.m(), 1, "new(1, 1) should set m to 1");
        assert_eq!(pp2.n(), 5, "new(5, 3) should set n to 5");
        assert_eq!(pp2.m(), 3, "new(5, 3) should set m to 3");
        assert_eq!(pp3.n(), 10, "new(10, 10) should set n to 10");
        assert_eq!(pp3.m(), 10, "new(10, 10) should set m to 10");
    }

    #[test]
    fn test_new_generators_not_identity() {
        // Test that generators are not identity points
        let pp = PairingPublicParams::new(1, 1);
        
        // Get generators
        let g1 = pp.g1();
        let g2 = pp.g2();
        
        // Check that they are not identity (default points are identity)
        let g1_identity = G1::default();
        let g2_identity = G2::default();
        
        // Convert to affine to compare
        let mut g1_aff = blst::blst_p1_affine::default();
        let mut g1_id_aff = blst::blst_p1_affine::default();
        let mut g2_aff = blst::blst_p2_affine::default();
        let mut g2_id_aff = blst::blst_p2_affine::default();
        
        unsafe {
            blst::blst_p1_to_affine(&mut g1_aff, g1);
            blst::blst_p1_to_affine(&mut g1_id_aff, &g1_identity);
            blst::blst_p2_to_affine(&mut g2_aff, g2);
            blst::blst_p2_to_affine(&mut g2_id_aff, &g2_identity);
        }
        
        unsafe {
            assert!(!blst::blst_p1_affine_is_equal(&g1_aff, &g1_id_aff), 
                "G1 generator should not be identity");
            assert!(!blst::blst_p2_affine_is_equal(&g2_aff, &g2_id_aff), 
                "G2 generator should not be identity");
        }
    }

    #[test]
    fn test_new_consistency() {
        // Test that new() produces consistent generators
        let pp1 = PairingPublicParams::new(5, 5);
        let pp2 = PairingPublicParams::new(5, 5);
        
        // Generators should be the same (standard generators)
        let g1_1 = pp1.g1();
        let g1_2 = pp2.g1();
        let g2_1 = pp1.g2();
        let g2_2 = pp2.g2();
        
        // Convert to affine to compare
        let mut g1_1_aff = blst::blst_p1_affine::default();
        let mut g1_2_aff = blst::blst_p1_affine::default();
        let mut g2_1_aff = blst::blst_p2_affine::default();
        let mut g2_2_aff = blst::blst_p2_affine::default();
        
        unsafe {
            blst::blst_p1_to_affine(&mut g1_1_aff, g1_1);
            blst::blst_p1_to_affine(&mut g1_2_aff, g1_2);
            blst::blst_p2_to_affine(&mut g2_1_aff, g2_1);
            blst::blst_p2_to_affine(&mut g2_2_aff, g2_2);
        }
        
        unsafe {
            assert!(blst::blst_p1_affine_is_equal(&g1_1_aff, &g1_2_aff), 
                "G1 generators should be consistent");
            assert!(blst::blst_p2_affine_is_equal(&g2_1_aff, &g2_2_aff), 
                "G2 generators should be consistent");
        }
    }

    #[test]
    fn test_g1() {
        let pp = PairingPublicParams::new(3, 3);
        
        // Get G1 generator
        let g1 = pp.g1();
        
        // Verify it returns a reference (we can't directly test the reference,
        // but we can verify it's not None and the function doesn't panic)
        let _ = g1; // Use the reference to verify it's valid
        
        // Verify it's the same generator as the standard one
        let standard_g1 = unsafe { *blst::blst_p1_generator() };
        let mut g1_aff = blst::blst_p1_affine::default();
        let mut std_g1_aff = blst::blst_p1_affine::default();
        
        unsafe {
            blst::blst_p1_to_affine(&mut g1_aff, g1);
            blst::blst_p1_to_affine(&mut std_g1_aff, &standard_g1);
        }
        
        unsafe {
            assert!(blst::blst_p1_affine_is_equal(&g1_aff, &std_g1_aff), 
                "g1() should return the standard G1 generator");
        }
    }

    #[test]
    fn test_g2() {
        let pp = PairingPublicParams::new(3, 3);
        
        // Get G2 generator
        let g2 = pp.g2();
        
        // Verify it returns a reference (we can't directly test the reference,
        // but we can verify it's not None and the function doesn't panic)
        let _ = g2; // Use the reference to verify it's valid
        
        // Verify it's the same generator as the standard one
        let standard_g2 = unsafe { *blst::blst_p2_generator() };
        let mut g2_aff = blst::blst_p2_affine::default();
        let mut std_g2_aff = blst::blst_p2_affine::default();
        
        unsafe {
            blst::blst_p2_to_affine(&mut g2_aff, g2);
            blst::blst_p2_to_affine(&mut std_g2_aff, &standard_g2);
        }
        
        unsafe {
            assert!(blst::blst_p2_affine_is_equal(&g2_aff, &std_g2_aff), 
                "g2() should return the standard G2 generator");
        }
    }

    #[test]
    fn test_n() {
        // Test n() returns the correct value
        let pp1 = PairingPublicParams::new(0, 0);
        let pp2 = PairingPublicParams::new(1, 1);
        let pp3 = PairingPublicParams::new(42, 42);
        let pp4 = PairingPublicParams::new(100, 100);
        
        assert_eq!(pp1.n(), 0, "n() should return 0 for new(0, 0)");
        assert_eq!(pp2.n(), 1, "n() should return 1 for new(1, 1)");
        assert_eq!(pp3.n(), 42, "n() should return 42 for new(42, 42)");
        assert_eq!(pp4.n(), 100, "n() should return 100 for new(100, 100)");
    }

    #[test]
    fn test_m() {
        // Test m() returns the correct value
        let pp1 = PairingPublicParams::new(1, 0);
        let pp2 = PairingPublicParams::new(1, 1);
        let pp3 = PairingPublicParams::new(5, 3);
        let pp4 = PairingPublicParams::new(10, 20);
        
        assert_eq!(pp1.m(), 0, "m() should return 0 for new(1, 0)");
        assert_eq!(pp2.m(), 1, "m() should return 1 for new(1, 1)");
        assert_eq!(pp3.m(), 3, "m() should return 3 for new(5, 3)");
        assert_eq!(pp4.m(), 20, "m() should return 20 for new(10, 20)");
    }

    #[test]
    fn test_clone() {
        // Test that PairingPublicParams implements Clone correctly
        let pp1 = PairingPublicParams::new(5, 3);
        let pp2 = pp1.clone();
        
        // Verify n and m are preserved
        assert_eq!(pp1.n(), pp2.n(), "Clone should preserve n");
        assert_eq!(pp1.m(), pp2.m(), "Clone should preserve m");
        
        // Verify generators are the same
        let g1_1 = pp1.g1();
        let g1_2 = pp2.g1();
        let g2_1 = pp1.g2();
        let g2_2 = pp2.g2();
        
        let mut g1_1_aff = blst::blst_p1_affine::default();
        let mut g1_2_aff = blst::blst_p1_affine::default();
        let mut g2_1_aff = blst::blst_p2_affine::default();
        let mut g2_2_aff = blst::blst_p2_affine::default();
        
        unsafe {
            blst::blst_p1_to_affine(&mut g1_1_aff, g1_1);
            blst::blst_p1_to_affine(&mut g1_2_aff, g1_2);
            blst::blst_p2_to_affine(&mut g2_1_aff, g2_1);
            blst::blst_p2_to_affine(&mut g2_2_aff, g2_2);
        }
        
        unsafe {
            assert!(blst::blst_p1_affine_is_equal(&g1_1_aff, &g1_2_aff), 
                "Clone should preserve G1 generator");
            assert!(blst::blst_p2_affine_is_equal(&g2_1_aff, &g2_2_aff), 
                "Clone should preserve G2 generator");
        }
    }
}
