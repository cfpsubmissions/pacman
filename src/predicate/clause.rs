use super::term::{BasicTerm, Term, TermValue};
use blst::{
    blst_fp12 as GT, blst_p1 as G1, blst_p2 as G2, blst_fr as Fr,
};

/// A clause is a disjunction (OR) of terms.
pub trait Clause {
    type Term: Term;

    /// Add a term to this clause (disjunction).
    fn add_term(&mut self, term: Self::Term);

    /// Evaluate the clause.
    ///
    /// Returns `true` iff any contained term evaluates to `true`.
    fn eval(&self) -> bool;
}

/// Disjunction of [`BasicTerm`]s: terms may mix `G1`, `G2`, `Fr`, and `GT` operands.
#[derive(Clone, Debug, Default)]
pub struct BasicClause {
    terms: Vec<BasicTerm>,
}

impl BasicClause {
    pub fn new() -> Self {
        Self { terms: Vec::new() }
    }

    pub fn with_capacity(n: usize) -> Self {
        Self {
            terms: Vec::with_capacity(n),
        }
    }

    pub fn from_terms(terms: Vec<BasicTerm>) -> Self {
        Self { terms }
    }

    pub fn terms(&self) -> &[BasicTerm] {
        &self.terms
    }

    pub fn clear(&mut self) {
        self.terms.clear();
    }

    // --- add_term (trait) + typed conveniences ---

    /// Append any term that converts into [`BasicTerm`] (e.g. `EqTermG1`, `EqTermFr`, …).
    pub fn add_typed(&mut self, term: impl Into<BasicTerm>) {
        self.terms.push(term.into());
    }

    pub fn add_eq_g1(&mut self, lhs: G1, rhs: G1) {
        self.terms.push(BasicTerm::eq(
            TermValue::G1(lhs),
            TermValue::G1(rhs),
        ));
    }

    pub fn add_ne_g1(&mut self, lhs: G1, rhs: G1) {
        self.terms.push(BasicTerm::ne(
            TermValue::G1(lhs),
            TermValue::G1(rhs),
        ));
    }

    pub fn add_eq_g2(&mut self, lhs: G2, rhs: G2) {
        self.terms.push(BasicTerm::eq(
            TermValue::G2(lhs),
            TermValue::G2(rhs),
        ));
    }

    pub fn add_ne_g2(&mut self, lhs: G2, rhs: G2) {
        self.terms.push(BasicTerm::ne(
            TermValue::G2(lhs),
            TermValue::G2(rhs),
        ));
    }

    pub fn add_eq_fr(&mut self, lhs: Fr, rhs: Fr) {
        self.terms.push(BasicTerm::eq(
            TermValue::Fr(lhs),
            TermValue::Fr(rhs),
        ));
    }

    pub fn add_ne_fr(&mut self, lhs: Fr, rhs: Fr) {
        self.terms.push(BasicTerm::ne(
            TermValue::Fr(lhs),
            TermValue::Fr(rhs),
        ));
    }

    pub fn add_eq_gt(&mut self, lhs: GT, rhs: GT) {
        self.terms.push(BasicTerm::eq(
            TermValue::GT(lhs),
            TermValue::GT(rhs),
        ));
    }

    pub fn add_ne_gt(&mut self, lhs: GT, rhs: GT) {
        self.terms.push(BasicTerm::ne(
            TermValue::GT(lhs),
            TermValue::GT(rhs),
        ));
    }
}

impl Clause for BasicClause {
    type Term = BasicTerm;

    fn add_term(&mut self, term: Self::Term) {
        self.terms.push(term);
    }

    fn eval(&self) -> bool {
        self.terms.iter().any(|t| t.eval())
    }
}

#[cfg(test)]
mod tests {
    use super::{BasicClause, Clause};
    use blst::{blst_fp12 as GT, blst_p1 as G1, blst_p2 as G2};
    use crate::helper::unsafe_helpers::{fr_from_u64, g1_mul_scalar, g2_mul_scalar, hash_to_g1};
    use crate::predicate::EqTermG2;

    fn g1_gen() -> G1 {
        unsafe { *blst::blst_p1_generator() }
    }

    fn g2_gen() -> G2 {
        unsafe { *blst::blst_p2_generator() }
    }

    fn g1_distinct() -> (G1, G1) {
        (g1_gen(), hash_to_g1(b"clause mixed g1 second"))
    }

    fn g2_distinct() -> (G2, G2) {
        let g = g2_gen();
        let h = g2_mul_scalar(&g, &fr_from_u64(5));
        (g, h)
    }

    fn miller_pairing(g1: &G1, g2: &G2) -> GT {
        let mut g1a = blst::blst_p1_affine::default();
        let mut g2a = blst::blst_p2_affine::default();
        unsafe {
            blst::blst_p1_to_affine(&mut g1a, g1);
            blst::blst_p2_to_affine(&mut g2a, g2);
        }
        GT::miller_loop(&g2a, &g1a)
    }

    fn gt_distinct() -> (GT, GT) {
        let g1 = g1_gen();
        let g2 = g2_gen();
        let a = miller_pairing(&g1, &g2);
        let b = miller_pairing(&g1_mul_scalar(&g1, &fr_from_u64(2)), &g2);
        assert_ne!(a, b, "GT fixtures must differ");
        (a, b)
    }

    /// One true Fr equality among false G1 / G2 / GT equalities.
    #[test]
    fn mixed_disjunction_true_when_fr_branch_true() {
        let mut c = BasicClause::new();
        let (g1a, g1b) = g1_distinct();
        c.add_eq_g1(g1a, g1b);
        let (g2a, g2b) = g2_distinct();
        c.add_eq_g2(g2a, g2b);
        let (gta, gtb) = gt_distinct();
        c.add_eq_gt(gta, gtb);
        c.add_eq_fr(fr_from_u64(11), fr_from_u64(11));
        assert!(c.eval());
        assert_eq!(c.terms().len(), 4);
    }

    /// Only G1 `eq` on same point is true; Fr / G2 / GT literals false.
    #[test]
    fn mixed_disjunction_true_when_only_g1_same_point() {
        let mut c = BasicClause::new();
        c.add_eq_fr(fr_from_u64(1), fr_from_u64(2));
        let p = g1_gen();
        c.add_eq_g1(p, p);
        let (g2a, g2b) = g2_distinct();
        c.add_eq_g2(g2a, g2b);
        let (gta, gtb) = gt_distinct();
        c.add_eq_gt(gta, gtb);
        assert!(c.eval());
    }

    /// G1 + G2 + Fr + GT terms all false together.
    #[test]
    fn mixed_disjunction_all_false() {
        let mut c = BasicClause::new();
        let (g1a, g1b) = g1_distinct();
        c.add_eq_g1(g1a, g1b);
        let (g2a, g2b) = g2_distinct();
        c.add_eq_g2(g2a, g2b);
        c.add_eq_fr(fr_from_u64(3), fr_from_u64(4));
        let (gta, gtb) = gt_distinct();
        c.add_eq_gt(gta, gtb);
        assert!(!c.eval());
    }

    /// `add_typed(EqTermG2)` mixed with raw helpers.
    #[test]
    fn mixed_disjunction_true_when_g2_typed_eq_same_point() {
        let mut c = BasicClause::new();
        let (g1a, g1b) = g1_distinct();
        c.add_eq_g1(g1a, g1b);
        let g2 = g2_gen();
        c.add_typed(EqTermG2::eq(g2, g2));
        c.add_eq_fr(fr_from_u64(2), fr_from_u64(3));
        let (gta, gtb) = gt_distinct();
        c.add_eq_gt(gta, gtb);
        assert!(c.eval());
        assert_eq!(c.terms().len(), 4);
    }

    /// `ne` on unequal GT is true; other branches false (same-point `ne`).
    #[test]
    fn mixed_disjunction_true_when_gt_ne_distinct() {
        let mut c = BasicClause::new();
        let p = g1_gen();
        c.add_ne_g1(p, p);
        let q = g2_gen();
        c.add_ne_g2(q, q);
        c.add_ne_fr(fr_from_u64(0), fr_from_u64(0));
        let (gta, gtb) = gt_distinct();
        c.add_ne_gt(gta, gtb);
        assert!(c.eval());
    }

    #[test]
    fn empty_clause_evals_false() {
        let c = BasicClause::new();
        assert!(!Clause::eval(&c));
        assert!(c.terms().is_empty());
    }
}
