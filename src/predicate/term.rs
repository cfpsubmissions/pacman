use crate::helper::unsafe_helpers::{
    blst_fr_to_bytes, fr_add, fr_mul, g1_add, g1_mul_scalar, g2_add, g2_mul_scalar,
};
use blst::{
    blst_fp12 as GT, blst_p1_affine, blst_p1 as G1, blst_p2_affine, blst_p2 as G2,
    blst_fr as Fr,
};

/// Supported operator kinds for atomic terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TermOp {
    Eq,
    Ne,
}

/// Supported values for term `lhs`/`rhs` after structural collapse (e.g. linear combinations).
///
/// This lets clauses contain terms whose atomic objects live in different
/// groups/fields without needing multiple clause implementations.
#[derive(Clone, Debug)]
pub enum TermValue {
    G1(G1),
    G2(G2),
    Fr(Fr),
    GT(GT),
}

/// One side of an atomic formula: linear combinations collapse to a single [`TermValue`].
pub trait TermSide {
    fn materialize(&self) -> TermValue;
}

impl TermSide for TermValue {
    fn materialize(&self) -> TermValue {
        self.clone()
    }
}

impl TermSide for G1 {
    fn materialize(&self) -> TermValue {
        TermValue::G1(*self)
    }
}

impl TermSide for G2 {
    fn materialize(&self) -> TermValue {
        TermValue::G2(*self)
    }
}

impl TermSide for Fr {
    fn materialize(&self) -> TermValue {
        TermValue::Fr(*self)
    }
}

impl TermSide for GT {
    fn materialize(&self) -> TermValue {
        TermValue::GT(*self)
    }
}

/// G1 linear combination \(\sum_i L_i \cdot \ell_i\) with \(L_i \in \mathbb{G}_1\), \(\ell_i \in \mathbb{F}_r\).
///
/// An empty sum materializes as [`G1::default()`] (identity in projective encoding used by blst).
#[derive(Clone, Debug, Default)]
pub struct LinCombG1 {
    pub terms: Vec<(G1, Fr)>,
}

impl LinCombG1 {
    pub fn new(terms: Vec<(G1, Fr)>) -> Self {
        Self { terms }
    }

    pub fn single(base: G1, scalar: Fr) -> Self {
        Self {
            terms: vec![(base, scalar)],
        }
    }
}

impl TermSide for LinCombG1 {
    fn materialize(&self) -> TermValue {
        TermValue::G1(lincomb_g1_sum(&self.terms))
    }
}

/// G2 linear combination \(\sum_i L_i \cdot \ell_i\) with \(L_i \in \mathbb{G}_2\), \(\ell_i \in \mathbb{F}_r\).
#[derive(Clone, Debug, Default)]
pub struct LinCombG2 {
    pub terms: Vec<(G2, Fr)>,
}

impl LinCombG2 {
    pub fn new(terms: Vec<(G2, Fr)>) -> Self {
        Self { terms }
    }

    pub fn single(base: G2, scalar: Fr) -> Self {
        Self {
            terms: vec![(base, scalar)],
        }
    }
}

impl TermSide for LinCombG2 {
    fn materialize(&self) -> TermValue {
        TermValue::G2(lincomb_g2_sum(&self.terms))
    }
}

/// Field linear combination \(\sum_i c_i \cdot v_i\) in \(\mathbb{F}_r\).
///
/// An empty sum materializes to field zero via [`Fr::default`].
#[derive(Clone, Debug, Default)]
pub struct LinCombFr {
    pub terms: Vec<(Fr, Fr)>,
}

impl LinCombFr {
    pub fn new(terms: Vec<(Fr, Fr)>) -> Self {
        Self { terms }
    }

    pub fn single(coeff: Fr, value: Fr) -> Self {
        Self {
            terms: vec![(coeff, value)],
        }
    }
}

impl TermSide for LinCombFr {
    fn materialize(&self) -> TermValue {
        TermValue::Fr(lincomb_fr_sum(&self.terms))
    }
}

fn lincomb_g1_sum(terms: &[(G1, Fr)]) -> G1 {
    let mut it = terms.iter();
    let Some((b0, s0)) = it.next() else {
        return G1::default();
    };
    let mut acc = g1_mul_scalar(b0, s0);
    for (b, s) in it {
        let t = g1_mul_scalar(b, s);
        acc = g1_add(&acc, &t);
    }
    acc
}

fn lincomb_g2_sum(terms: &[(G2, Fr)]) -> G2 {
    let mut it = terms.iter();
    let Some((b0, s0)) = it.next() else {
        return G2::default();
    };
    let mut acc = g2_mul_scalar(b0, s0);
    for (b, s) in it {
        let t = g2_mul_scalar(b, s);
        acc = g2_add(&acc, &t);
    }
    acc
}

fn lincomb_fr_sum(terms: &[(Fr, Fr)]) -> Fr {
    let mut acc = Fr::default();
    for (c, v) in terms {
        let t = fr_mul(c, v);
        acc = fr_add(&acc, &t);
    }
    acc
}

/// `Eq` / `Ne` semantics on two [`TermValue`]s (same rules as [`BasicTerm::eval`]).
pub fn eval_term_values(lhs: TermValue, rhs: TermValue, op: TermOp) -> bool {
    use TermOp::*;

    let same_variant = match (&lhs, &rhs) {
        (TermValue::G1(_), TermValue::G1(_)) => true,
        (TermValue::G2(_), TermValue::G2(_)) => true,
        (TermValue::Fr(_), TermValue::Fr(_)) => true,
        (TermValue::GT(_), TermValue::GT(_)) => true,
        _ => false,
    };

    if !same_variant {
        return matches!(op, Ne);
    }

    let eq_holds = match (&lhs, &rhs) {
        (TermValue::G1(a), TermValue::G1(b)) => g1_eq(a, b),
        (TermValue::G2(a), TermValue::G2(b)) => g2_eq(a, b),
        (TermValue::Fr(a), TermValue::Fr(b)) => blst_fr_to_bytes(a) == blst_fr_to_bytes(b),
        (TermValue::GT(a), TermValue::GT(b)) => a == b,
        _ => false,
    };

    match op {
        Eq => eq_holds,
        Ne => !eq_holds,
    }
}

/// A basic term representing an atomic boolean formula of the form:
/// `lhs op rhs`.
///
/// Each side implements [`TermSide`] and is compared after [`TermSide::materialize`].
pub trait Term {
    type Lhs: TermSide;
    type Rhs: TermSide;
    type Op;

    fn lhs(&self) -> &Self::Lhs;
    fn rhs(&self) -> &Self::Rhs;
    fn op(&self) -> &Self::Op;

    /// Evaluate whether `lhs op rhs` holds.
    fn eval(&self) -> bool;
}

/// A basic atomic term over [`TermValue`] leaves (no inner linear structure).
#[derive(Clone, Debug)]
pub struct BasicTerm {
    lhs: TermValue,
    rhs: TermValue,
    op: TermOp,
}

impl BasicTerm {
    pub fn new(lhs: TermValue, rhs: TermValue, op: TermOp) -> Self {
        Self { lhs, rhs, op }
    }

    pub fn eq(lhs: TermValue, rhs: TermValue) -> Self {
        Self::new(lhs, rhs, TermOp::Eq)
    }

    pub fn ne(lhs: TermValue, rhs: TermValue) -> Self {
        Self::new(lhs, rhs, TermOp::Ne)
    }
}

impl Term for BasicTerm {
    type Lhs = TermValue;
    type Rhs = TermValue;
    type Op = TermOp;

    fn lhs(&self) -> &Self::Lhs {
        &self.lhs
    }

    fn rhs(&self) -> &Self::Rhs {
        &self.rhs
    }

    fn op(&self) -> &Self::Op {
        &self.op
    }

    fn eval(&self) -> bool {
        eval_term_values(self.lhs.materialize(), self.rhs.materialize(), self.op)
    }
}

/// Typed equality/inequality term over `blst_p1`.
#[derive(Clone, Debug)]
pub struct EqTermG1 {
    lhs: G1,
    rhs: G1,
    op: TermOp,
}

impl EqTermG1 {
    pub fn new(lhs: G1, rhs: G1, op: TermOp) -> Self {
        Self { lhs, rhs, op }
    }

    pub fn eq(lhs: G1, rhs: G1) -> Self {
        Self::new(lhs, rhs, TermOp::Eq)
    }

    pub fn ne(lhs: G1, rhs: G1) -> Self {
        Self::new(lhs, rhs, TermOp::Ne)
    }
}

impl Term for EqTermG1 {
    type Lhs = G1;
    type Rhs = G1;
    type Op = TermOp;

    fn lhs(&self) -> &Self::Lhs {
        &self.lhs
    }

    fn rhs(&self) -> &Self::Rhs {
        &self.rhs
    }

    fn op(&self) -> &Self::Op {
        &self.op
    }

    fn eval(&self) -> bool {
        eval_term_values(self.lhs.materialize(), self.rhs.materialize(), self.op)
    }
}

impl From<EqTermG1> for BasicTerm {
    fn from(t: EqTermG1) -> Self {
        BasicTerm::new(t.lhs.materialize(), t.rhs.materialize(), t.op)
    }
}

/// `G1` equality with linear combinations on both sides.
#[derive(Clone, Debug)]
pub struct EqLinTermG1 {
    lhs: LinCombG1,
    rhs: LinCombG1,
    op: TermOp,
}

impl EqLinTermG1 {
    pub fn new(lhs: LinCombG1, rhs: LinCombG1, op: TermOp) -> Self {
        Self { lhs, rhs, op }
    }

    pub fn eq(lhs: LinCombG1, rhs: LinCombG1) -> Self {
        Self::new(lhs, rhs, TermOp::Eq)
    }

    pub fn ne(lhs: LinCombG1, rhs: LinCombG1) -> Self {
        Self::new(lhs, rhs, TermOp::Ne)
    }
}

impl Term for EqLinTermG1 {
    type Lhs = LinCombG1;
    type Rhs = LinCombG1;
    type Op = TermOp;

    fn lhs(&self) -> &Self::Lhs {
        &self.lhs
    }

    fn rhs(&self) -> &Self::Rhs {
        &self.rhs
    }

    fn op(&self) -> &Self::Op {
        &self.op
    }

    fn eval(&self) -> bool {
        eval_term_values(self.lhs.materialize(), self.rhs.materialize(), self.op)
    }
}

impl From<EqLinTermG1> for BasicTerm {
    fn from(t: EqLinTermG1) -> Self {
        BasicTerm::new(t.lhs.materialize(), t.rhs.materialize(), t.op)
    }
}

/// Typed equality/inequality term over `blst_p2`.
#[derive(Clone, Debug)]
pub struct EqTermG2 {
    lhs: G2,
    rhs: G2,
    op: TermOp,
}

impl EqTermG2 {
    pub fn new(lhs: G2, rhs: G2, op: TermOp) -> Self {
        Self { lhs, rhs, op }
    }

    pub fn eq(lhs: G2, rhs: G2) -> Self {
        Self::new(lhs, rhs, TermOp::Eq)
    }

    pub fn ne(lhs: G2, rhs: G2) -> Self {
        Self::new(lhs, rhs, TermOp::Ne)
    }
}

impl Term for EqTermG2 {
    type Lhs = G2;
    type Rhs = G2;
    type Op = TermOp;

    fn lhs(&self) -> &Self::Lhs {
        &self.lhs
    }

    fn rhs(&self) -> &Self::Rhs {
        &self.rhs
    }

    fn op(&self) -> &Self::Op {
        &self.op
    }

    fn eval(&self) -> bool {
        eval_term_values(self.lhs.materialize(), self.rhs.materialize(), self.op)
    }
}

impl From<EqTermG2> for BasicTerm {
    fn from(t: EqTermG2) -> Self {
        BasicTerm::new(t.lhs.materialize(), t.rhs.materialize(), t.op)
    }
}

/// `G2` equality with linear combinations on both sides.
#[derive(Clone, Debug)]
pub struct EqLinTermG2 {
    lhs: LinCombG2,
    rhs: LinCombG2,
    op: TermOp,
}

impl EqLinTermG2 {
    pub fn new(lhs: LinCombG2, rhs: LinCombG2, op: TermOp) -> Self {
        Self { lhs, rhs, op }
    }

    pub fn eq(lhs: LinCombG2, rhs: LinCombG2) -> Self {
        Self::new(lhs, rhs, TermOp::Eq)
    }

    pub fn ne(lhs: LinCombG2, rhs: LinCombG2) -> Self {
        Self::new(lhs, rhs, TermOp::Ne)
    }
}

impl Term for EqLinTermG2 {
    type Lhs = LinCombG2;
    type Rhs = LinCombG2;
    type Op = TermOp;

    fn lhs(&self) -> &Self::Lhs {
        &self.lhs
    }

    fn rhs(&self) -> &Self::Rhs {
        &self.rhs
    }

    fn op(&self) -> &Self::Op {
        &self.op
    }

    fn eval(&self) -> bool {
        eval_term_values(self.lhs.materialize(), self.rhs.materialize(), self.op)
    }
}

impl From<EqLinTermG2> for BasicTerm {
    fn from(t: EqLinTermG2) -> Self {
        BasicTerm::new(t.lhs.materialize(), t.rhs.materialize(), t.op)
    }
}

/// Typed equality/inequality term over `blst_fr`.
#[derive(Clone, Debug)]
pub struct EqTermFr {
    lhs: Fr,
    rhs: Fr,
    op: TermOp,
}

impl EqTermFr {
    pub fn new(lhs: Fr, rhs: Fr, op: TermOp) -> Self {
        Self { lhs, rhs, op }
    }

    pub fn eq(lhs: Fr, rhs: Fr) -> Self {
        Self::new(lhs, rhs, TermOp::Eq)
    }

    pub fn ne(lhs: Fr, rhs: Fr) -> Self {
        Self::new(lhs, rhs, TermOp::Ne)
    }
}

impl Term for EqTermFr {
    type Lhs = Fr;
    type Rhs = Fr;
    type Op = TermOp;

    fn lhs(&self) -> &Self::Lhs {
        &self.lhs
    }

    fn rhs(&self) -> &Self::Rhs {
        &self.rhs
    }

    fn op(&self) -> &Self::Op {
        &self.op
    }

    fn eval(&self) -> bool {
        eval_term_values(self.lhs.materialize(), self.rhs.materialize(), self.op)
    }
}

impl From<EqTermFr> for BasicTerm {
    fn from(t: EqTermFr) -> Self {
        BasicTerm::new(t.lhs.materialize(), t.rhs.materialize(), t.op)
    }
}

/// Scalar-field equality with linear combinations on both sides.
#[derive(Clone, Debug)]
pub struct EqLinTermFr {
    lhs: LinCombFr,
    rhs: LinCombFr,
    op: TermOp,
}

impl EqLinTermFr {
    pub fn new(lhs: LinCombFr, rhs: LinCombFr, op: TermOp) -> Self {
        Self { lhs, rhs, op }
    }

    pub fn eq(lhs: LinCombFr, rhs: LinCombFr) -> Self {
        Self::new(lhs, rhs, TermOp::Eq)
    }

    pub fn ne(lhs: LinCombFr, rhs: LinCombFr) -> Self {
        Self::new(lhs, rhs, TermOp::Ne)
    }
}

impl Term for EqLinTermFr {
    type Lhs = LinCombFr;
    type Rhs = LinCombFr;
    type Op = TermOp;

    fn lhs(&self) -> &Self::Lhs {
        &self.lhs
    }

    fn rhs(&self) -> &Self::Rhs {
        &self.rhs
    }

    fn op(&self) -> &Self::Op {
        &self.op
    }

    fn eval(&self) -> bool {
        eval_term_values(self.lhs.materialize(), self.rhs.materialize(), self.op)
    }
}

impl From<EqLinTermFr> for BasicTerm {
    fn from(t: EqLinTermFr) -> Self {
        BasicTerm::new(t.lhs.materialize(), t.rhs.materialize(), t.op)
    }
}

/// Typed equality/inequality term over `blst_fp12` (GT).
#[derive(Clone, Debug)]
pub struct EqTermGT {
    lhs: GT,
    rhs: GT,
    op: TermOp,
}

impl EqTermGT {
    pub fn new(lhs: GT, rhs: GT, op: TermOp) -> Self {
        Self { lhs, rhs, op }
    }

    pub fn eq(lhs: GT, rhs: GT) -> Self {
        Self::new(lhs, rhs, TermOp::Eq)
    }

    pub fn ne(lhs: GT, rhs: GT) -> Self {
        Self::new(lhs, rhs, TermOp::Ne)
    }
}

impl Term for EqTermGT {
    type Lhs = GT;
    type Rhs = GT;
    type Op = TermOp;

    fn lhs(&self) -> &Self::Lhs {
        &self.lhs
    }

    fn rhs(&self) -> &Self::Rhs {
        &self.rhs
    }

    fn op(&self) -> &Self::Op {
        &self.op
    }

    fn eval(&self) -> bool {
        eval_term_values(self.lhs.materialize(), self.rhs.materialize(), self.op)
    }
}

impl From<EqTermGT> for BasicTerm {
    fn from(t: EqTermGT) -> Self {
        BasicTerm::new(t.lhs.materialize(), t.rhs.materialize(), t.op)
    }
}

fn g1_eq(a: &G1, b: &G1) -> bool {
    let mut a_aff = blst_p1_affine::default();
    let mut b_aff = blst_p1_affine::default();
    unsafe {
        blst::blst_p1_to_affine(&mut a_aff, a);
        blst::blst_p1_to_affine(&mut b_aff, b);
        blst::blst_p1_affine_is_equal(&a_aff, &b_aff)
    }
}

fn g2_eq(a: &G2, b: &G2) -> bool {
    let mut a_aff = blst_p2_affine::default();
    let mut b_aff = blst_p2_affine::default();
    unsafe {
        blst::blst_p2_to_affine(&mut a_aff, a);
        blst::blst_p2_to_affine(&mut b_aff, b);
        blst::blst_p2_affine_is_equal(&a_aff, &b_aff)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper::unsafe_helpers::{
        fr_from_u64, g1_mul_scalar, g2_mul_scalar, hash_to_g1,
    };

    fn g1_gen() -> G1 {
        unsafe { *blst::blst_p1_generator() }
    }

    fn g2_gen() -> G2 {
        unsafe { *blst::blst_p2_generator() }
    }

    fn g1_distinct() -> (G1, G1) {
        let g = g1_gen();
        let h = hash_to_g1(b"distinct g1 point for term tests");
        (g, h)
    }

    fn g2_distinct() -> (G2, G2) {
        let g = g2_gen();
        let two = fr_from_u64(2);
        let h = g2_mul_scalar(&g, &two);
        (g, h)
    }

    fn fr_distinct() -> (Fr, Fr) {
        (fr_from_u64(7), fr_from_u64(42))
    }

    /// Two GT elements from different pairings (reliable inequality for `PartialEq`).
    fn gt_distinct() -> (GT, GT) {
        let g1 = g1_gen();
        let g2 = g2_gen();
        let g1_2 = g1_mul_scalar(&g1, &fr_from_u64(2));
        let a = miller_pairing(&g1, &g2);
        let b = miller_pairing(&g1_2, &g2);
        assert_ne!(
            a, b,
            "Miller pairings e(g1,g2) and e(2*g1,g2) should differ for test fixtures"
        );
        (a, b)
    }

    fn miller_pairing(g1: &G1, g2: &G2) -> GT {
        let mut g1a = blst_p1_affine::default();
        let mut g2a = blst_p2_affine::default();
        unsafe {
            blst::blst_p1_to_affine(&mut g1a, g1);
            blst::blst_p2_to_affine(&mut g2a, g2);
        }
        GT::miller_loop(&g2a, &g1a)
    }

    // --- G1 ---

    #[test]
    fn g1_eq_positive_expected_true_when_operands_equal() {
        let p = g1_gen();
        assert!(EqTermG1::eq(p, p).eval());
    }

    #[test]
    fn g1_eq_negative_expected_false_when_operands_unequal() {
        let (a, b) = g1_distinct();
        assert!(!EqTermG1::eq(a, b).eval());
    }

    #[test]
    fn g1_ne_positive_expected_true_when_operands_unequal() {
        let (a, b) = g1_distinct();
        assert!(EqTermG1::ne(a, b).eval());
    }

    #[test]
    fn g1_ne_negative_expected_false_when_operands_equal() {
        let p = g1_gen();
        assert!(!EqTermG1::ne(p, p).eval());
    }

    #[test]
    fn g1_lincomb_eq_when_sums_match() {
        let g = g1_gen();
        let h = hash_to_g1(b"g1 lincomb second base");
        let one = fr_from_u64(1);
        let two = fr_from_u64(2);
        // lhs = 1*g + 2*h
        let lhs = LinCombG1::new(vec![(g, one), (h, two)]);
        // rhs = 3*h + 1*g (same sum)
        let rhs = LinCombG1::new(vec![(h, two), (g, one)]);
        assert!(EqLinTermG1::eq(lhs, rhs).eval());
    }

    #[test]
    fn g1_lincomb_ne_when_sums_differ() {
        let g = g1_gen();
        let h = hash_to_g1(b"g1 lincomb ne");
        let lhs = LinCombG1::new(vec![(g, fr_from_u64(1)), (h, fr_from_u64(1))]);
        let rhs = LinCombG1::single(g, fr_from_u64(1));
        assert!(EqLinTermG1::ne(lhs.clone(), rhs.clone()).eval());
        assert!(!EqLinTermG1::eq(lhs, rhs).eval());
    }

    // --- G2 ---

    #[test]
    fn g2_eq_positive_expected_true_when_operands_equal() {
        let p = g2_gen();
        assert!(EqTermG2::eq(p, p).eval());
    }

    #[test]
    fn g2_eq_negative_expected_false_when_operands_unequal() {
        let (a, b) = g2_distinct();
        assert!(!EqTermG2::eq(a, b).eval());
    }

    #[test]
    fn g2_ne_positive_expected_true_when_operands_unequal() {
        let (a, b) = g2_distinct();
        assert!(EqTermG2::ne(a, b).eval());
    }

    #[test]
    fn g2_ne_negative_expected_false_when_operands_equal() {
        let p = g2_gen();
        assert!(!EqTermG2::ne(p, p).eval());
    }

    #[test]
    fn g2_lincomb_eq_when_sums_match() {
        let g = g2_gen();
        let h = g2_mul_scalar(&g, &fr_from_u64(3));
        let one = fr_from_u64(1);
        let two = fr_from_u64(2);
        let lhs = LinCombG2::new(vec![(g, one), (h, two)]);
        let rhs = LinCombG2::new(vec![(h, two), (g, one)]);
        assert!(EqLinTermG2::eq(lhs, rhs).eval());
    }

    // --- Fr ---

    #[test]
    fn fr_eq_positive_expected_true_when_operands_equal() {
        let x = fr_from_u64(123);
        assert!(EqTermFr::eq(x, x).eval());
    }

    #[test]
    fn fr_eq_negative_expected_false_when_operands_unequal() {
        let (a, b) = fr_distinct();
        assert!(!EqTermFr::eq(a, b).eval());
    }

    #[test]
    fn fr_ne_positive_expected_true_when_operands_unequal() {
        let (a, b) = fr_distinct();
        assert!(EqTermFr::ne(a, b).eval());
    }

    #[test]
    fn fr_ne_negative_expected_false_when_operands_equal() {
        let x = fr_from_u64(99);
        assert!(!EqTermFr::ne(x, x).eval());
    }

    #[test]
    fn fr_lincomb_eq_when_sums_match() {
        let a = fr_from_u64(2);
        let b = fr_from_u64(3);
        // 2*5 + 3*7 = 31; 1*31 = 31
        let lhs = LinCombFr::new(vec![
            (a, fr_from_u64(5)),
            (b, fr_from_u64(7)),
        ]);
        let rhs = LinCombFr::single(fr_from_u64(1), fr_from_u64(31));
        assert!(EqLinTermFr::eq(lhs, rhs).eval());
    }

    // --- GT ---

    #[test]
    fn gt_eq_positive_expected_true_when_operands_equal() {
        let x = unsafe { *blst::blst_fp12_one() };
        assert!(EqTermGT::eq(x, x).eval());
    }

    #[test]
    fn gt_eq_negative_expected_false_when_operands_unequal() {
        let (a, b) = gt_distinct();
        assert!(!EqTermGT::eq(a, b).eval());
        assert!(!EqTermGT::eq(b, a).eval());
    }

    #[test]
    fn gt_ne_positive_expected_true_when_operands_unequal() {
        let (a, b) = gt_distinct();
        assert!(EqTermGT::ne(a, b).eval());
    }

    #[test]
    fn gt_ne_negative_expected_false_when_operands_equal() {
        let x = unsafe { *blst::blst_fp12_one() };
        assert!(!EqTermGT::ne(x, x).eval());
    }
}
