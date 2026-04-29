//! Parametric (template) predicates: fixed structure with placeholder operands.
//!
//! Build a formula with [`TermOperand::Placeholder`], then assign concrete [`TermValue`]s
//! via [`ConfigurablePredicate::assign`], then [`ConfigurablePredicate::eval`].
//! Evaluation returns [`Err(EvalError::Unassigned)`](EvalError::Unassigned) if any
//! placeholder remains.

use super::clause::{BasicClause, Clause};
use super::conjunction::{BasicConjunction, Conjunction};
use super::predicate::BasicPredicate;
use super::term::{BasicTerm, LinCombG1, Term, TermOp, TermSide, TermValue};
use blst::blst_p1 as G1;

// ---------------------------------------------------------------------------
// Slots / operands / errors
// ---------------------------------------------------------------------------

/// Identifier for an assignable operand position (may appear in multiple places).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SlotId(pub u32);

/// Expected kind of [`TermValue`] for a placeholder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperandKind {
    G1,
    G2,
    Fr,
    GT,
}

/// Left or right operand: concrete value or typed placeholder.
#[derive(Clone, Debug)]
pub enum TermOperand {
    Placeholder {
        slot: SlotId,
        expected: OperandKind,
    },
    Value(TermValue),
}

impl TermOperand {
    pub fn placeholder(slot: SlotId, expected: OperandKind) -> Self {
        Self::Placeholder { slot, expected }
    }
}

fn operand_kind_of_value(v: &TermValue) -> OperandKind {
    match v {
        TermValue::G1(_) => OperandKind::G1,
        TermValue::G2(_) => OperandKind::G2,
        TermValue::Fr(_) => OperandKind::Fr,
        TermValue::GT(_) => OperandKind::GT,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssignError {
    /// No placeholder with this slot exists in this subtree.
    UnknownSlot(SlotId),
    /// Placeholder expected a different [`OperandKind`].
    OperandKindMismatch {
        slot: SlotId,
        expected: OperandKind,
        got: OperandKind,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvalError {
    /// A placeholder is still unassigned.
    Unassigned(SlotId),
    /// A [`ParametricTermRhs::G1LinComb`] entry used a non-`Fr` concrete operand.
    LinCombScalarNotFr,
}

// ---------------------------------------------------------------------------
// Configurable* traits (configure + assign + eval with Result)
// ---------------------------------------------------------------------------

/// Atomic formula with optional placeholders.
pub trait ConfigurableTerm: Sized {
    fn configure(op: TermOp, lhs: TermOperand, rhs: TermOperand) -> Self;

    /// Assign `value` to every placeholder with `slot` in this term.
    fn assign(&mut self, slot: SlotId, value: TermValue) -> Result<(), AssignError>;

    /// Evaluate; fails if any placeholder remains.
    fn eval(&self) -> Result<bool, EvalError>;
}

/// Disjunction of parametric terms.
pub trait ConfigurableClause: Sized {
    fn configure(terms: Vec<ParametricTerm>) -> Self;

    fn assign(&mut self, slot: SlotId, value: TermValue) -> Result<(), AssignError>;

    fn eval(&self) -> Result<bool, EvalError>;
}

/// Conjunction of parametric clauses.
pub trait ConfigurableConjunction: Sized {
    fn configure(clauses: Vec<ParametricClause>) -> Self;

    fn assign(&mut self, slot: SlotId, value: TermValue) -> Result<(), AssignError>;

    fn eval(&self) -> Result<bool, EvalError>;
}

/// Top-level parametric predicate = one conjunction of clauses.
pub trait ConfigurablePredicate: Sized {
    fn configure(conjunction: ParametricConjunction) -> Self;

    fn assign(&mut self, slot: SlotId, value: TermValue) -> Result<(), AssignError>;

    fn eval(&self) -> Result<bool, EvalError>;
}

// ---------------------------------------------------------------------------
// ParametricTerm
// ---------------------------------------------------------------------------

/// Right-hand side of a [`ParametricTerm`]: either one operand or a fixed-base G1 linear combination.
#[derive(Clone, Debug)]
pub enum ParametricTermRhs {
    Operand(TermOperand),
    /// \(\sum_i base_i \cdot scalar_i\) with known `G1` bases and Fr [`TermOperand`] scalars.
    G1LinComb(Vec<(G1, TermOperand)>),
}

#[derive(Clone, Debug)]
pub struct ParametricTerm {
    lhs: TermOperand,
    rhs: ParametricTermRhs,
    op: TermOp,
}

impl ParametricTerm {
    /// Shorthand: equality on two `G1` placeholders.
    pub fn configure_eq_g1(lhs: SlotId, rhs: SlotId) -> Self {
        <Self as ConfigurableTerm>::configure(
            TermOp::Eq,
            TermOperand::placeholder(lhs, OperandKind::G1),
            TermOperand::placeholder(rhs, OperandKind::G1),
        )
    }

    pub fn configure_eq_g2(lhs: SlotId, rhs: SlotId) -> Self {
        <Self as ConfigurableTerm>::configure(
            TermOp::Eq,
            TermOperand::placeholder(lhs, OperandKind::G2),
            TermOperand::placeholder(rhs, OperandKind::G2),
        )
    }

    pub fn configure_eq_fr(lhs: SlotId, rhs: SlotId) -> Self {
        <Self as ConfigurableTerm>::configure(
            TermOp::Eq,
            TermOperand::placeholder(lhs, OperandKind::Fr),
            TermOperand::placeholder(rhs, OperandKind::Fr),
        )
    }

    pub fn configure_eq_gt(lhs: SlotId, rhs: SlotId) -> Self {
        <Self as ConfigurableTerm>::configure(
            TermOp::Eq,
            TermOperand::placeholder(lhs, OperandKind::GT),
            TermOperand::placeholder(rhs, OperandKind::GT),
        )
    }

    /// `lhs` is the G1 left-hand side (typically a commitment). `rhs_pairs` lists
    /// `(base_i, scalar_operand_i)` with Fr placeholders or values — i.e. \(\sum base_i \cdot scalar_i\).
    pub fn configure_eq_g1_lincomb(lhs: TermOperand, rhs_pairs: Vec<(G1, TermOperand)>) -> Self {
        Self {
            lhs,
            rhs: ParametricTermRhs::G1LinComb(rhs_pairs),
            op: TermOp::Eq,
        }
    }

    fn try_assign_operand(
        op: &mut TermOperand,
        slot: SlotId,
        value: &TermValue,
    ) -> Result<bool, AssignError> {
        match op {
            TermOperand::Placeholder { slot: s, expected } => {
                if *s != slot {
                    return Ok(false);
                }
                let got = operand_kind_of_value(value);
                if got != *expected {
                    return Err(AssignError::OperandKindMismatch {
                        slot,
                        expected: *expected,
                        got,
                    });
                }
                *op = TermOperand::Value(value.clone());
                Ok(true)
            }
            TermOperand::Value(_) => Ok(false),
        }
    }

    /// Returns `Ok(true)` if at least one side was updated.
    pub fn try_assign_slot(&mut self, slot: SlotId, value: &TermValue) -> Result<bool, AssignError> {
        let mut any = false;
        if Self::try_assign_operand(&mut self.lhs, slot, value)? {
            any = true;
        }
        match &mut self.rhs {
            ParametricTermRhs::Operand(op) => {
                if Self::try_assign_operand(op, slot, value)? {
                    any = true;
                }
            }
            ParametricTermRhs::G1LinComb(pairs) => {
                for (_, op) in pairs.iter_mut() {
                    if Self::try_assign_operand(op, slot, value)? {
                        any = true;
                    }
                }
            }
        }
        Ok(any)
    }

    fn resolve_fr_operand(op: &TermOperand) -> Result<blst::blst_fr, EvalError> {
        match op {
            TermOperand::Placeholder { slot, .. } => Err(EvalError::Unassigned(*slot)),
            TermOperand::Value(TermValue::Fr(f)) => Ok(*f),
            TermOperand::Value(_) => Err(EvalError::LinCombScalarNotFr),
        }
    }

    /// If all operands are concrete values, build a [`BasicTerm`]; otherwise which slot is still open.
    pub fn try_as_basic_term(&self) -> Result<BasicTerm, EvalError> {
        let lhs_val = match &self.lhs {
            TermOperand::Value(v) => v.clone(),
            TermOperand::Placeholder { slot, .. } => return Err(EvalError::Unassigned(*slot)),
        };
        let rhs_val = match &self.rhs {
            ParametricTermRhs::Operand(op) => match op {
                TermOperand::Value(v) => v.clone(),
                TermOperand::Placeholder { slot, .. } => return Err(EvalError::Unassigned(*slot)),
            },
            ParametricTermRhs::G1LinComb(pairs) => {
                let mut terms = Vec::with_capacity(pairs.len());
                for (base, sop) in pairs {
                    let s = Self::resolve_fr_operand(sop)?;
                    terms.push((*base, s));
                }
                LinCombG1::new(terms).materialize()
            }
        };
        Ok(BasicTerm::new(lhs_val, rhs_val, self.op))
    }

    /// If this term is `Eq` with rhs [`ParametricTermRhs::G1LinComb`], return lhs and linear pairs
    /// (for compilers, e.g. discrete-log NIZK at issuance).
    pub fn as_eq_lhs_and_g1_lincomb(&self) -> Option<(&TermOperand, &Vec<(G1, TermOperand)>)> {
        if self.op != TermOp::Eq {
            return None;
        }
        match &self.rhs {
            ParametricTermRhs::G1LinComb(pairs) => Some((&self.lhs, pairs)),
            _ => None,
        }
    }
}

impl ConfigurableTerm for ParametricTerm {
    fn configure(op: TermOp, lhs: TermOperand, rhs: TermOperand) -> Self {
        Self {
            lhs,
            rhs: ParametricTermRhs::Operand(rhs),
            op,
        }
    }

    fn assign(&mut self, slot: SlotId, value: TermValue) -> Result<(), AssignError> {
        if self.try_assign_slot(slot, &value)? {
            Ok(())
        } else {
            Err(AssignError::UnknownSlot(slot))
        }
    }

    fn eval(&self) -> Result<bool, EvalError> {
        let bt = self.try_as_basic_term()?;
        Ok(bt.eval())
    }
}

// ---------------------------------------------------------------------------
// ParametricClause (OR)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct ParametricClause {
    terms: Vec<ParametricTerm>,
}

impl ParametricClause {
    pub fn terms(&self) -> &[ParametricTerm] {
        &self.terms
    }
}

impl ConfigurableClause for ParametricClause {
    fn configure(terms: Vec<ParametricTerm>) -> Self {
        Self { terms }
    }

    fn assign(&mut self, slot: SlotId, value: TermValue) -> Result<(), AssignError> {
        let mut any = false;
        for t in &mut self.terms {
            if t.try_assign_slot(slot, &value)? {
                any = true;
            }
        }
        if any {
            Ok(())
        } else {
            Err(AssignError::UnknownSlot(slot))
        }
    }

    /// Strict: if **any** disjunct still has placeholders, [`EvalError::Unassigned`]
    /// (even if another disjunct would be `true` when fully assigned).
    /// Empty clause evaluates to `Ok(false)` (matches [`crate::predicate::BasicClause`]).
    fn eval(&self) -> Result<bool, EvalError> {
        if self.terms.is_empty() {
            return Ok(false);
        }
        let mut any_true = false;
        for t in &self.terms {
            match t.eval() {
                Ok(true) => any_true = true,
                Ok(false) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(any_true)
    }
}

// ---------------------------------------------------------------------------
// ParametricConjunction (AND)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct ParametricConjunction {
    clauses: Vec<ParametricClause>,
}

impl ParametricConjunction {
    pub fn clauses(&self) -> &[ParametricClause] {
        &self.clauses
    }

    pub fn add_clause(&mut self, clause: ParametricClause) {
        self.clauses.push(clause);
    }

    /// Append all clauses from `other` (logical AND: `self := self AND other`).
    pub fn append_clauses_from(&mut self, other: ParametricConjunction) {
        self.clauses.extend(other.clauses);
    }
}

impl ConfigurableConjunction for ParametricConjunction {
    fn configure(clauses: Vec<ParametricClause>) -> Self {
        Self { clauses }
    }

    fn assign(&mut self, slot: SlotId, value: TermValue) -> Result<(), AssignError> {
        let mut any = false;
        for c in &mut self.clauses {
            match c.assign(slot, value.clone()) {
                Ok(()) => any = true,
                Err(AssignError::UnknownSlot(_)) => {}
                Err(e) => return Err(e),
            }
        }
        if any {
            Ok(())
        } else {
            Err(AssignError::UnknownSlot(slot))
        }
    }

    /// Empty conjunction is `Ok(true)` (vacuous; matches [`crate::predicate::BasicConjunction`]).
    fn eval(&self) -> Result<bool, EvalError> {
        if self.clauses.is_empty() {
            return Ok(true);
        }
        for c in &self.clauses {
            if !c.eval()? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

// ---------------------------------------------------------------------------
// ParametricPredicate
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct ParametricPredicate {
    conjunction: ParametricConjunction,
}

impl ParametricPredicate {
    pub fn conjunction(&self) -> &ParametricConjunction {
        &self.conjunction
    }

    pub fn conjunction_mut(&mut self) -> &mut ParametricConjunction {
        &mut self.conjunction
    }

    /// Empty conjunction: evaluates to true and adds no clauses when merged into a larger issuance
    /// predicate (NO-OP sub-predicate for plugins that impose no extra checks yet).
    pub fn vacuous_true() -> Self {
        Self {
            conjunction: ParametricConjunction::default(),
        }
    }

    /// Build a fully concrete [`BasicPredicate`] if every placeholder has been assigned.
    pub fn try_materialize(&self) -> Result<BasicPredicate, EvalError> {
        let mut bc = BasicConjunction::new();
        for pc in self.conjunction.clauses() {
            let mut clause = BasicClause::new();
            for pt in pc.terms() {
                clause.add_term(pt.try_as_basic_term()?);
            }
            bc.add_clause(clause);
        }
        Ok(BasicPredicate::from_conjunction(bc))
    }

    /// Append every conjunct from `other` (`self := self AND other`). Avoid [`SlotId`]
    /// collisions between predicates unless placeholders are meant to unify.
    pub fn append_conjuncts_from(&mut self, other: ParametricPredicate) {
        self.conjunction.append_clauses_from(other.conjunction);
    }
}

impl ConfigurablePredicate for ParametricPredicate {
    fn configure(conjunction: ParametricConjunction) -> Self {
        Self { conjunction }
    }

    fn assign(&mut self, slot: SlotId, value: TermValue) -> Result<(), AssignError> {
        self.conjunction.assign(slot, value)
    }

    fn eval(&self) -> Result<bool, EvalError> {
        self.conjunction.eval()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper::unsafe_helpers::fr_from_u64;
    use crate::predicate::Predicate;

    #[test]
    fn term_configure_assign_eval() {
        let mut t = ParametricTerm::configure_eq_fr(SlotId(0), SlotId(1));
        assert!(matches!(t.eval(), Err(EvalError::Unassigned(_))));
        t.assign(SlotId(0), TermValue::Fr(fr_from_u64(3)))
            .unwrap();
        assert!(matches!(t.eval(), Err(EvalError::Unassigned(_))));
        t.assign(SlotId(1), TermValue::Fr(fr_from_u64(3)))
            .unwrap();
        assert_eq!(t.eval(), Ok(true));
    }

    #[test]
    fn term_assign_wrong_kind_fails() {
        let mut t = ParametricTerm::configure_eq_fr(SlotId(0), SlotId(1));
        let err = t
            .assign(SlotId(0), TermValue::G1(unsafe { *blst::blst_p1_generator() }))
            .unwrap_err();
        assert!(matches!(err, AssignError::OperandKindMismatch { .. }));
    }

    #[test]
    fn clause_or_true_if_one_branch_satisfied() {
        let t1 = ParametricTerm::configure_eq_fr(SlotId(0), SlotId(1));
        let t2 = ParametricTerm::configure_eq_fr(SlotId(2), SlotId(3));
        let mut c = ParametricClause::configure(vec![t1, t2]);
        c.assign(SlotId(0), TermValue::Fr(fr_from_u64(1))).unwrap();
        c.assign(SlotId(1), TermValue::Fr(fr_from_u64(2))).unwrap();
        c.assign(SlotId(2), TermValue::Fr(fr_from_u64(5))).unwrap();
        c.assign(SlotId(3), TermValue::Fr(fr_from_u64(5))).unwrap();
        assert_eq!(c.eval(), Ok(true));
    }

    #[test]
    fn clause_eval_fails_if_branch_still_has_placeholder() {
        let t1 = ParametricTerm::configure_eq_fr(SlotId(0), SlotId(1));
        let t2 = ParametricTerm::configure_eq_fr(SlotId(2), SlotId(3));
        let mut c = ParametricClause::configure(vec![t1, t2]);
        c.assign(SlotId(0), TermValue::Fr(fr_from_u64(1))).unwrap();
        c.assign(SlotId(1), TermValue::Fr(fr_from_u64(2))).unwrap();
        c.assign(SlotId(2), TermValue::Fr(fr_from_u64(5))).unwrap();
        // SlotId(3) still unassigned → strict failure
        assert!(matches!(c.eval(), Err(EvalError::Unassigned(_))));
    }

    #[test]
    fn conjunction_and_structure_a_or_b_and_c_or_d() {
        // (A or B) with Fr slots 0,1 vs 2,3
        let clause_ab = ParametricClause::configure(vec![
            ParametricTerm::configure_eq_fr(SlotId(0), SlotId(1)),
            ParametricTerm::configure_eq_fr(SlotId(2), SlotId(3)),
        ]);
        let clause_cd = ParametricClause::configure(vec![
            ParametricTerm::configure_eq_fr(SlotId(4), SlotId(5)),
            ParametricTerm::configure_eq_fr(SlotId(6), SlotId(7)),
        ]);
        let conj = ParametricConjunction::configure(vec![clause_ab, clause_cd]);
        let mut p = ParametricPredicate::configure(conj);

        // First clause false on first term, true on second: 2==2
        p.assign(SlotId(0), TermValue::Fr(fr_from_u64(1))).unwrap();
        p.assign(SlotId(1), TermValue::Fr(fr_from_u64(9))).unwrap();
        p.assign(SlotId(2), TermValue::Fr(fr_from_u64(2))).unwrap();
        p.assign(SlotId(3), TermValue::Fr(fr_from_u64(2))).unwrap();
        // Second clause: 4==4 via second disjunct
        p.assign(SlotId(4), TermValue::Fr(fr_from_u64(0))).unwrap();
        p.assign(SlotId(5), TermValue::Fr(fr_from_u64(1))).unwrap();
        p.assign(SlotId(6), TermValue::Fr(fr_from_u64(4))).unwrap();
        p.assign(SlotId(7), TermValue::Fr(fr_from_u64(4))).unwrap();

        assert_eq!(p.eval(), Ok(true));
    }

    #[test]
    fn predicate_assign_unknown_slot_errors() {
        let mut p = ParametricPredicate::configure(ParametricConjunction::configure(vec![
            ParametricClause::configure(vec![ParametricTerm::configure_eq_fr(SlotId(0), SlotId(1))]),
        ]));
        let err = p.assign(SlotId(99), TermValue::Fr(fr_from_u64(1))).unwrap_err();
        assert_eq!(err, AssignError::UnknownSlot(SlotId(99)));
    }

    #[test]
    fn predicate_try_materialize_matches_eval() {
        let mut p = ParametricPredicate::configure(ParametricConjunction::configure(vec![
            ParametricClause::configure(vec![ParametricTerm::configure_eq_fr(SlotId(0), SlotId(1))]),
        ]));
        p.assign(SlotId(0), TermValue::Fr(fr_from_u64(42))).unwrap();
        p.assign(SlotId(1), TermValue::Fr(fr_from_u64(42))).unwrap();
        assert_eq!(p.eval(), Ok(true));
        let concrete = p.try_materialize().unwrap();
        assert!(concrete.eval());
    }

    #[test]
    fn term_g1_lincomb_assign_eval() {
        use crate::helper::unsafe_helpers::{g1_add, g1_mul_scalar, hash_to_g1};

        let base0 = hash_to_g1(b"lincomb param g0");
        let base1 = hash_to_g1(b"lincomb param g1");
        let r = fr_from_u64(3);
        let m = fr_from_u64(5);
        let commitment = {
            let t0 = g1_mul_scalar(&base0, &r);
            let t1 = g1_mul_scalar(&base1, &m);
            g1_add(&t0, &t1)
        };

        let pairs = vec![
            (
                base0,
                TermOperand::placeholder(SlotId(0), OperandKind::Fr),
            ),
            (
                base1,
                TermOperand::placeholder(SlotId(1), OperandKind::Fr),
            ),
        ];
        let mut t = ParametricTerm::configure_eq_g1_lincomb(
            TermOperand::placeholder(SlotId(2), OperandKind::G1),
            pairs,
        );
        assert!(matches!(t.eval(), Err(EvalError::Unassigned(_))));
        t.assign(SlotId(0), TermValue::Fr(r)).unwrap();
        t.assign(SlotId(1), TermValue::Fr(m)).unwrap();
        t.assign(SlotId(2), TermValue::G1(commitment)).unwrap();
        assert_eq!(t.eval(), Ok(true));
    }
}
