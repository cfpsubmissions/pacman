use super::clause::{BasicClause, Clause};

/// A conjunction is an AND of clauses.
pub trait Conjunction {
    type Clause: Clause;

    /// Add a clause to this conjunction (conjunction).
    fn add_clause(&mut self, clause: Self::Clause);

    /// Evaluate the conjunction.
    ///
    /// Returns `true` iff all contained clauses evaluate to `true`.
    fn eval(&self) -> bool;
}

/// Conjunction of [`BasicClause`]s (each clause is a disjunction of terms).
///
/// Evaluation is **`true` iff every clause evaluates to `true`**. An empty conjunction
/// evaluates to **`true`** (vacuously satisfied).
#[derive(Clone, Debug, Default)]
pub struct BasicConjunction {
    clauses: Vec<BasicClause>,
}

impl BasicConjunction {
    pub fn new() -> Self {
        Self { clauses: Vec::new() }
    }

    pub fn with_capacity(n: usize) -> Self {
        Self {
            clauses: Vec::with_capacity(n),
        }
    }

    pub fn from_clauses(clauses: Vec<BasicClause>) -> Self {
        Self { clauses }
    }

    pub fn clauses(&self) -> &[BasicClause] {
        &self.clauses
    }

    pub fn clear(&mut self) {
        self.clauses.clear();
    }
}

impl Conjunction for BasicConjunction {
    type Clause = BasicClause;

    fn add_clause(&mut self, clause: Self::Clause) {
        self.clauses.push(clause);
    }

    fn eval(&self) -> bool {
        self.clauses.iter().all(|c| c.eval())
    }
}

#[cfg(test)]
mod tests {
    use super::{BasicClause, BasicConjunction, Conjunction};
    use crate::helper::unsafe_helpers::fr_from_u64;

    fn clause_fr_eq(a: u64, b: u64) -> BasicClause {
        let mut c = BasicClause::new();
        c.add_eq_fr(fr_from_u64(a), fr_from_u64(b));
        c
    }

    #[test]
    fn empty_conjunction_evals_true_vacuous() {
        let conj = BasicConjunction::new();
        assert!(conj.eval());
        assert!(conj.clauses().is_empty());
    }

    #[test]
    fn default_conjunction_same_as_new_empty() {
        let conj = BasicConjunction::default();
        assert!(conj.eval());
    }

    #[test]
    fn single_clause_true_then_conjunction_true() {
        let mut conj = BasicConjunction::new();
        conj.add_clause(clause_fr_eq(7, 7));
        assert!(conj.eval());
        assert_eq!(conj.clauses().len(), 1);
    }

    #[test]
    fn single_clause_false_then_conjunction_false() {
        let mut conj = BasicConjunction::new();
        conj.add_clause(clause_fr_eq(3, 4));
        assert!(!conj.eval());
    }

    #[test]
    fn two_clauses_both_true() {
        let mut conj = BasicConjunction::new();
        conj.add_clause(clause_fr_eq(1, 1));
        conj.add_clause(clause_fr_eq(2, 2));
        assert!(conj.eval());
        assert_eq!(conj.clauses().len(), 2);
    }

    #[test]
    fn two_clauses_second_false_entire_conjunction_false() {
        let mut conj = BasicConjunction::new();
        conj.add_clause(clause_fr_eq(10, 10));
        conj.add_clause(clause_fr_eq(5, 6));
        assert!(!conj.eval());
    }

    #[test]
    fn two_clauses_first_false_short_circuits_semantics_via_all() {
        let mut conj = BasicConjunction::new();
        conj.add_clause(clause_fr_eq(1, 2));
        conj.add_clause(clause_fr_eq(9, 9));
        assert!(!conj.eval());
    }

    #[test]
    fn from_clauses_eval_matches_all() {
        let conj = BasicConjunction::from_clauses(vec![
            clause_fr_eq(0, 0),
            clause_fr_eq(100, 100),
        ]);
        assert!(conj.eval());
    }

    #[test]
    fn clear_empties_then_vacuous_true() {
        let mut conj = BasicConjunction::new();
        conj.add_clause(clause_fr_eq(1, 2));
        assert!(!conj.eval());
        conj.clear();
        assert!(conj.eval());
        assert!(conj.clauses().is_empty());
    }

    /// Each clause is an OR of literals; conjunction requires every OR-formula to hold.
    #[test]
    fn conjunction_of_clauses_with_disjunction_inside_each() {
        let mut c1 = BasicClause::new();
        c1.add_eq_fr(fr_from_u64(1), fr_from_u64(2)); // false
        c1.add_eq_fr(fr_from_u64(8), fr_from_u64(8)); // true → clause true

        let mut c2 = BasicClause::new();
        c2.add_eq_fr(fr_from_u64(3), fr_from_u64(3)); // true

        let mut conj = BasicConjunction::new();
        conj.add_clause(c1);
        conj.add_clause(c2);
        assert!(conj.eval());
    }

    #[test]
    fn conjunction_false_if_one_clause_or_has_no_satisfied_term() {
        let mut c1 = BasicClause::new();
        c1.add_eq_fr(fr_from_u64(1), fr_from_u64(2));

        let mut c2 = BasicClause::new();
        c2.add_eq_fr(fr_from_u64(0), fr_from_u64(0));

        let mut conj = BasicConjunction::new();
        conj.add_clause(c1);
        conj.add_clause(c2);
        assert!(!conj.eval());
    }
}
