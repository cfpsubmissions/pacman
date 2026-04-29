use super::conjunction::{BasicConjunction, Conjunction};

/// Top-level boolean predicate built from a conjunction of clauses (CNF: AND of ORs).
///
/// For formulas with **placeholders** (structure fixed, values assigned later), use
/// [`crate::predicate::parametric::ConfigurablePredicate`] and
/// [`crate::predicate::ParametricPredicate`]. After assigning all slots,
/// [`ParametricPredicate::try_materialize`] yields a [`BasicPredicate`] for plain `bool` evaluation.
pub trait Predicate {
    type Conjunction: Conjunction;

    fn conjunction(&self) -> &Self::Conjunction;
    fn conjunction_mut(&mut self) -> &mut Self::Conjunction;

    /// Evaluate the predicate.
    fn eval(&self) -> bool {
        self.conjunction().eval()
    }
}

/// Concrete predicate holding a [`BasicConjunction`] of [`BasicClause`](super::clause::BasicClause)s
/// with fully assigned [`BasicTerm`](super::term::BasicTerm) values.
#[derive(Clone, Debug, Default)]
pub struct BasicPredicate {
    conjunction: BasicConjunction,
}

impl BasicPredicate {
    pub fn new() -> Self {
        Self {
            conjunction: BasicConjunction::new(),
        }
    }

    pub fn from_conjunction(conjunction: BasicConjunction) -> Self {
        Self { conjunction }
    }

    pub fn into_conjunction(self) -> BasicConjunction {
        self.conjunction
    }
}

impl Predicate for BasicPredicate {
    type Conjunction = BasicConjunction;

    fn conjunction(&self) -> &Self::Conjunction {
        &self.conjunction
    }

    fn conjunction_mut(&mut self) -> &mut Self::Conjunction {
        &mut self.conjunction
    }
}

