//! Predicate building blocks.
//!
//! These traits model boolean logic used by plugin predicates that will later
//! be checked by concrete NIZK implementations (e.g., by turning them into
//! NIZK predicates/clauses).

pub mod term;
pub mod clause;
pub mod conjunction;
pub mod predicate;
pub mod parametric;

pub use term::{
    BasicTerm, EqLinTermFr, EqLinTermG1, EqLinTermG2, EqTermFr, EqTermG1, EqTermG2, EqTermGT,
    LinCombFr, LinCombG1, LinCombG2, Term, TermOp, TermSide, TermValue, eval_term_values,
};
pub use clause::{BasicClause, Clause};
pub use conjunction::{BasicConjunction, Conjunction};
pub use predicate::{BasicPredicate, Predicate};
pub use parametric::{
    AssignError, ConfigurableClause, ConfigurableConjunction, ConfigurablePredicate, ConfigurableTerm,
    EvalError, OperandKind, ParametricClause, ParametricConjunction, ParametricPredicate,
    ParametricTerm, ParametricTermRhs, SlotId, TermOperand,
};

