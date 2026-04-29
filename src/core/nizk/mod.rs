use crate::core::PublicParams;

pub mod nizk;

pub use nizk::{
    merged_num_witness_slots, DlSubclause, DiscreteLogNIZK, DiscreteLogNizkParams,
    DiscreteLogNizkPredicate, DiscreteLogNizkProof, DiscreteLogNizkWitness, MergedAndNIZK,
    MergedAndNizkParams, MergedAndPredicate, MergedAndProof, MergedAndWitness,
    PedersenLinearNIZK, PedersenLinearNizkParams, PedersenLinearPredicate, PedersenLinearProof,
    PedersenLinearWitness, PedersenSubclause,
};


pub trait NIZK<PP: PublicParams> {
    type NIZKCRS: Clone + Send + Sync;
    type NIZKProvingKey: Clone + Send + Sync;
    type NIZKVerifyingKey: Clone + Send + Sync;
    type NIZKPredicate: Clone + Send + Sync;
    type NIZKWitness: Clone + Send + Sync;
    type NIZKProof: Clone + Send + Sync;

    // This seems to assume universal setup, i.e. the same setup is used for all predicates.
    fn setup(
        pp: &PP
    ) -> Result<(
        Self::NIZKProvingKey, 
        Self::NIZKVerifyingKey
    ), &'static str>;

    fn prove(
        pk: &Self::NIZKProvingKey, 
        pred: &Self::NIZKPredicate,
        witness: &Self::NIZKWitness
    ) -> Result<Self::NIZKProof, &'static str>;

    fn verify(
        pk: &Self::NIZKVerifyingKey,
        pred: &Self::NIZKPredicate,
        proof: &Self::NIZKProof
    ) -> Result<bool, &'static str>;
}
