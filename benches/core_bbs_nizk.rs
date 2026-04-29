//! Criterion benchmarks for `pacman::core::BbsNIZK` with **two** plugins:
//! `PluginPubAttrIss` and `PluginSelDis`.
//! Operations: `setup`, `keygen`, `gen_req`, `issue`, `gen_cred`, `present`, `verify`.
//!
//! # Matrix: issued attributes `n` × disclosed attributes `r`
//!
//! - **`n`** = number of public attributes on the credential (issuance). Benchmarked for every
//!   `n` in `1 … PACMAN_BENCH_CRED_N_ATTRS_MAX` (default [`DEFAULT_CRED_N_ATTRS`]).
//! - **`r`** = how many of those attributes are revealed in `present` / `verify` (first `r`
//!   attributes of credential `0`, SelDis pairs `(0,0)…(0,r−1)`).
//! - For each fixed **`n`**, **`r`** runs over `1 … n`, so you get separate Criterion lines for
//!   `(n,r) = (3,1)`, `(3,2)`, `(3,3)`, `(4,1)`, … and can read off how time grows with issuance size
//!   and with disclosure width.
//!
//! # Default benchmark scope
//! By default, Criterion only runs the slice that discloses `r=2` attributes while varying `n`.
//! The full `(n,r)` sweep (the heatmap-producing benches) is enabled only if the environment
//! variable `PACMAN_BENCH_RUN_HEATMAPS=1`.
//!
//! You can also override the fixed slice via `PACMAN_BENCH_FIXED_R` (default: `2`).
//!
//! Use Criterion’s filter to narrow, e.g. `cargo bench --bench core_bbs_nizk -- present/n3_r1`.
//!
//! # How timing is structured
//!
//! Each benchmark times a closure that runs **exactly one Core operation** per measured iteration.
//! Criterion collects **`PACMAN_BENCH_SAMPLES`** samples (default [`DEFAULT_BENCH_SAMPLES`], minimum
//! **10**).
//!
//! Reported **time per iteration** = time for **one** Core call.
//!
//! | Variable | Meaning |
//! |----------|---------|
//! | `PACMAN_BENCH_SAMPLES` | Criterion `sample_size` (min 10). |
//! | `PACMAN_BENCH_CRED_N_ATTRS_MAX` | Largest **`n`** in the matrix (default `DEFAULT_CRED_N_ATTRS`, min 1). |
//! | `PACMAN_BENCH_CRED_N_ATTRS` | Legacy alias for `PACMAN_BENCH_CRED_N_ATTRS_MAX` if the latter is unset. |

use criterion::{black_box, criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion};
use pacman::core::{BbsNIZK, Core, PairingPublicParams};
use pacman::plugin::{
    PluginPubAttrIss, PluginSelDis, PubAttrIssInputPlugin, TwoInput, TwoPriv, TwoUserStateRow,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use rand_core::OsRng;
use std::time::Duration;

type Nizk = BbsNIZK<PairingPublicParams, (PluginPubAttrIss, PluginSelDis)>;
type Plugins = (PluginPubAttrIss, PluginSelDis);

const SECPARAM: u16 = 128;

/// Default maximum **issued** public-attribute count `n` (matrix runs `n = 1 …` this value).
pub const DEFAULT_CRED_N_ATTRS: usize = 50;
pub const DEFAULT_BENCH_SAMPLES: usize = 10;

fn bench_sample_size() -> usize {
    std::env::var("PACMAN_BENCH_SAMPLES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_BENCH_SAMPLES)
        .max(10)
}

/// Upper bound for issued attribute count `n` (env `PACMAN_BENCH_CRED_N_ATTRS_MAX`, or legacy `PACMAN_BENCH_CRED_N_ATTRS`).
fn cred_n_attrs_max() -> usize {
    std::env::var("PACMAN_BENCH_CRED_N_ATTRS_MAX")
        .or_else(|_| std::env::var("PACMAN_BENCH_CRED_N_ATTRS"))
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_CRED_N_ATTRS)
}

fn fixed_disclosed_attrs_r() -> usize {
    std::env::var("PACMAN_BENCH_FIXED_R")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&r| r > 0)
        .unwrap_or(2)
}

fn run_heatmaps() -> bool {
    std::env::var("PACMAN_BENCH_RUN_HEATMAPS")
        .ok()
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes"))
        .unwrap_or(false)
}

fn pacman_criterion() -> Criterion {
    Criterion::default()
        .sample_size(bench_sample_size())
        .warm_up_time(Duration::from_millis(50))
}

fn attr_payloads(n: usize) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| format!("bench_attr_{n}_{i}").into_bytes())
        .collect()
}

fn sel_pairs_credential0(attr_indices: impl Iterator<Item = usize>) -> Vec<(usize, usize)> {
    attr_indices.map(|j| (0, j)).collect()
}

fn issuance_inputs(
    n_attrs: usize,
) -> (
    Vec<TwoInput<PubAttrIssInputPlugin, Vec<(usize, usize)>>>,
    Vec<TwoPriv<Vec<Vec<u8>>, ()>>,
    Vec<TwoUserStateRow<Vec<()>, ()>>,
) {
    let attrs = attr_payloads(n_attrs);
    let in_plugins = vec![
        TwoInput::_0(attrs.clone().into()),
        TwoInput::_1(sel_pairs_credential0(0..n_attrs)),
    ];
    let priv_plugins = vec![TwoPriv::_0(attrs.clone()), TwoPriv::_1(())];
    let state_u = vec![
        TwoUserStateRow::Plugin0(vec![]),
        TwoUserStateRow::Plugin1(()),
    ];
    (in_plugins, priv_plugins, state_u)
}

fn presentation_inputs(
    attrs_full: &[Vec<u8>],
    r: usize,
) -> (
    Vec<TwoInput<PubAttrIssInputPlugin, Vec<(usize, usize)>>>,
    Vec<TwoPriv<Vec<Vec<u8>>, ()>>,
) {
    assert!(r > 0 && r <= attrs_full.len());
    let disclosed: Vec<Vec<u8>> = attrs_full[..r].to_vec();
    let in_plugins = vec![
        TwoInput::_0(disclosed.clone().into()),
        TwoInput::_1(sel_pairs_credential0(0..r)),
    ];
    let priv_plugins = vec![TwoPriv::_0(disclosed), TwoPriv::_1(())];
    (in_plugins, priv_plugins)
}

fn verifier_state() -> <Nizk as Core<PairingPublicParams, Plugins>>::StateVerifier {
    vec![
        TwoUserStateRow::Plugin0(()),
        TwoUserStateRow::Plugin1(()),
    ]
}

fn bench_setup(c: &mut Criterion) {
    c.bench_function("core_bbs_nizk/setup", |b| {
        b.iter(|| {
            black_box(<Nizk as Core<PairingPublicParams, Plugins>>::setup(black_box(&SECPARAM)))
                .unwrap()
        });
    });
}

fn bench_keygen(c: &mut Criterion) {
    // Ensure BBS+ committed-message capacity `m` is large enough for the benchmark matrix.
    // For (PubAttrIss, SelDis), committed slots are: [CU] + [one per issued attribute].
    let max_n = cred_n_attrs_max();
    std::env::set_var("PACMAN_BBS_M_COMMITTED", (max_n + 1).to_string());
    let pp = <Nizk as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).unwrap();
    c.bench_function("core_bbs_nizk/keygen", |b| {
        b.iter_batched(
            || ChaCha20Rng::from_seed([7u8; 32]),
            |mut rng| {
                black_box(<Nizk as Core<PairingPublicParams, Plugins>>::keygen(
                    &mut rng,
                    black_box(&pp),
                ))
                .unwrap()
            },
            BatchSize::SmallInput,
        );
    });
}

fn bench_gen_req(c: &mut Criterion) {
    let max_n = cred_n_attrs_max();
    std::env::set_var("PACMAN_BBS_M_COMMITTED", (max_n + 1).to_string());
    let pp = <Nizk as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).unwrap();
    let (pk, _sk) = <Nizk as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).unwrap();
    let mut group = c.benchmark_group("core_bbs_nizk/gen_req");
    for n in 1..=max_n {
        let (in_plugins, priv_plugins, state_u) = issuance_inputs(n);
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter_batched(
                || (in_plugins.clone(), priv_plugins.clone()),
                |(in_p, priv_p)| {
                    black_box(<Nizk as Core<PairingPublicParams, Plugins>>::gen_req(
                        black_box(&pk),
                        vec![],
                        in_p,
                        priv_p,
                        black_box(&state_u),
                    ))
                    .unwrap()
                },
                BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

fn bench_issue(c: &mut Criterion) {
    let max_n = cred_n_attrs_max();
    std::env::set_var("PACMAN_BBS_M_COMMITTED", (max_n + 1).to_string());
    let pp = <Nizk as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).unwrap();
    let (pk, sk) = <Nizk as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).unwrap();
    let mut group = c.benchmark_group("core_bbs_nizk/issue");
    for n in 1..=max_n {
        let (in_plugins, priv_plugins, state_u) = issuance_inputs(n);
        let (req, _, _, _) = <Nizk as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            in_plugins.clone(),
            priv_plugins.clone(),
            &state_u,
        )
        .unwrap();
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter_batched(
                || in_plugins.clone(),
                |in_p| {
                    black_box(<Nizk as Core<PairingPublicParams, Plugins>>::issue(
                        black_box(&sk),
                        black_box(&req),
                        in_p,
                        &(),
                    ))
                    .unwrap()
                },
                BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

fn bench_gen_cred(c: &mut Criterion) {
    let max_n = cred_n_attrs_max();
    std::env::set_var("PACMAN_BBS_M_COMMITTED", (max_n + 1).to_string());
    let pp = <Nizk as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).unwrap();
    let (pk, sk) = <Nizk as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).unwrap();
    let mut group = c.benchmark_group("core_bbs_nizk/gen_cred");
    for n in 1..=max_n {
        let (in_plugins, priv_plugins, state_u) = issuance_inputs(n);
        let (req, _, st_req, st_user) = <Nizk as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            in_plugins.clone(),
            priv_plugins.clone(),
            &state_u,
        )
        .unwrap();
        let (precred, _, _) =
            <Nizk as Core<PairingPublicParams, Plugins>>::issue(&sk, &req, in_plugins, &()).unwrap();
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter(|| {
                black_box(<Nizk as Core<PairingPublicParams, Plugins>>::gen_cred(
                    black_box(&precred),
                    black_box(&st_req),
                    black_box(&st_user),
                ))
                .unwrap()
            });
        });
    }
    group.finish();
}

fn bench_present(c: &mut Criterion) {
    let max_n = cred_n_attrs_max();
    let r_fixed = fixed_disclosed_attrs_r();
    let heatmaps = run_heatmaps();
    std::env::set_var("PACMAN_BBS_M_COMMITTED", (max_n + 1).to_string());
    let pp = <Nizk as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).unwrap();
    let (pk, sk) = <Nizk as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).unwrap();
    let mut group = c.benchmark_group("core_bbs_nizk/present");
    for n in 1..=max_n {
        let (in_issuance, priv_issuance, state_u) = issuance_inputs(n);
        let attrs_full = attr_payloads(n);
        let (req, _, st_req, st_user) = <Nizk as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            in_issuance.clone(),
            priv_issuance.clone(),
            &state_u,
        )
        .unwrap();
        let (precred, _, _) =
            <Nizk as Core<PairingPublicParams, Plugins>>::issue(&sk, &req, in_issuance, &()).unwrap();
        let (cred, _, st_after_cred) =
            <Nizk as Core<PairingPublicParams, Plugins>>::gen_cred(&precred, &st_req, &st_user)
                .unwrap();
        let m: Vec<u8> = vec![7u8; 32];
        if heatmaps {
            for r in 1..=n {
                let (in_pres, priv_pres) = presentation_inputs(&attrs_full, r);
                let id = BenchmarkId::new("n_r", format!("{n}_{r}"));
                group.bench_with_input(id, &(n, r), |b, _| {
                    b.iter_batched(
                        || (vec![cred.clone()], in_pres.clone(), priv_pres.clone()),
                        |(creds_one, in_p, priv_p)| {
                            black_box(<Nizk as Core<PairingPublicParams, Plugins>>::present(
                                black_box(&m),
                                creds_one,
                                in_p,
                                priv_p,
                                black_box(&st_after_cred),
                            ))
                            .unwrap()
                        },
                        BatchSize::SmallInput,
                    );
                });
            }
        } else if r_fixed <= n {
            let r = r_fixed;
            let (in_pres, priv_pres) = presentation_inputs(&attrs_full, r);
            let id = BenchmarkId::new("n_r", format!("{n}_{r}"));
            group.bench_with_input(id, &(n, r), |b, _| {
                b.iter_batched(
                    || (vec![cred.clone()], in_pres.clone(), priv_pres.clone()),
                    |(creds_one, in_p, priv_p)| {
                        black_box(<Nizk as Core<PairingPublicParams, Plugins>>::present(
                            black_box(&m),
                            creds_one,
                            in_p,
                            priv_p,
                            black_box(&st_after_cred),
                        ))
                        .unwrap()
                    },
                    BatchSize::SmallInput,
                );
            });
        }
    }
    group.finish();
}

fn bench_verify(c: &mut Criterion) {
    let max_n = cred_n_attrs_max();
    let r_fixed = fixed_disclosed_attrs_r();
    let heatmaps = run_heatmaps();
    std::env::set_var("PACMAN_BBS_M_COMMITTED", (max_n + 1).to_string());
    let pp = <Nizk as Core<PairingPublicParams, Plugins>>::setup(&SECPARAM).unwrap();
    let (pk, sk) = <Nizk as Core<PairingPublicParams, Plugins>>::keygen(&mut OsRng, &pp).unwrap();
    let state_v = verifier_state();
    let mut group = c.benchmark_group("core_bbs_nizk/verify");
    for n in 1..=max_n {
        let (in_issuance, priv_issuance, state_u) = issuance_inputs(n);
        let attrs_full = attr_payloads(n);
        let (req, _, st_req, st_user) = <Nizk as Core<PairingPublicParams, Plugins>>::gen_req(
            &pk,
            vec![],
            in_issuance.clone(),
            priv_issuance.clone(),
            &state_u,
        )
        .unwrap();
        let (precred, _, _) =
            <Nizk as Core<PairingPublicParams, Plugins>>::issue(&sk, &req, in_issuance, &()).unwrap();
        let (cred, _, st_after_cred) =
            <Nizk as Core<PairingPublicParams, Plugins>>::gen_cred(&precred, &st_req, &st_user)
                .unwrap();
        let m: Vec<u8> = vec![7u8; 32];
        if heatmaps {
            for r in 1..=n {
                let (in_pres, priv_pres) = presentation_inputs(&attrs_full, r);
                let (pres, _, _) = <Nizk as Core<PairingPublicParams, Plugins>>::present(
                    &m,
                    vec![cred.clone()],
                    in_pres.clone(),
                    priv_pres.clone(),
                    &st_after_cred,
                )
                .unwrap();
                let id = BenchmarkId::new("n_r", format!("{n}_{r}"));
                group.bench_with_input(id, &(n, r), |b, _| {
                    b.iter_batched(
                        || in_pres.clone(),
                        |in_p| {
                            black_box(<Nizk as Core<PairingPublicParams, Plugins>>::verify(
                                black_box(&pres),
                                black_box(&m),
                                in_p,
                                black_box(&state_v),
                            ))
                            .unwrap()
                        },
                        BatchSize::SmallInput,
                    );
                });
            }
        } else if r_fixed <= n {
            let r = r_fixed;
            let (in_pres, priv_pres) = presentation_inputs(&attrs_full, r);
            let (pres, _, _) = <Nizk as Core<PairingPublicParams, Plugins>>::present(
                &m,
                vec![cred.clone()],
                in_pres.clone(),
                priv_pres.clone(),
                &st_after_cred,
            )
            .unwrap();
            let id = BenchmarkId::new("n_r", format!("{n}_{r}"));
            group.bench_with_input(id, &(n, r), |b, _| {
                b.iter_batched(
                    || in_pres.clone(),
                    |in_p| {
                        black_box(<Nizk as Core<PairingPublicParams, Plugins>>::verify(
                            black_box(&pres),
                            black_box(&m),
                            in_p,
                            black_box(&state_v),
                        ))
                        .unwrap()
                    },
                    BatchSize::SmallInput,
                );
            });
        }
    }
    group.finish();
}

criterion_group! {
    name = benches;
    config = pacman_criterion();
    targets = bench_setup,
        bench_keygen,
        bench_gen_req,
        bench_issue,
        bench_gen_cred,
        bench_present,
        bench_verify
}
criterion_main!(benches);
