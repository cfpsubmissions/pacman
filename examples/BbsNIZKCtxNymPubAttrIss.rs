//! Example: full PAC flow (setup → keygen → gen_req → issue → gen_cred → present → verify)
//! for BbsNIZK instantiated with the (CtxNym, PubAttrIss) plugins.
//!
//! Run with:
//! - `cargo run --example BbsNIZKCtxNymPubAttrIss`
//!
//! Issuance requests 2 public attributes: (age, nationality). Presentation reveals only the `nym`.

use pacman::core::{Core, CoreState, GenReqStateRequest, PairingPublicParams};
use pacman::display::{fr_hex, g1_hex, g2_hex, hex_truncated};
use pacman::core::nizk::MergedAndProof;
use pacman::plugin::{
    PluginCtxNym, PluginPubAttrIss, PubAttrIssInputPlugin, TwoAttribute, TwoInput, TwoPriv,
    TwoUserStateRow,
};
use rand_core::{OsRng, RngCore};

type Plugins = (PluginCtxNym, PluginPubAttrIss);
type PacMan = pacman::core::BbsNIZK<PairingPublicParams, Plugins>;

const SECPARAM: u16 = 128;
const SECRET: &str = "[SECRET]";

fn print_merged_and_proof(label: &str, pi: &MergedAndProof) {
    println!("    {label}:");
    println!("      c  (Fr): {}", fr_hex(&pi.c));
    println!("      dl_r.len       = {}", pi.dl_r.len());
    println!("      pedersen_r.len = {}", pi.pedersen_r.len());
    println!("      z.len          = {}", pi.z.len());
    if let Some(z0) = pi.z.first() {
        println!("      z[0] (Fr): {}", fr_hex(z0));
    }
    if let Some(zn) = pi.z.last() {
        println!("      z[last] (Fr): {}", fr_hex(zn));
    }
}

fn main() {
    println!("=== BbsNIZK + (CtxNym, PubAttrIss): Full PAC Flow ===\n");

    // 1. Setup
    println!("--- 1. Setup ---");
    println!("  Core system: BbsNIZK");
    println!("  Plugins: CtxNym (context-dependent pseudonym) + PubAttrIss (public attributes)");
    println!("  Security parameter: {} bits", SECPARAM);
    let pp = PacMan::setup(&SECPARAM).expect("setup failed");
    let n = pp.n();
    let m = pp.m();
    println!(
        "  Public parameters: PairingPublicParams (BLS12-381), n={} (plain messages), m={} (committed messages)",
        n, m
    );
    println!();

    // 2. Keygen
    println!("--- 2. Keygen ---");
    let (pk, sk) = PacMan::keygen(&mut OsRng, &pp).expect("keygen failed");
    println!("  Issuer key pair generated.");
    println!("  Public key (all as hex, first 4...last 4):");
    println!("    pk.G1:     {}", g1_hex(&pk.0));
    println!("    pk.n:     {}", pk.1);
    println!("    pk.m:     {}", pk.2);
    println!("    pk.G2:    {}", g2_hex(&pk.3));
    println!("    pk.G2·sk: {}", g2_hex(&pk.4));
    println!("  Secret key sk (Fr): {}  {}", fr_hex(&sk.0), SECRET);
    println!();

    // 3. Gen_req
    println!("--- 3. Gen_req (credential request) ---");
    let ctx_issue = b"ctx-issue-A".to_vec();
    let age = b"42".to_vec();
    let nationality = b"ES".to_vec();

    let in_plugins = vec![
        TwoInput::_0(vec![ctx_issue.clone()]),
        TwoInput::_1(PubAttrIssInputPlugin::from(vec![age.clone(), nationality.clone()])),
    ];
    let priv_plugins = vec![
        TwoPriv::_0(vec![]), // let CtxNym pick/store usk_u
        TwoPriv::_1(vec![age.clone(), nationality.clone()]),
    ];
    let state_u: <PacMan as CoreState<PairingPublicParams>>::StateUser = vec![
        TwoUserStateRow::Plugin0(vec![]),
        TwoUserStateRow::Plugin1(vec![]),
    ];

    let (req, out_u, st_req, st_user) =
        PacMan::gen_req(&pk, vec![], in_plugins.clone(), priv_plugins.clone(), &state_u)
            .expect("gen_req failed");
    let st_req_concrete: &GenReqStateRequest<PairingPublicParams, PacMan, Plugins> = &st_req;

    println!(
        "  Input: context for issuance (CtxNym) = \"{}\"",
        String::from_utf8_lossy(&ctx_issue)
    );
    println!("  Input: public attributes (PubAttrIss):");
    println!("    attrs[0] age         = \"{}\"", String::from_utf8_lossy(&age));
    println!(
        "    attrs[1] nationality = \"{}\"",
        String::from_utf8_lossy(&nationality)
    );
    println!("  Request:");
    println!("    com (G1):  {}", g1_hex(&req.0));
    print_merged_and_proof("NIZK pi (issuance merged AND)", &req.1);
    println!("  StateRequest (intermediate):");
    println!("    com:  {}", g1_hex(&st_req_concrete.com));
    println!("    pk:   (same as issuer pk above)");
    println!("    cu:   {}", hex_truncated(&st_req_concrete.cu, 4, 4));
    println!("    o (Fr): {}", fr_hex(&st_req_concrete.o));
    let usk_bytes = match &st_req_concrete.data_plugins[0] {
        pacman::plugin::TwoPriv::_0(v) => v.first().map(|x| x.as_slice()).unwrap_or(&[]),
        pacman::plugin::TwoPriv::_1(_) => &[],
    };
    println!(
        "    data_plugins[0] (CtxNym usk_u bytes): {}  {}",
        hex_truncated(usk_bytes, 4, 4),
        SECRET
    );
    println!(
        "  Output user (CtxNym, issuance ctx): nym_issue = {}",
        g1_hex(&out_u.0)
    );
    println!();

    // 4. Issue
    println!("--- 4. Issue ---");
    let state_i = ();
    let (precred, out_i, _st_i) =
        PacMan::issue(&sk, &req, in_plugins.clone(), &state_i).expect("issue failed");
    println!("  Input: request, in_plugins (ctx + attrs), issuer state");
    println!("  PreCredential:");
    println!("    presig (G1): {}", g1_hex(&precred.0.0));
    println!("    presig (Fr): {}", fr_hex(&precred.0.1));
    println!("    CI (Fr):     {}  {}", fr_hex(&precred.1), SECRET);
    println!(
        "  Output issuer (CtxNym, issuance ctx): nym_issue = {}",
        g1_hex(&out_i.0)
    );
    println!();

    // 5. Gen_cred
    println!("--- 5. Gen_cred ---");
    let (cred, _out_u2, st_user2) =
        PacMan::gen_cred(&precred, &st_req, &st_user).expect("gen_cred failed");
    println!("  Input: precred, state_req, state_user");
    println!("  Credential:");
    println!(
        "    pk (issuer): G1={}, n={}, m={}, G2={}, G2·sk={}",
        g1_hex(&cred.0 .0),
        cred.0 .1,
        cred.0 .2,
        g2_hex(&cred.0 .3),
        g2_hex(&cred.0 .4)
    );
    println!("    c (cred id): {}", hex_truncated(&cred.1, 4, 4));
    println!("  Exposed attributes (from PubAttrIss):");
    for (i, a) in cred.2.iter().enumerate() {
        match a {
            TwoAttribute::_0(g1) => {
                println!("    [{}] CtxNym upk (G1·usk): {}", i, g1_hex(g1));
            }
            TwoAttribute::_1(bytes) => {
                println!("    [{}] PubAttrIss attr bytes: \"{}\"", i, String::from_utf8_lossy(bytes));
            }
        }
    }
    println!("    mu (signature): G1={}, Fr={}", g1_hex(&cred.5 .0), fr_hex(&cred.5 .1));
    println!();

    // 6. Present
    println!("--- 6. Present ---");
    let mut msg = [0u8; 32];
    OsRng.fill_bytes(&mut msg);
    let m = msg.to_vec();
    let ctx_present = b"ctx-present-A".to_vec();
    let in_plugins_present = vec![
        TwoInput::_0(vec![ctx_present.clone()]),
        // PubAttrIss has vacuous presentation checks; keep the same input shape for simplicity.
        TwoInput::_1(PubAttrIssInputPlugin::from(vec![age.clone(), nationality.clone()])),
    ];
    let (pres, out_u3, _st_user3) = PacMan::present(
        &m,
        vec![cred.clone()],
        in_plugins_present.clone(),
        priv_plugins,
        &st_user2,
    )
    .expect("present failed");
    println!(
        "  Input: message m (random bytes) = {}, credential, in_plugins (ctx + attrs), state_user",
        hex_truncated(&m, 4, 4)
    );
    println!(
        "  Input: context for presentation (CtxNym) = \"{}\"",
        String::from_utf8_lossy(&ctx_present)
    );
    println!("  Presentation: merged NIZK proof + aux_plugins");
    print_merged_and_proof("NIZK pi (presentation merged AND)", &pres.0.merged);
    println!(
        "  Output user (CtxNym, presentation ctx): nym_present = {}",
        g1_hex(&out_u3.0)
    );
    println!(
        "  Note: nym_issue != nym_present because ctx_issue != ctx_present (same usk)."
    );
    println!();

    // 7. Verify
    println!("--- 7. Verify ---");
    let state_v: <PacMan as CoreState<PairingPublicParams>>::StateVerifier =
        vec![TwoUserStateRow::Plugin0(()), TwoUserStateRow::Plugin1(())];
    let (out_v, _st_v) =
        PacMan::verify(&pres, &m, in_plugins_present, &state_v).expect("verify failed");
    println!("  Input: presentation, message, in_plugins (ctx + attrs), state_verifier (no credential)");
    println!(
        "  Output verifier (CtxNym, presentation ctx): nym_present = {}",
        g1_hex(&out_v.0)
    );
    println!("  Verified OK.");
    println!();

    println!("=== Flow completed successfully. ===");
}

