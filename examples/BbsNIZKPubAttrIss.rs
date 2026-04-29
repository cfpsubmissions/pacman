//! Example: full PAC flow (setup → keygen → gen_req → issue → gen_cred → present → verify)
//! for BbsNIZK instantiated with the PubAttrIss plugin (public attributes).
//!
//! Run with: `cargo run --example BbsNIZKPubAttrIss`

use pacman::core::{
    Core, CoreState, GenReqStateRequest, PairingPublicParams,
};
use pacman::display::{fr_hex, g1_hex, g2_hex, hex_truncated};
use pacman::plugin::{PluginPubAttrIss, PubAttrIssInputPlugin};
use rand_core::{OsRng, RngCore};

type Plugins = (PluginPubAttrIss,);
type PacMan = pacman::core::BbsNIZK<PairingPublicParams, Plugins>;

const SECPARAM: u16 = 128;

const SECRET: &str = "[SECRET]";

fn main() {
    println!("=== BbsNIZK + PubAttrIss: Full PAC Flow ===\n");

    // 1. Setup
    println!("--- 1. Setup ---");
    println!("  Core system: BbsNIZK");
    println!("  Plugin: PubAttrIss (public attributes)");
    println!("  Security parameter: {} bits", SECPARAM);

    let pp = PacMan::setup(&SECPARAM).expect("setup failed");
    let n = pp.n();
    let m = pp.m();
    println!("  Public parameters: PairingPublicParams (BLS12-381), n={}, m={}", n, m);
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

    // 3. Gen_req (user creates credential request with public attributes)
    println!("--- 3. Gen_req (credential request) ---");
    // Public attributes: list of byte vectors (e.g. name, age, role)
    let attrs: Vec<Vec<u8>> = vec![
        b"Alice".to_vec(),
        b"42".to_vec(),
        b"ES".to_vec(),
    ];
    let state_u: <PacMan as CoreState<PairingPublicParams>>::StateUser = vec![vec![]];
    let in_plugins = vec![PubAttrIssInputPlugin::from(attrs.clone())];
    let priv_plugins: Vec<Vec<Vec<u8>>> = vec![vec![]];

    let (req, _out_u, st_req, _st_user) = PacMan::gen_req(
        &pk,
        vec![],
        in_plugins.clone(),
        priv_plugins,
        &state_u,
    )
    .expect("gen_req failed");

    let st_req_concrete: &GenReqStateRequest<PairingPublicParams, PacMan, Plugins> = &st_req;

    println!("  Input: public attributes (in_plugin):");
    for (i, a) in attrs.iter().enumerate() {
        println!("    attrs[{}] = \"{}\"", i, String::from_utf8_lossy(a));
    }
    println!("  Request:");
    println!("    com (G1):  {}", g1_hex(&req.0));
    println!("    NIZK pi:  (skipped)");
    println!("  StateRequest (intermediate):");
    println!("    com:  {}", g1_hex(&st_req_concrete.com));
    println!("    pk:   (same as issuer pk above)");
    println!("    cu:   {}", hex_truncated(&st_req_concrete.cu, 4, 4));
    println!("    o (Fr): {}", fr_hex(&st_req_concrete.o));
    println!("  data_plugins[0] (public attributes, committed):");
    for (i, a) in st_req_concrete.data_plugins[0].iter().enumerate() {
        println!("    [{}] \"{}\"", i, String::from_utf8_lossy(a));
    }
    println!("  Attributes, from plugin:");
    for (i, a) in st_req_concrete.attrs_plugins.iter().enumerate() {
        println!("    attrs_plugins[{}] = \"{}\"", i, String::from_utf8_lossy(a));
    }
    println!("  Output user (plugin): (none for PubAttrIss)");
    println!();

    // 4. Issue (issuer produces pre-credential)
    println!("--- 4. Issue ---");
    let state_i = ();
    let (precred, _out_i, _st_i) = PacMan::issue(&sk, &req, in_plugins.clone(), &state_i)
        .expect("issue failed");
    println!("  Input: request, in_plugins (attributes), issuer state");
    println!("  PreCredential:");
    println!("    presig (G1): {}", g1_hex(&precred.0.0));
    println!("    presig (Fr): {}", fr_hex(&precred.0.1));
    println!("    CI (Fr):     {}  {}", fr_hex(&precred.1), SECRET);
    println!("  Output issuer (plugin): (none for PubAttrIss)");
    println!();

    // 5. Gen_cred (user derives credential from pre-credential)
    println!("--- 5. Gen_cred ---");
    let (cred, _out_u2, st_user2) = PacMan::gen_cred(&precred, &st_req, &_st_user)
        .expect("gen_cred failed");
    println!("  Input: precred, state_req, state_user");
    println!("  Credential:");
    println!("    pk (issuer): G1={}, n={}, m={}, G2={}, G2·sk={}", g1_hex(&cred.0.0), cred.0.1, cred.0.2, g2_hex(&cred.0.3), g2_hex(&cred.0.4));
    println!("    c (cred id): {}", hex_truncated(&cred.1, 4, 4));
    println!("  Attributes (attrs_plugins, derived from stored data_plugins):");
    for (i, a) in cred.2.iter().enumerate() {
        println!("    [{}] \"{}\"", i, String::from_utf8_lossy(a));
    }
    println!("    mu (signature): G1={}, Fr={}", g1_hex(&cred.5.0), fr_hex(&cred.5.1));
    println!("  Output user (plugin): (none for PubAttrIss)");
    println!();

    // 6. Present (user presents credential to verifier)
    println!("--- 6. Present ---");
    let mut msg = [0u8; 32];
    OsRng.fill_bytes(&mut msg);
    let m = msg.to_vec();
    let priv_plugins_present: Vec<Vec<Vec<u8>>> = vec![vec![]];
    let creds_verify = vec![cred.clone()];
    let (pres, _out_u3, _st_user3) = PacMan::present(
        &m,
        creds_verify.clone(),
        in_plugins.clone(),
        priv_plugins_present,
        &st_user2,
    )
    .expect("present failed");
    println!(
        "  Input: message m (random bytes) = {}, credential, in_plugins (attributes), priv_plugins (empty), state_user",
        hex_truncated(&m, 4, 4)
    );
    println!("  Presentation: merged NIZK proof + aux_plugins (empty for PubAttrIss)");
    println!("  Output user (plugin): (none for PubAttrIss)");
    println!();

    // 7. Verify
    println!("--- 7. Verify ---");
    let state_v: <PacMan as CoreState<PairingPublicParams>>::StateVerifier = vec![()];
    let (out_v, _st_v) =
        PacMan::verify(&pres, &m, in_plugins, &state_v).expect("verify failed");
    println!("  Input: presentation, message, in_plugins (attributes), state_verifier (no credential)");
    let is_unit = matches!(out_v, ());
    assert!(
        is_unit,
        "expected verifier output `out_v` to be () for PubAttrIss"
    );
    if is_unit {
        println!("  Output verifier (plugin): (none for PubAttrIss; verifier learns nothing)");
    } else {
        println!("  Output verifier (plugin): {:?}", out_v);
    }
    println!("  Verifier state: updated");
    println!();

    println!("=== Flow completed successfully. ===");
}
