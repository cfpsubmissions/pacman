//! Example: full PAC flow (setup → keygen → gen_req → issue → gen_cred → present → verify)
//! for BbsNIZK instantiated with the PubAttrIss (public attributes) + SelDis (selective disclosure) plugins.
//!
//! Run with:
//! - `cargo run --example BbsNIZKPubAttrIssSelDis -- --show nationality`
//! - `cargo run --example BbsNIZKPubAttrIssSelDis -- --show age`
//! - `cargo run --example BbsNIZKPubAttrIssSelDis -- --show both`
//! - (default) `cargo run --example BbsNIZKPubAttrIssSelDis`
//!
//! Issuance requests 2 attributes: (nationality, age). Presentation discloses the selected subset.

use pacman::core::{Core, CoreState, GenReqStateRequest, PairingPublicParams};
use pacman::display::{fr_hex, g1_hex, g2_hex, hex_truncated};
use pacman::core::nizk::MergedAndProof;
use pacman::plugin::{
    PluginPubAttrIss, PluginSelDis, PubAttrIssInputPlugin, TwoAttribute, TwoInput, TwoPriv,
    TwoUserStateRow,
};
use rand_core::{OsRng, RngCore};

type Plugins = (PluginPubAttrIss, PluginSelDis);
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

#[derive(Clone, Copy, Debug)]
enum Show {
    Nationality,
    Age,
    Both,
}

fn parse_show_from_args() -> Result<Show, String> {
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if a == "--show" {
            let v = args
                .next()
                .ok_or_else(|| "missing value for --show (nationality|age|both)".to_string())?;
            return match v.as_str() {
                "nationality" => Ok(Show::Nationality),
                "age" => Ok(Show::Age),
                "both" => Ok(Show::Both),
                _ => Err(format!("invalid --show value: {v} (expected nationality|age|both)")),
            };
        }
        if a == "-h" || a == "--help" {
            return Err("help".to_string());
        }
    }
    Ok(Show::Both)
}

fn print_usage_and_exit() -> ! {
    eprintln!("Usage: cargo run --example BbsNIZKPubAttrIssSelDis -- [--show nationality|age|both]");
    std::process::exit(2)
}

fn main() {
    let show = match parse_show_from_args() {
        Ok(s) => s,
        Err(e) if e == "help" => print_usage_and_exit(),
        Err(e) => {
            eprintln!("Error: {e}");
            print_usage_and_exit()
        }
    };

    println!("=== BbsNIZK + (PubAttrIss, SelDis): Full PAC Flow ===\n");
    println!("  Presentation disclosure: {show:?}\n");

    // 1. Setup
    println!("--- 1. Setup ---");
    println!("  Core system: BbsNIZK");
    println!("  Plugins: PubAttrIss (public attributes) + SelDis (selective disclosure)");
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
    // Issuance-time public attributes (in-plugin 0) for this request row:
    //   attrs[0] = nationality
    //   attrs[1] = age
    let nationality = b"ES".to_vec();
    let age = b"42".to_vec();
    let attrs: Vec<Vec<u8>> = vec![nationality.clone(), age.clone()];

    let sel_dis_pairs: Vec<(usize, usize)> = match show {
        Show::Nationality => vec![(0, 0)],
        Show::Age => vec![(0, 1)],
        Show::Both => vec![(0, 0), (0, 1)],
    };

    let in_plugins = vec![
        TwoInput::_0(PubAttrIssInputPlugin::from(attrs.clone())),
        TwoInput::_1(sel_dis_pairs.clone()),
    ];
    let priv_plugins = vec![TwoPriv::_0(attrs.clone()), TwoPriv::_1(())];

    let state_u: <PacMan as CoreState<PairingPublicParams>>::StateUser = vec![
        TwoUserStateRow::Plugin0(vec![]),
        TwoUserStateRow::Plugin1(()),
    ];

    let (req, _out_u, st_req, st_user) = PacMan::gen_req(&pk, vec![], in_plugins.clone(), priv_plugins.clone(), &state_u)
        .expect("gen_req failed");

    let st_req_concrete: &GenReqStateRequest<PairingPublicParams, PacMan, Plugins> = &st_req;

    println!("  Input: issuance attributes (PubAttrIss):");
    println!("    attrs[0] nationality = \"{}\"", String::from_utf8_lossy(&attrs[0]));
    println!("    attrs[1] age         = \"{}\"", String::from_utf8_lossy(&attrs[1]));
    println!("  Input: disclosure selection (SelDis) for presentation/verification:");
    for (k, (ci, ai)) in sel_dis_pairs.iter().enumerate() {
        println!("    pairs[{k}] = (cred_idx={ci}, attr_idx={ai})");
    }
    println!("  Request:");
    println!("    com (G1):  {}", g1_hex(&req.0));
    print_merged_and_proof("NIZK pi (issuance merged AND)", &req.1);
    println!("  StateRequest (intermediate):");
    println!("    com:  {}", g1_hex(&st_req_concrete.com));
    println!("    pk:   (same as issuer pk above)");
    println!("    cu:   {}", hex_truncated(&st_req_concrete.cu, 4, 4));
    println!("    o (Fr): {}", fr_hex(&st_req_concrete.o));
    println!();

    // 4. Issue (issuer produces pre-credential)
    println!("--- 4. Issue ---");
    let state_i = ();
    let (precred, _out_i, _st_i) = PacMan::issue(&sk, &req, in_plugins.clone(), &state_i).expect("issue failed");
    println!("  Input: request, in_plugins (attrs + disclosure selection), issuer state");
    println!("  PreCredential:");
    println!("    presig (G1): {}", g1_hex(&precred.0.0));
    println!("    presig (Fr): {}", fr_hex(&precred.0.1));
    println!("    CI (Fr):     {}  {}", fr_hex(&precred.1), SECRET);
    println!();

    // 5. Gen_cred (user derives credential from pre-credential)
    println!("--- 5. Gen_cred ---");
    let (cred, _out_u2, st_user2) = PacMan::gen_cred(&precred, &st_req, &st_user).expect("gen_cred failed");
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
            TwoAttribute::_0(bytes) => {
                println!("    [{}] \"{}\"", i, String::from_utf8_lossy(bytes));
            }
            TwoAttribute::_1(()) => {}
        }
    }
    println!("    mu (signature): G1={}, Fr={}", g1_hex(&cred.5 .0), fr_hex(&cred.5 .1));
    println!();

    // 6. Present (user presents credential to verifier)
    println!("--- 6. Present ---");
    let mut msg = [0u8; 32];
    OsRng.fill_bytes(&mut msg);
    let m = msg.to_vec();
    let creds_present = vec![cred.clone()];
    let (pres, _out_u3, _st_user3) =
        PacMan::present(&m, creds_present, in_plugins.clone(), priv_plugins, &st_user2).expect("present failed");
    println!(
        "  Input: message m (random bytes) = {}, credential, in_plugins (attrs + disclosure selection), priv_plugins, state_user",
        hex_truncated(&m, 4, 4)
    );
    println!("  Presentation: merged NIZK proof + aux_plugins (SelDis carries disclosed bytes)");
    print_merged_and_proof("NIZK pi (presentation merged AND)", &pres.0.merged);
    println!();

    // 7. Verify
    println!("--- 7. Verify ---");
    let state_v: <PacMan as CoreState<PairingPublicParams>>::StateVerifier = vec![
        TwoUserStateRow::Plugin0(()),
        TwoUserStateRow::Plugin1(()),
    ];
    let (out_v, _st_v) = PacMan::verify(&pres, &m, in_plugins, &state_v).expect("verify failed");
    println!("  Input: presentation, message, in_plugins (disclosure selection), state_verifier (no credential)");
    println!("  Verifier learned (from selective-disclosure output):");
    let (_out_pub_attr, out_sel_dis) = out_v;
    if out_sel_dis.disclosed.is_empty() {
        println!("    (nothing disclosed)");
    } else {
        for (i, bytes) in out_sel_dis.disclosed.iter().enumerate() {
            println!("    disclosed[{}] = \"{}\"", i, String::from_utf8_lossy(bytes));
        }
    }
    println!("  Verified OK.");
    println!();

    println!("=== Flow completed successfully. ===");
}

