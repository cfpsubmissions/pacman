# pacman

An implementation of PAC, based on "Pluggable Anonymous Credentials".

```
      ██████████
   ███████████████
 ██████████████████
 ███████████
 ███████████        ██    ██    ██
 ███████████
 ██████████████████
   ███████████████
      ██████████
```

---

## What This Library Does

This library lets you build **pluggable anonymous credential** systems by combining a **core** implementation with one or more **plugins**. You get a small set of core backends (e.g. **BbsNIZK**, based on BBS+ and NIZKs) and plugins such as **CtxNym** (context-dependent pseudonyms), **PubAttrIss** (issuer-defined public attributes), and **SelDis** (selective disclosure over those attributes). You fix the core and plugin list for your use case and instantiate a single concrete PAC system—the core drives setup, issuance, presentation, and verification, calling plugins at each step.

### Instantiating a concrete variant

Fix the public-parameters type `PP`, the core (`BbsNIZK<PP, Plugins>`), and the plugin tuple `Plugins`. Single-plugin lists use a one-tuple; multi-plugin lineups use larger tuples (with `TwoInput`, `TwoPriv`, … for two plugins).

**BbsNIZK + CtxNym only**

```rust,ignore
use pacman::core::{Core, CoreState, PairingPublicParams};
use pacman::plugin::PluginCtxNym;

type Plugins = (PluginCtxNym,);
type NymBBS = pacman::core::BbsNIZK<PairingPublicParams, Plugins>;
```

**BbsNIZK + PubAttrIss + SelDis**

```rust,ignore
use pacman::core::{Core, CoreState, PairingPublicParams};
use pacman::plugin::{PluginPubAttrIss, PluginSelDis};

type Plugins = (PluginPubAttrIss, PluginSelDis);
type Pac = pacman::core::BbsNIZK<PairingPublicParams, Plugins>;
```

Then call `Pac::setup`, `Pac::keygen`, `Pac::gen_req`, `Pac::issue`, `Pac::gen_cred`, `Pac::present`, and `Pac::verify` with the types implied by `Plugins`.

### Basic commands

From the project root (Rust toolchain installed, e.g. `rustup default stable`):

- **Build the library**
  ```bash
  cargo build
  ```

- **Run the tests**
  ```bash
  cargo test
  ```
  Examples (plugin-oriented suites live in `src/core/core_bbs_nizk.rs`):
  ```bash
  cargo test tests_ctx_nym
  cargo test tests_pub_attr_iss
  cargo test tests_pub_attr_sel_dis
  cargo test tests_ctx_nym_pub_attr_iss_two
  ```

### Examples

Full flows (**setup → keygen → gen_req → issue → gen_cred → present → verify**) live under `examples/`:

```bash
cargo run --example BbsNIZKCtxNym
cargo run --example BbsNIZKPubAttrIss
cargo run --example BbsNIZKPubAttrIssSelDis
cargo run --example BbsNIZKCtxNymPubAttrIss
```

`BbsNIZKPubAttrIssSelDis` accepts CLI flags (see its module docs), e.g. `--show nationality`, `--show age`, `--show both`.

### Benchmarks

Criterion bench binary:

```bash
cargo bench --bench core_bbs_nizk
```

After a run, open the HTML report at **`target/criterion/report/index.html`**.

Optional tuning (see `benches/core_bbs_nizk.rs`):
- `PACMAN_BENCH_SAMPLES`
- `PACMAN_BENCH_CRED_N_ATTRS_MAX` (alias `PACMAN_BENCH_CRED_N_ATTRS`)
- `PACMAN_BENCH_FIXED_R` (default: `2`): for `present`/`verify`, run only the slice that discloses exactly this many attributes while varying `n`
- `PACMAN_BENCH_RUN_HEATMAPS=1`: additionally run the full `(n,r)` sweep (heatmaps). With the default slice-only mode, `scripts/produce-plots.sh` will skip generating `present_heatmap.png`/`verify_heatmap.png` because there’s only one distinct `r` value.

**Gnuplot PNG plots** (reads `target/criterion/`, writes under `bench_gnuplot/`; requires `python3` and `gnuplot` on `PATH`):

```bash
bash scripts/produce-plots.sh
```

For manual export / SVG examples, see **`doc/bench_gnuplot.md`**.

---

## Internals

### Tutorial: instantiating a PAC system

A PAC system combines a **Core** and one or more **Plugins**. The Core implements setup, keygen, request issuance, credential derivation, presentation, and verification; plugins customize inputs, attributes, predicates, and outputs.

### Overview: Core and plugin

- **Core**: Only **`BbsNIZK`** is implemented here—BBS+ signatures plus an aggregated NIZK (pairing-backed commitments).
- **Plugins**: **`PluginCtxNym`**, **`PluginPubAttrIss`**, **`PluginSelDis`**. Compose them as tuples `(P1,)`, `(P1, P2)`, …; two-plugin APIs use types such as `TwoInput`, `TwoPriv`, `TwoAux`, `TwoAttribute`, `TwoUserStateRow`.

Instantiate by fixing `PairingPublicParams` (BLS12-381) and `BbsNIZK<PairingPublicParams, Plugins>`.

### Choosing plugins

```rust,ignore
use pacman::plugin::{PluginCtxNym, PluginPubAttrIss, PluginSelDis};
```

Use **`(PluginPubAttrIss, PluginSelDis)`** when issuance commits public attributes and presentation chooses which ones to reveal.

### Running the full flow

Standard pipeline: **setup → keygen → gen_req → issue → gen_cred → present → verify**.

For **`BbsNIZK`**, the presentation message type is **`Vec<u8>`** (binds into the unified Fiat–Shamir transcript, including BBS+ presentation headers).

#### Setup and keygen

```rust,ignore
use rand_core::OsRng;

let pp = NIZK::setup(&128u16).expect("setup failed");
let (pk, sk) = NIZK::keygen(&mut OsRng, &pp).expect("keygen failed");
```

#### Gen_req

Plugin-specific inputs use `in_plugins` / `priv_plugins`; user state is `state_u` (one entry per plugin).

**CtxNym**: supply context bytes per plugin row; user state holds persisted secrets as designed by the plugin.

**PubAttrIss**: supply attribute payloads as committed blind messages.

**Two plugins**: vectors align with the plugin tuple (e.g. `TwoInput::_0(...)`, `TwoInput::_1(...)`).

#### Issue and gen_cred

`issue` consumes the request and issuer-side inputs; `gen_cred` completes the credential using request-time state (`GenReqStateRequest`).

#### Present and verify

`present` takes a presentation message **`m: &Vec<u8>`**, credentials, `in_plugins`, `priv_plugins`, and user state. `verify` takes the presentation, **`m`**, verifier-facing inputs, and verifier state—no credential vector.

### Plugin roles (what each plugin “means” in the API)

Core APIs take **vectors** `in_plugins`, `priv_plugins`, and user state with **one entry per plugin**, in tuple order (`Plugins.0`, `Plugins.1`, …). Mixing plugins stacks their behaviors (e.g. CtxNym adds pseudonym machinery **and** PubAttrIss still commits attributes).

| Plugin | Typical **issuer/user** inputs (`InputPlugin` / `PrivPlugin`) | Role |
|--------|------------------------------------------------------------------|------|
| **CtxNym** | Context string (`Vec<u8>`) plus plugin private/state types | Context-bound pseudonym and related issuance/presentation predicates (see plugin docs). |
| **PubAttrIss** | Attribute payloads (`PubAttrIssInputPlugin`, e.g. raw attribute bytes or indexed wiring) | Which messages go into the BBS+ blind committed-message segment as credentials attributes. |
| **SelDis** | `Vec<(credential_index, attribute_index)>` | Which committed attributes are **revealed** at presentation (pairs refer into the credential vector / attribute ordering). Ignored where the plugin does not apply (e.g. `gen_req` is a no-op for SelDis). |

Concrete multi-plugin flows: **`examples/BbsNIZKPubAttrIssSelDis.rs`** (PubAttrIss + SelDis), **`examples/BbsNIZKCtxNymPubAttrIss.rs`** (CtxNym + PubAttrIss).

### Examples in this crate

| Example | Plugins |
|---------|---------|
| `BbsNIZKCtxNym` | `CtxNym` |
| `BbsNIZKPubAttrIss` | `PubAttrIss` |
| `BbsNIZKPubAttrIssSelDis` | `PubAttrIss` + `SelDis` |
| `BbsNIZKCtxNymPubAttrIss` | `CtxNym` + `PubAttrIss` |

Copy an example and swap `Plugins` / `Two*` wiring to prototype another lineup.
