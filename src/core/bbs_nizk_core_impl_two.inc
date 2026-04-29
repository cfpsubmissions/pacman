// Two-plugin `Core` impl for `BbsNIZK<PP, (P1, P2)>`.
//
// Included from `core_bbs_nizk.rs` via `include!("bbs_nizk_core_impl_two.inc");`.

impl<PP: PublicParams, P1, P2> Core<PP, (P1, P2)> for BbsNIZK<PP, (P1, P2)>
where
    (P1, P2): PluginList<BbsNIZK<PP, (P1, P2)>, PP>
        + TwoPluginCoerce<BbsNIZK<PP, (P1, P2)>, PP, P1, P2>,
    P1: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2), CheckPredicate = ParametricPredicate>
        + BbsNizkIssuanceHooks<PP, (P1, P2)>
        + 'static,
    P2: Plugin<BbsNIZK<PP, (P1, P2)>, PP, (P1, P2), CheckPredicate = ParametricPredicate>
        + BbsNizkIssuanceHooks<PP, (P1, P2)>
        + 'static,
    P1::Attribute: 'static,
{
    type SecParam = u16;
    type Request = (
        SigCCommitment,
        MergedAndProof,
        Vec<<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::AuxPlugin>,
    );
    type PreCredential = (SigCSignature, SigCRandomness);
    type Credential = (
        <Self as CoreBase<PP>>::PublicKey,
        [u8; 32],
        Vec<<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::Attribute>,
        [u8; 32],
        Vec<<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::PrivPlugin>,
        SigCSignature,
    );
    type Presentation = (
        RpresPresentationProof,
        Vec<<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::AuxPlugin>,
    );
    type StateUser = <Self as CoreState<PP>>::StateUser;
    type StateUserEntry = <Self as CoreState<PP>>::StateUserEntry;
    type StateRequest = GenReqStateRequest<PP, BbsNIZK<PP, (P1, P2)>, (P1, P2)>;
    type StateIssuer = <Self as CoreState<PP>>::StateIssuer;
    type StateVerifierEntry = <Self as CoreState<PP>>::StateVerifierEntry;
    type StateVerifier = <Self as CoreState<PP>>::StateVerifier;

    fn setup(secparam: &Self::SecParam) -> Result<PP, &'static str> {
        if *secparam < 128 || *secparam > 256 {
            return Err("Invalid security parameter");
        }
        const DEFAULT_N: usize = 10;
        const DEFAULT_M: usize = 10;

        let n_plain: usize = std::env::var("PACMAN_BBS_N_PLAIN")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(DEFAULT_N);
        let m_committed: usize = std::env::var("PACMAN_BBS_M_COMMITTED")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(DEFAULT_M);
        if n_plain == 0 {
            return Err("Invalid public parameter: n (plain message capacity) must be > 0");
        }
        if m_committed == 0 {
            return Err("Invalid public parameter: m (committed message capacity) must be > 0");
        }

        let pp = PairingPublicParams::new(n_plain, m_committed);
        unsafe { Ok(std::mem::transmute_copy(&pp)) }
    }

    fn keygen<R: RngCore + CryptoRng>(
        rng: &mut R,
        pp: &PP,
    ) -> Result<(Self::PublicKey, Self::SecretKey), &'static str> {
        let pp_pairing: &PairingPublicParams = unsafe { std::mem::transmute(pp) };
        BBSPlus::keygen(rng, pp_pairing)
    }

    fn gen_req(
        pk: &<Self as CoreBase<PP>>::PublicKey,
        creds: Vec<Self::Credential>,
        in_plugins: Vec<<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::InputPlugin>,
        priv_plugins: Vec<<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::PrivPlugin>,
        state_u: &<Self as CoreState<PP>>::StateUser,
    ) -> Result<
        (
            Self::Request,
            <(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::OutputUserPlugin,
            Self::StateRequest,
            <Self as CoreState<PP>>::StateUser,
        ),
        &'static str,
    > {
        if in_plugins.len() != priv_plugins.len() {
            return Err("gen_req(two): in_plugins and priv_plugins must have same length");
        }
        if state_u.len() != in_plugins.len() {
            return Err("gen_req(two): state_u length must match in_plugins length");
        }

        let n = in_plugins.len();
        let (_, h_generators) = BBSPlus::compute_generators(pk.1, pk.2);

        let mut cu = [0u8; 32];
        OsRng.fill_bytes(&mut cu);
        let mut o_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut o_bytes);
        let o = hash_to_fr(&o_bytes);

        let mut committed_messages: Vec<SigCMessage> = vec![cu.to_vec()];
        let mut final_issuance_predicate =
            ParametricPredicate::configure(ParametricConjunction::default());

        let mut data_plugins: Vec<< (P1, P2) as PluginList<BbsNIZK<PP,(P1,P2)>,PP>>::PrivPlugin> = Vec::with_capacity(n);
        let mut witness_plugins: Vec<< (P1, P2) as PluginList<BbsNIZK<PP,(P1,P2)>,PP>>::WitnessPlugin> = Vec::with_capacity(n);
        let mut aux_plugins: Vec<< (P1, P2) as PluginList<BbsNIZK<PP,(P1,P2)>,PP>>::AuxPlugin> = Vec::with_capacity(n);
        let mut state_req_plugins: Vec<< (P1, P2) as PluginList<BbsNIZK<PP,(P1,P2)>,PP>>::StateReqPlugin> = Vec::with_capacity(n);
        let mut attrs_plugins: Vec<< (P1, P2) as PluginList<BbsNIZK<PP,(P1,P2)>,PP>>::Attribute> = Vec::new();

        let mut out_u0: Option<P1::OutputUserPlugin> = None;
        let mut out_u1: Option<P2::OutputUserPlugin> = None;
        let mut new_state_u: Vec<<Self as CoreState<PP>>::StateUserEntry> = Vec::with_capacity(n);

        // Credential views for each plugin, projected by index.
        let creds_view_p1_raw: Vec<(_, _, _, _, ())> = creds
            .iter()
            .map(|c| {
                let priv_pl = c.4.get(0).ok_or("cred: missing plugin0 priv row")?;
                let priv_p = match unsafe { as_two_priv_ref::<PP, P1, P2>(priv_pl) } {
                    TwoPriv::_0(p) => p.clone(),
                    _ => return Err("cred: plugin0 priv tag mismatch"),
                };
                let attr_p = c
                    .2
                    .iter()
                    .find_map(|a| match unsafe { as_two_attr_ref::<PP, P1, P2>(a) } {
                        TwoAttribute::_0(x) => Some(x.clone()),
                        _ => None,
                    })
                    .ok_or("cred: missing plugin0 attrs")?;
                Ok((c.0.clone(), c.1, priv_p, attr_p, ()))
            })
            .collect::<Result<Vec<_>, &'static str>>()?;
        let creds_view_p1: Vec<P1::CredentialView> = unsafe { std::mem::transmute(creds_view_p1_raw) };

        let creds_view_p2 = two_plugin_cred_views_for_p2::<PP, P1, P2>(&creds)?;

        for i in 0..n {
            let in_row = unsafe { as_two_input_ref::<PP, P1, P2>(&in_plugins[i]) };
            let priv_row = unsafe { as_two_priv_ref::<PP, P1, P2>(&priv_plugins[i]) };
            match (in_row, priv_row) {
                (TwoInput::_0(in_p), TwoPriv::_0(priv_p)) => {
                    let (data_p, mut aux_p, wit_p, out_u_p, st_req_p, st_u_p) = P1::gen_req(
                        creds_view_p1.clone(),
                        pk,
                        vec![],
                        in_p,
                        priv_p,
                        &state_u[i],
                    )?;
                    <P1 as BbsNizkIssuanceHooks<PP, (P1, P2)>>::bind_aux_to_bbs_h_generators(
                        in_p,
                        &mut aux_p,
                        &h_generators,
                    )?;
                    let check_p = P1::derive_req_check(in_p, &aux_p)?;
                    let extra =
                        <P1 as BbsNizkIssuanceHooks<PP, (P1, P2)>>::issuance_extra_parametric_predicates(
                            in_p, &aux_p,
                        )?;
                    let mut row_pred = check_p;
                    row_pred.append_conjuncts_from(extra);
                    final_issuance_predicate.append_conjuncts_from(row_pred);

                    committed_messages.extend(<P1 as BbsNizkIssuanceHooks<PP, (P1, P2)>>::bbs_blind_committed_messages_from_priv(&data_p)?);

                    for a in P1::derive_attributes(&data_p)?.into_iter() {
                        attrs_plugins.push(unsafe { copy_two_attr_into_plugin_list::<PP, P1, P2>(TwoAttribute::_0(a)) });
                    }

                    data_plugins.push(unsafe { copy_two_priv_into_plugin_list::<PP, P1, P2>(TwoPriv::_0(data_p)) });
                    aux_plugins.push(unsafe { copy_two_aux_into_plugin_list::<PP, P1, P2>(TwoAux::_0(aux_p)) });
                    witness_plugins.push(unsafe { copy_two_witness_into_plugin_list::<PP, P1, P2>(TwoWitness::_0(wit_p)) });
                    state_req_plugins.push(unsafe { copy_two_state_req_into_plugin_list::<PP, P1, P2>(TwoStateReq::_0(st_req_p)) });
                    out_u0 = out_u_p.into_iter().next();
                    new_state_u.push(st_u_p);
                }
                (TwoInput::_1(in_p), TwoPriv::_1(priv_p)) => {
                    let (data_p, mut aux_p, wit_p, out_u_p, st_req_p, st_u_p) = P2::gen_req(
                        creds_view_p2.clone(),
                        pk,
                        vec![],
                        in_p,
                        priv_p,
                        &state_u[i],
                    )?;
                    <P2 as BbsNizkIssuanceHooks<PP, (P1, P2)>>::bind_aux_to_bbs_h_generators(
                        in_p,
                        &mut aux_p,
                        &h_generators,
                    )?;
                    let check_p = P2::derive_req_check(in_p, &aux_p)?;
                    let extra =
                        <P2 as BbsNizkIssuanceHooks<PP, (P1, P2)>>::issuance_extra_parametric_predicates(
                            in_p, &aux_p,
                        )?;
                    let mut row_pred = check_p;
                    row_pred.append_conjuncts_from(extra);
                    final_issuance_predicate.append_conjuncts_from(row_pred);

                    committed_messages.extend(<P2 as BbsNizkIssuanceHooks<PP, (P1, P2)>>::bbs_blind_committed_messages_from_priv(&data_p)?);

                    let attrs = P2::derive_attributes(&data_p)?;
                    if attrs.is_empty() && std::mem::size_of::<P2::Attribute>() == 0 {
                        let z: P2::Attribute = unsafe { std::mem::zeroed() };
                        attrs_plugins.push(unsafe { copy_two_attr_into_plugin_list::<PP, P1, P2>(TwoAttribute::_1(z)) });
                    } else {
                        for a in attrs.into_iter() {
                            attrs_plugins.push(unsafe { copy_two_attr_into_plugin_list::<PP, P1, P2>(TwoAttribute::_1(a)) });
                        }
                    }

                    data_plugins.push(unsafe { copy_two_priv_into_plugin_list::<PP, P1, P2>(TwoPriv::_1(data_p)) });
                    aux_plugins.push(unsafe { copy_two_aux_into_plugin_list::<PP, P1, P2>(TwoAux::_1(aux_p)) });
                    witness_plugins.push(unsafe { copy_two_witness_into_plugin_list::<PP, P1, P2>(TwoWitness::_1(wit_p)) });
                    state_req_plugins.push(unsafe { copy_two_state_req_into_plugin_list::<PP, P1, P2>(TwoStateReq::_1(st_req_p)) });
                    out_u1 = out_u_p.into_iter().next();
                    new_state_u.push(st_u_p);
                }
                _ => return Err("gen_req(two): in/priv row mismatch"),
            }
        }

        let k = committed_messages.len();
        if k > pk.2 {
            return Err("gen_req(two): committed message count exceeds m");
        }
        let needed_generators = k + 1;
        if h_generators.len() < needed_generators {
            return Err("gen_req(two): not enough generators for committed messages");
        }
        let h_generators_slice = &h_generators[..needed_generators];
        let com =
            commit_with_generators_scalar0(h_generators_slice, &committed_messages, &o).map_err(|_| "commit failed")?;

        let commitment_opening_pred = materialized_bbs_commitment_opening_subpredicate(
            h_generators_slice,
            &com,
            &committed_messages,
            &o,
        )?;
        final_issuance_predicate.append_conjuncts_from(commitment_opening_pred);

        let mut blind_msg_wit = 2usize;
        let mut bbs_blind_message_witness_start = Vec::with_capacity(n);
        for i in 0..n {
            bbs_blind_message_witness_start.push(blind_msg_wit);
            let in_row = unsafe { as_two_input_ref::<PP, P1, P2>(&in_plugins[i]) };
            blind_msg_wit += match in_row {
                TwoInput::_0(in_p) => P1::bbs_committed_message_slots_for_issue_row(in_p)?,
                TwoInput::_1(in_p) => P2::bbs_committed_message_slots_for_issue_row(in_p)?,
            };
        }
        let aux_hook_opaque_rows: Vec<Vec<u8>> = aux_plugins
            .iter()
            .map(|aux_pl| {
                let aux_row = unsafe { as_two_aux_ref::<PP, P1, P2>(aux_pl) };
                match aux_row {
                    TwoAux::_0(a) => P1::encode_aux_for_presentation_hook(a),
                    TwoAux::_1(a) => P2::encode_aux_for_presentation_hook(a),
                }
            })
            .collect();
        let issuance_public_inputs = IssuanceNizkPublicInputs {
            aux_hook_opaque_rows,
            bbs_blind_message_witness_start,
        };

        let (mut merged_pred, mut merged_wit) =
            compile_parametric_predicate_to_merged_issuance_nizk(&final_issuance_predicate)?;
        <P1 as BbsNizkIssuanceHooks<PP, (P1, P2)>>::issuance_nizk_merge_extras(
            &mut merged_pred,
            &mut merged_wit,
            &issuance_public_inputs,
            witness_plugins.as_slice(),
        )?;
        <P2 as BbsNizkIssuanceHooks<PP, (P1, P2)>>::issuance_nizk_merge_extras(
            &mut merged_pred,
            &mut merged_wit,
            &issuance_public_inputs,
            witness_plugins.as_slice(),
        )?;
        let (nizk_pk, _nizk_vk) = Riss::setup(&MergedAndNizkParams).map_err(|_| "NIZK setup failed")?;
        let pi = Riss::prove(&nizk_pk, &merged_pred, &merged_wit).map_err(|_| "NIZK prove failed")?;

        let req = (com.clone(), pi, aux_plugins);
        let st_req = GenReqStateRequest::<PP, BbsNIZK<PP, (P1, P2)>, (P1, P2)> {
            com,
            pk: pk.clone(),
            cu,
            data_plugins,
            o,
            witness_plugins,
            attrs_plugins,
            st_req_plugins: state_req_plugins,
        };

        let out_u = <(P1, P2) as TwoPluginCoerce<BbsNIZK<PP, (P1, P2)>, PP, P1, P2>>::coerce_output_user_pair(
            out_u0.ok_or("gen_req(two): missing plugin0 output")?,
            out_u1.ok_or("gen_req(two): missing plugin1 output")?,
        );
        Ok((req, out_u, st_req, new_state_u))
    }

    fn issue(
        sk: &<Self as CoreBase<PP>>::SecretKey,
        req: &Self::Request,
        in_plugins: Vec<<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::InputPlugin>,
        state_i: &<Self as CoreState<PP>>::StateIssuer,
    ) -> Result<
        (
            Self::PreCredential,
            <(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::OutputIssuerPlugin,
            <Self as CoreState<PP>>::StateIssuer,
        ),
        &'static str,
    > {
        if in_plugins.len() != req.2.len() {
            return Err("issue(two): in_plugins and aux_plugins must have same length");
        }

        let pred_issue = merged_issuance_nizk_predicate_for_issue_two::<PP, P1, P2>(
            &sk.1,
            &req.0,
            in_plugins.as_slice(),
            req.2.as_slice(),
        )?;
        let (_, nizk_vk) = Riss::setup(&MergedAndNizkParams).map_err(|_| "NIZK setup failed")?;
        if !Riss::verify(&nizk_vk, &pred_issue, &req.1).map_err(|_| "NIZK verify failed")? {
            return Err("issuance NIZK verify failed");
        }
        let pi_bytes = req.1.to_bytes();

        let mut out_i0: Option<P1::OutputIssuerPlugin> = None;
        let mut out_i1: Option<P2::OutputIssuerPlugin> = None;
        for i in 0..in_plugins.len() {
            let in_row = unsafe { as_two_input_ref::<PP, P1, P2>(&in_plugins[i]) };
            let aux_row = unsafe { as_two_aux_ref::<PP, P1, P2>(&req.2[i]) };
            let states_i = vec![state_i.clone()];
            match (in_row, aux_row) {
                (TwoInput::_0(in_p), TwoAux::_0(aux_p)) => {
                    let (o, _s) = P1::issue(in_p, aux_p, states_i)?;
                    out_i0 = o.into_iter().next();
                }
                (TwoInput::_1(in_p), TwoAux::_1(aux_p)) => {
                    let (o, _s) = P2::issue(in_p, aux_p, states_i)?;
                    out_i1 = o.into_iter().next();
                }
                _ => return Err("issue(two): in/aux row mismatch"),
            }
        }

        let mut ci_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut ci_bytes);
        let ci = hash_to_fr(&ci_bytes);

        let pk = &sk.1;
        let n_plain = pk.1;
        let m = pk.2;
        let zero = fr_from_u64(0);
        let mut offset: Vec<SigCRandomness> = Vec::with_capacity(m);
        if m > 0 {
            offset.push(ci);
            offset.extend(std::iter::repeat(zero).take(m - 1));
        }
        let plain_messages: Vec<SigCMessage> = (0..n_plain).map(|_| vec![]).collect();
        let presig = BBSPlus::hidden_sign(sk, &req.0, &plain_messages, &offset, &pi_bytes)?;

        let out_i = <(P1, P2) as TwoPluginCoerce<BbsNIZK<PP, (P1, P2)>, PP, P1, P2>>::coerce_output_issuer_pair(
            out_i0.ok_or("issue(two): missing plugin0 output")?,
            out_i1.ok_or("issue(two): missing plugin1 output")?,
        );
        Ok(((presig, ci), out_i, ()))
    }

    fn gen_cred(
        pre_cred: &Self::PreCredential,
        state_req: &Self::StateRequest,
        state_u: &<Self as CoreState<PP>>::StateUser,
    ) -> Result<
        (
            Self::Credential,
            <(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::OutputUserPlugin,
            <Self as CoreState<PP>>::StateUser,
        ),
        &'static str,
    > {
        let (presig, ci) = pre_cred;
        let com = &state_req.com;
        let pk = &state_req.pk;
        let cu = state_req.cu;
        let o = &state_req.o;

        let cu_fr = bytes_to_blst_fr(&cu).map_err(|_| "gen_cred(two): CU must be 32 bytes")?;
        let c_fr = fr_add(&cu_fr, ci);
        let c = blst_fr_to_bytes(&c_fr);

        let m = pk.2;
        let zero = fr_from_u64(0);
        let mut offset: Vec<SigCRandomness> = Vec::with_capacity(m);
        if m > 0 {
            offset.push(*ci);
            offset.extend(std::iter::repeat(zero).take(m - 1));
        }

        let committed_messages_blind =
            bbs_committed_segment_from_priv_two_plugins::<PP, P1, P2>(cu.to_vec(), &state_req.data_plugins)?;
        let n_plain = pk.1;
        let plain_messages_clear: Vec<SigCMessage> = (0..n_plain).map(|_| vec![]).collect();
        let (_full, mu) = BBSPlus::hidden_recv(
            pk,
            com,
            o,
            &committed_messages_blind,
            &plain_messages_clear,
            presig,
            &offset,
        )?;

        let o_bytes: [u8; 32] = blst_fr_to_bytes(o);
        let cred = (
            pk.clone(),
            c,
            state_req.attrs_plugins.clone(),
            o_bytes,
            state_req.data_plugins.clone(),
            mu,
        );

        let mut out_u0: Option<P1::OutputUserPlugin> = None;
        let mut out_u1: Option<P2::OutputUserPlugin> = None;
        let mut new_state_u = Vec::with_capacity(state_req.st_req_plugins.len());
        let cred_id = (<P1::CredentialId as Default>::default(), <P2::CredentialId as Default>::default());

        for i in 0..state_req.st_req_plugins.len() {
            let sr = unsafe { as_two_state_req_ref::<PP, P1, P2>(&state_req.st_req_plugins[i]) };
            match sr {
                TwoStateReq::_0(sr0) => {
                    let (o_u, st_u) = P1::gen_cred(&cred_id.0, sr0, &state_u[i])?;
                    out_u0 = Some(o_u);
                    new_state_u.push(st_u);
                }
                TwoStateReq::_1(sr1) => {
                    let (o_u, st_u) = P2::gen_cred(&cred_id.1, sr1, &state_u[i])?;
                    out_u1 = Some(o_u);
                    new_state_u.push(st_u);
                }
            }
        }

        let out_u = <(P1, P2) as TwoPluginCoerce<BbsNIZK<PP, (P1, P2)>, PP, P1, P2>>::coerce_output_user_pair(
            out_u0.ok_or("gen_cred(two): missing plugin0 output")?,
            out_u1.ok_or("gen_cred(two): missing plugin1 output")?,
        );
        Ok((cred, out_u, new_state_u))
    }

    fn present(
        m: &<Self as CoreBase<PP>>::Message,
        creds: Vec<Self::Credential>,
        in_plugins: Vec<<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::InputPlugin>,
        priv_plugins: Vec<<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::PrivPlugin>,
        state_u: &<Self as CoreState<PP>>::StateUser,
    ) -> Result<
        (
            Self::Presentation,
            <(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::OutputUserPlugin,
            <Self as CoreState<PP>>::StateUser,
        ),
        &'static str,
    > {
        if in_plugins.len() != priv_plugins.len() || in_plugins.len() != state_u.len() {
            return Err("present(two): length mismatch");
        }
        let n = in_plugins.len();

        let creds_view_p1_raw: Vec<(_, _, _, _, ())> = creds
            .iter()
            .map(|c| {
                let priv_pl = c.4.get(0).ok_or("cred: missing plugin0 priv row")?;
                let priv_p = match unsafe { as_two_priv_ref::<PP, P1, P2>(priv_pl) } {
                    TwoPriv::_0(p) => p.clone(),
                    _ => return Err("cred: plugin0 priv tag mismatch"),
                };
                let attr_p = c
                    .2
                    .iter()
                    .find_map(|a| match unsafe { as_two_attr_ref::<PP, P1, P2>(a) } {
                        TwoAttribute::_0(x) => Some(x.clone()),
                        _ => None,
                    })
                    .ok_or("cred: missing plugin0 attrs")?;
                Ok((c.0.clone(), c.1, priv_p, attr_p, ()))
            })
            .collect::<Result<Vec<_>, &'static str>>()?;
        let creds_view_p1: Vec<P1::CredentialView> = unsafe { std::mem::transmute(creds_view_p1_raw) };

        let creds_view_p2 = two_plugin_cred_views_for_p2::<PP, P1, P2>(&creds)?;

        let mut aux_plugins: Vec<< (P1, P2) as PluginList<BbsNIZK<PP,(P1,P2)>,PP>>::AuxPlugin> = Vec::with_capacity(n);
        let mut witness_plugins: Vec<< (P1, P2) as PluginList<BbsNIZK<PP,(P1,P2)>,PP>>::WitnessPlugin> = Vec::with_capacity(n);
        let mut out_u0: Option<P1::OutputUserPlugin> = None;
        let mut out_u1: Option<P2::OutputUserPlugin> = None;
        let mut new_state_u = Vec::with_capacity(n);
        let mut check_plugins: Vec<ParametricPredicate> = Vec::with_capacity(n);

        for i in 0..n {
            let in_row = unsafe { as_two_input_ref::<PP, P1, P2>(&in_plugins[i]) };
            let priv_row = unsafe { as_two_priv_ref::<PP, P1, P2>(&priv_plugins[i]) };
            match (in_row, priv_row) {
                (TwoInput::_0(in_p), TwoPriv::_0(priv_p)) => {
                    let (aux_p, wit_p, out_u, st_u) =
                        P1::present(m, creds_view_p1.clone(), in_p, priv_p, &state_u[i])?;
                    aux_plugins.push(unsafe { copy_two_aux_into_plugin_list::<PP,P1,P2>(TwoAux::_0(aux_p)) });
                    witness_plugins.push(unsafe { copy_two_witness_into_plugin_list::<PP,P1,P2>(TwoWitness::_0(wit_p)) });
                    let aux_for_check = match unsafe { as_two_aux_ref::<PP,P1,P2>(&aux_plugins[i]) } {
                        TwoAux::_0(a) => a,
                        _ => return Err("present(two): aux kind mismatch"),
                    };
                    check_plugins.push(P1::derive_presentation_check(in_p, aux_for_check)?);
                    out_u0 = Some(out_u);
                    new_state_u.push(st_u);
                }
                (TwoInput::_1(in_p), TwoPriv::_1(priv_p)) => {
                    let (aux_p, wit_p, out_u, st_u) =
                        P2::present(m, creds_view_p2.clone(), in_p, priv_p, &state_u[i])?;

                    aux_plugins.push(unsafe { copy_two_aux_into_plugin_list::<PP,P1,P2>(TwoAux::_1(aux_p)) });
                    witness_plugins.push(unsafe { copy_two_witness_into_plugin_list::<PP,P1,P2>(TwoWitness::_1(wit_p)) });
                    let aux_for_check = match unsafe { as_two_aux_ref::<PP,P1,P2>(&aux_plugins[i]) } {
                        TwoAux::_1(a) => a,
                        _ => return Err("present(two): aux kind mismatch"),
                    };
                    check_plugins.push(P2::derive_presentation_check(in_p, aux_for_check)?);
                    out_u1 = Some(out_u);
                    new_state_u.push(st_u);
                }
                _ => return Err("present(two): in/priv row mismatch"),
            }
        }

        let bbs_first_clause_index: usize = check_plugins
            .iter()
            .map(|p| p.conjunction().clauses().len())
            .sum();

        let mut phase1s: Vec<crate::core::sigc::bbsplus::HiddenAllPlainPrepared> =
            Vec::with_capacity(creds.len());
        let mut fs_wires: Vec<BbsPresentationFsWire> = Vec::with_capacity(creds.len());
        for cred in &creds {
            let pk = &cred.0;
            let mu = &cred.5;
            let n_plain = pk.1 as usize;
            let m_committed_capacity = pk.2;
            let committed_messages = bbs_committed_segment_from_priv_two_plugins::<PP, P1, P2>(
                cred.1.to_vec(),
                &cred.4,
            )?;
            if committed_messages.is_empty() {
                return Err("present(two): credential missing committed_messages (needs credential id slot)");
            }
            let o = bytes_to_blst_fr(&cred.3).map_err(|_| "present(two): invalid o bytes")?;
            let plain_messages: Vec<SigCMessage> = (0..n_plain).map(|_| vec![]).collect();
            let m_cap = m_committed_capacity;
            let offset: Vec<SigCRandomness> = std::iter::repeat(fr_from_u64(0)).take(m_cap).collect();
            let prep = BBSPlus::prepare_signature_hidden_all_plain_hidden(
                pk,
                mu,
                &blst_p1::default(),
                &o,
                &committed_messages,
                &plain_messages,
                &offset,
                &[],
            )
            .map_err(|_| "present(two): BBS+ hidden signature prepare failed")?;
            fs_wires.push(BbsPresentationFsWire::from_init(
                &prep.init,
                committed_messages.len(),
                m.as_slice(),
            ));
            phase1s.push(prep);
        }

        let placeholder_c = fr_from_u64(1);
        let mut placeholder_bbs = ParametricPredicate::configure(ParametricConjunction::default());
        for prep in &phase1s {
            let (bbs_pred, _) = BBSPlus::finish_signature_hidden_all_plain_hidden(prep, &placeholder_c)
                .map_err(|_| "present(two): BBS+ placeholder finalize failed")?;
            placeholder_bbs.append_conjuncts_from(bbs_pred);
        }

        let mut final_placeholder =
            ParametricPredicate::configure(ParametricConjunction::default());
        for p in &check_plugins {
            final_placeholder.append_conjuncts_from(p.clone());
        }
        final_placeholder.append_conjuncts_from(placeholder_bbs.clone());

        for i in 0..n {
            let in_row = unsafe { as_two_input_ref::<PP, P1, P2>(&in_plugins[i]) };
            let aux_row = unsafe { as_two_aux_ref::<PP, P1, P2>(&aux_plugins[i]) };
            let assigns = match (in_row, aux_row) {
                (TwoInput::_0(in_p), TwoAux::_0(aux_p)) => {
                    P1::presentation_parametric_assignments(in_p, aux_p)
                        .map_err(|_| "present(two): presentation_parametric_assignments failed (plugin0)")?
                }
                (TwoInput::_1(in_p), TwoAux::_1(aux_p)) => {
                    P2::presentation_parametric_assignments(in_p, aux_p)
                        .map_err(|_| "present(two): presentation_parametric_assignments failed (plugin1)")?
                }
                _ => {
                    return Err("present(two): in/aux row mismatch for presentation placeholder assign");
                }
            };
            for (slot, val) in assigns {
                final_placeholder
                    .assign(slot, val)
                    .map_err(|_| "present(two): presentation placeholder assign failed")?;
            }
        }

        let mut aux_hook_opaque_rows: Vec<Vec<u8>> = Vec::with_capacity(n);
        for i in 0..n {
            let aux_row = unsafe { as_two_aux_ref::<PP, P1, P2>(&aux_plugins[i]) };
            let enc = match aux_row {
                crate::plugin::TwoAux::_0(a) => P1::encode_aux_for_presentation_hook(a),
                crate::plugin::TwoAux::_1(a) => P2::encode_aux_for_presentation_hook(a),
            };
            aux_hook_opaque_rows.push(enc);
        }
        let presentation_public_inputs = PresentationNizkPublicInputs {
            per_plugin_presentation_checks: check_plugins.clone(),
            bbs_first_clause_index,
            aux_hook_opaque_rows: aux_hook_opaque_rows.clone(),
        };
        let presentation_witnesses: PresentationNizkWitnessBundle<
            <(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::WitnessPlugin,
        > = PresentationNizkWitnessBundle {
            witness_plugins: witness_plugins.clone(),
        };
        let (merged_pred_ph, _) = P1::presentation_nizk_clause(
            &final_placeholder,
            &presentation_public_inputs,
            &presentation_witnesses,
        )
        .map_err(|_| "present(two): presentation NIZK clause (placeholder) failed")?;

        let phase1s_shared = phase1s.clone();
        let check_plugins_clone = check_plugins.clone();
        let in_plugins_assign = in_plugins.clone();
        let aux_assign = aux_plugins.clone();
        let witness_plugins_closure = witness_plugins.clone();
        let pi = MergedAndNIZK::prove_presentation_unified(
            &merged_pred_ph,
            &fs_wires,
            |c_uni| {
                let mut real_bbs = ParametricPredicate::configure(ParametricConjunction::default());
                for prep in &phase1s_shared {
                    let (bbs_pred, _) = BBSPlus::finish_signature_hidden_all_plain_hidden(prep, c_uni)
                        .map_err(|_| "present(two): BBS+ finalize under unified c failed")?;
                    real_bbs.append_conjuncts_from(bbs_pred);
                }
                let mut final_real = ParametricPredicate::configure(ParametricConjunction::default());
                for p in &check_plugins_clone {
                    final_real.append_conjuncts_from(p.clone());
                }
                final_real.append_conjuncts_from(real_bbs);
                for i in 0..n {
                    let in_row = unsafe { as_two_input_ref::<PP, P1, P2>(&in_plugins_assign[i]) };
                    let aux_row = unsafe { as_two_aux_ref::<PP, P1, P2>(&aux_assign[i]) };
                    let assigns = match (in_row, aux_row) {
                        (TwoInput::_0(in_p), TwoAux::_0(aux_p)) => {
                            P1::presentation_parametric_assignments(in_p, aux_p).map_err(|_| {
                                "present(two): presentation_parametric_assignments (real) failed (plugin0)"
                            })?
                        }
                        (TwoInput::_1(in_p), TwoAux::_1(aux_p)) => {
                            P2::presentation_parametric_assignments(in_p, aux_p).map_err(|_| {
                                "present(two): presentation_parametric_assignments (real) failed (plugin1)"
                            })?
                        }
                        _ => {
                            return Err(
                                "present(two): in/aux row mismatch for presentation placeholder assign (real)",
                            );
                        }
                    };
                    for (slot, val) in assigns {
                        final_real
                            .assign(slot, val)
                            .map_err(|_| "present(two): real presentation placeholder assign failed")?;
                    }
                }
                let (merged_pred_r, wit_r) = P1::presentation_nizk_clause(
                    &final_real,
                    &PresentationNizkPublicInputs {
                        per_plugin_presentation_checks: check_plugins_clone.clone(),
                        bbs_first_clause_index,
                        aux_hook_opaque_rows: aux_hook_opaque_rows.clone(),
                    },
                    &PresentationNizkWitnessBundle {
                        witness_plugins: witness_plugins_closure.clone(),
                    },
                )
                .map_err(|_| "present(two): presentation NIZK clause (real) failed")?;
                if !merged_and_predicates_shape_equal(&merged_pred_ph, &merged_pred_r) {
                    return Err("present(two): internal merged predicate shape mismatch");
                }
                Ok(wit_r)
            },
        )
        .map_err(|_| "present(two): unified presentation NIZK prove failed")?;

        let bbs_issuer_pks: Vec<<BBSPlus as SigC<PairingPublicParams>>::SigCPublicKey> =
            creds.iter().map(|c| c.0.clone()).collect();
        let mut bbs_for_presentation_wire =
            ParametricPredicate::configure(ParametricConjunction::default());
        for prep in &phase1s {
            let (bbs_pred, _) = BBSPlus::finish_signature_hidden_all_plain_hidden(prep, &pi.c)
                .map_err(|_| "present(two): BBS+ finalize with proof c failed")?;
            bbs_for_presentation_wire.append_conjuncts_from(bbs_pred);
        }

        let mut final_check = ParametricPredicate::configure(ParametricConjunction::default());
        for p in &check_plugins {
            final_check.append_conjuncts_from(p.clone());
        }
        final_check.append_conjuncts_from(bbs_for_presentation_wire.clone());

        for i in 0..n {
            let in_row = unsafe { as_two_input_ref::<PP, P1, P2>(&in_plugins[i]) };
            let aux_row = unsafe { as_two_aux_ref::<PP, P1, P2>(&aux_plugins[i]) };
            let assigns = match (in_row, aux_row) {
                (TwoInput::_0(in_p), TwoAux::_0(aux_p)) => {
                    P1::presentation_parametric_assignments(in_p, aux_p)
                        .map_err(|_| "present(two): presentation_parametric_assignments (post) failed (plugin0)")?
                }
                (TwoInput::_1(in_p), TwoAux::_1(aux_p)) => {
                    P2::presentation_parametric_assignments(in_p, aux_p)
                        .map_err(|_| "present(two): presentation_parametric_assignments (post) failed (plugin1)")?
                }
                _ => {
                    return Err("present(two): in/aux row mismatch for presentation placeholder assign (post)");
                }
            };
            for (slot, val) in assigns {
                final_check
                    .assign(slot, val)
                    .map_err(|_| "present(two): post presentation placeholder assign failed")?;
            }
        }

        match final_check.eval() {
            Ok(true) => {}
            Ok(false) => return Err("present(two): predicate does not hold"),
            Err(_) => {}
        }

        let out_u = <(P1, P2) as TwoPluginCoerce<BbsNIZK<PP, (P1, P2)>, PP, P1, P2>>::coerce_output_user_pair(
            out_u0.ok_or("present(two): missing plugin0 output")?,
            out_u1.ok_or("present(two): missing plugin1 output")?,
        );
        let pres_proof = RpresPresentationProof {
            merged: pi,
            bbs_parametric: bbs_for_presentation_wire,
            bbs_fs_wires: fs_wires,
            bbs_issuer_pks,
        };
        Ok(((pres_proof, aux_plugins), out_u, new_state_u))
    }

    fn verify(
        pres: &Self::Presentation,
        m: &<Self as CoreBase<PP>>::Message,
        in_plugins: Vec<<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::InputPlugin>,
        state_v: &<Self as CoreState<PP>>::StateVerifier,
    ) -> Result<
        (
            <(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::OutputVerifierPlugin,
            <Self as CoreState<PP>>::StateVerifier,
        ),
        &'static str,
    > {
        let (pres_proof, aux_plugins) = pres;
        if in_plugins.len() != aux_plugins.len() || in_plugins.len() != state_v.len() {
            return Err("verify(two): length mismatch");
        }

        let mut check_plugins: Vec<ParametricPredicate> = Vec::with_capacity(in_plugins.len());
        for i in 0..in_plugins.len() {
            let in_row = unsafe { as_two_input_ref::<PP, P1, P2>(&in_plugins[i]) };
            let aux_row = unsafe { as_two_aux_ref::<PP, P1, P2>(&aux_plugins[i]) };
            match (in_row, aux_row) {
                (TwoInput::_0(in_p), TwoAux::_0(aux_p)) => {
                    check_plugins.push(
                        P1::derive_presentation_check(in_p, aux_p)
                            .map_err(|_| "verify(two): derive_presentation_check failed (plugin0)")?,
                    );
                }
                (TwoInput::_1(in_p), TwoAux::_1(aux_p)) => {
                    check_plugins.push(
                        P2::derive_presentation_check(in_p, aux_p)
                            .map_err(|_| "verify(two): derive_presentation_check failed (plugin1)")?,
                    );
                }
                _ => return Err("verify(two): in/aux row mismatch for presentation checks"),
            }
        }

        let bbs_first_clause_index: usize = check_plugins
            .iter()
            .map(|p| p.conjunction().clauses().len())
            .sum();

        let mut final_pred = ParametricPredicate::configure(ParametricConjunction::default());
        for p in &check_plugins {
            final_pred.append_conjuncts_from(p.clone());
        }

        final_pred.append_conjuncts_from(pres_proof.bbs_parametric.clone());

        let n_rows = in_plugins.len();
        for i in 0..n_rows {
            let in_row = unsafe { as_two_input_ref::<PP, P1, P2>(&in_plugins[i]) };
            let aux_row = unsafe { as_two_aux_ref::<PP, P1, P2>(&aux_plugins[i]) };
            let assigns = match (in_row, aux_row) {
                (TwoInput::_0(in_p), TwoAux::_0(aux_p)) => {
                    P1::presentation_parametric_assignments(in_p, aux_p)
                        .map_err(|_| "verify(two): presentation_parametric_assignments failed (plugin0)")?
                }
                (TwoInput::_1(in_p), TwoAux::_1(aux_p)) => {
                    P2::presentation_parametric_assignments(in_p, aux_p)
                        .map_err(|_| "verify(two): presentation_parametric_assignments failed (plugin1)")?
                }
                _ => {
                    return Err("verify(two): in/aux row mismatch for presentation placeholder assign");
                }
            };
            for (slot, val) in assigns {
                final_pred
                    .assign(slot, val)
                    .map_err(|_| "verify(two): presentation placeholder assign failed")?;
            }
        }

        match final_pred.eval() {
            Ok(true) => {}
            Ok(false) => return Err("verify(two): predicate does not hold"),
            Err(_) => {}
        }

        let n_rows = in_plugins.len();
        let mut aux_hook_opaque_rows: Vec<Vec<u8>> = Vec::with_capacity(n_rows);
        for i in 0..n_rows {
            let aux_row = unsafe { as_two_aux_ref::<PP, P1, P2>(&aux_plugins[i]) };
            let enc = match aux_row {
                crate::plugin::TwoAux::_0(a) => P1::encode_aux_for_presentation_hook(a),
                crate::plugin::TwoAux::_1(a) => P2::encode_aux_for_presentation_hook(a),
            };
            aux_hook_opaque_rows.push(enc);
        }
        let presentation_public_inputs = PresentationNizkPublicInputs {
            per_plugin_presentation_checks: check_plugins.clone(),
            bbs_first_clause_index,
            aux_hook_opaque_rows,
        };
        let presentation_witnesses: PresentationNizkWitnessBundle<
            <(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::WitnessPlugin,
        > = PresentationNizkWitnessBundle {
            witness_plugins: vec![],
        };
        let (merged_pred, _) = P1::presentation_nizk_clause(
            &final_pred,
            &presentation_public_inputs,
            &presentation_witnesses,
        )
        .map_err(|_| "verify(two): presentation NIZK clause rebuild failed")?;

        if !MergedAndNIZK::verify_presentation_unified(
            &merged_pred,
            &pres_proof.merged,
            &pres_proof.bbs_fs_wires,
        )
        .map_err(|_| "verify(two): presentation NIZK verify failed")?
        {
            return Err("verify(two): invalid presentation NIZK proof");
        }

        if pres_proof.bbs_issuer_pks.len() != pres_proof.bbs_fs_wires.len() {
            return Err("verify(two): BBS issuer pk count does not match fs_wire count");
        }
        for (pk, wire) in pres_proof
            .bbs_issuer_pks
            .iter()
            .zip(pres_proof.bbs_fs_wires.iter())
        {
            if !BBSPlus::verify_bbs_pok_pairing_product_points(pk, &wire.abar, &wire.bbar) {
                return Err("verify(two): BBS+ PoK pairing check failed");
            }
        }

        for wire in pres_proof.bbs_fs_wires.iter() {
            if wire.ph.as_slice() != m.as_slice() {
                return Err("verify(two): presentation message does not match BBS+ fs wire (ph)");
            }
        }

        let mut out_v0: Option<P1::OutputVerifierPlugin> = None;
        let mut out_v1: Option<P2::OutputVerifierPlugin> = None;
        let mut new_state_v = Vec::with_capacity(in_plugins.len());
        for i in 0..in_plugins.len() {
            let in_row = unsafe { as_two_input_ref::<PP,P1,P2>(&in_plugins[i]) };
            let aux_row = unsafe { as_two_aux_ref::<PP,P1,P2>(&aux_plugins[i]) };
            match (in_row, aux_row) {
                (TwoInput::_0(in_p), TwoAux::_0(aux_p)) => {
                    let (o, st) = P1::verify(m, in_p, aux_p, &state_v[i])?;
                    out_v0 = Some(o);
                    new_state_v.push(st);
                }
                (TwoInput::_1(in_p), TwoAux::_1(aux_p)) => {
                    let (o, st) = P2::verify(m, in_p, aux_p, &state_v[i])?;
                    out_v1 = Some(o);
                    new_state_v.push(st);
                }
                _ => return Err("verify(two): in/aux row mismatch"),
            }
        }
        let out_v = <(P1, P2) as TwoPluginCoerce<BbsNIZK<PP, (P1, P2)>, PP, P1, P2>>::coerce_output_verifier_pair(
            out_v0.ok_or("verify(two): missing plugin0 output")?,
            out_v1.ok_or("verify(two): missing plugin1 output")?,
        );
        Ok((out_v, new_state_v))
    }

    fn proc_user(
        _in_plugin: &<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::InputPlugin,
        _state_u: &<Self as CoreState<PP>>::StateUser,
    ) -> Result<
        (
            <(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::OutputUserPlugin,
            <Self as CoreState<PP>>::StateUser,
        ),
        &'static str,
    > {
        Err("proc_user(two): not implemented")
    }

    fn proc_issuer(
        _in_plugin: &<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::InputPlugin,
        _state_i: &<Self as CoreState<PP>>::StateIssuer,
    ) -> Result<
        (
            <(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::OutputIssuerPlugin,
            <Self as CoreState<PP>>::StateIssuer,
        ),
        &'static str,
    > {
        Err("proc_issuer(two): not implemented")
    }

    fn proc_verifier(
        _in_plugin: &<(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::InputPlugin,
        _state_v: &<Self as CoreState<PP>>::StateVerifier,
    ) -> Result<
        (
            <(P1, P2) as PluginList<BbsNIZK<PP, (P1, P2)>, PP>>::OutputVerifierPlugin,
            <Self as CoreState<PP>>::StateVerifier,
        ),
        &'static str,
    > {
        Err("proc_verifier(two): not implemented")
    }
}

