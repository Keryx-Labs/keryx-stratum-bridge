use super::*;
use keryx_consensus_core::collateral::{escrow_delegation_message, verify_responder_signature};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Fixture {
    dir: PathBuf,
    init: Request,
}
impl Fixture {
    fn new() -> Self {
        let parent = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/runtime-tests");
        std::fs::create_dir_all(&parent).unwrap();
        let dir = parent.join(format!(
            "{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        // Fixed keys are confined to offline test fixtures and never used for mining.
        let escrow = Keypair::from_secret_key(SECP256K1, &SecretKey::from_slice(&[7; 32]).unwrap());
        let payout = Keypair::from_secret_key(SECP256K1, &SecretKey::from_slice(&[9; 32]).unwrap());
        let address = keryx_addresses::Address::new(
            keryx_addresses::Prefix::Testnet,
            keryx_addresses::Version::PubKey,
            &payout.x_only_public_key().0.serialize(),
        );
        let cert = SECP256K1.sign_schnorr_no_aux_rand(
            &Message::from_digest(escrow_delegation_message(
                &escrow.x_only_public_key().0.serialize(),
            )),
            &payout,
        );
        std::fs::write(dir.join("escrow.key"), hex::encode([7; 32])).unwrap();
        Self {
            init: Request {
                op: "init".into(),
                network: "testnet".into(),
                payout: address.to_string(),
                cert: cert.to_string(),
                key_file: dir.join("escrow.key").to_string_lossy().into_owned(),
                ..Default::default()
            },
            dir,
        }
    }
    fn identity(&self) -> Identity {
        init(&self.init).unwrap().0
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.dir.join("escrow.key"));
        let _ = std::fs::remove_dir(&self.dir);
    }
}

#[test]
fn delegation_is_checked_against_payout_and_network() {
    let mut fixture = Fixture::new();
    let (_, metadata) = init(&fixture.init).unwrap();
    assert_eq!(metadata["ok"], true);
    assert_ne!(metadata["identity"], metadata["pubkey"]);
    fixture.init.network = "mainnet".into();
    assert!(init(&fixture.init).is_err());
    fixture.init.network = "testnet".into();
    fixture.init.cert.replace_range(..2, "00");
    assert!(init(&fixture.init).is_err());
}

#[test]
fn invalid_payout_and_key_files_are_refused() {
    let mut fixture = Fixture::new();
    fixture.init.payout.push('q');
    assert!(init(&fixture.init).is_err());
    fixture.init.payout.pop();
    std::fs::write(&fixture.init.key_file, "invalid secret").unwrap();
    assert!(init(&fixture.init).is_err());
}

fn sealed_answer(id: &Identity) -> (Request, keryx_inference::PrivateRequestSecret) {
    let (payload, secret) = keryx_inference::seal_request(
        Lineup::H14.tiers()[2].model_id,
        16,
        100_000_000,
        1,
        b"Test prompt",
        &[id.pubkey],
    )
    .unwrap();
    let ids: Vec<u32> = vec![42, 43];
    let tokens: Vec<_> = ids.iter().flat_map(|id| id.to_le_bytes()).collect();
    let trace = TraceCommitment {
        trace_root: [5; 32],
        n_prompt: 4,
        n_pos: 6,
        stage: 2,
        tokens_root: Some(*blake3::hash(&tokens).as_bytes()),
    };
    (
        Request {
            op: "answer".into(),
            payload: hex::encode(payload.serialize()),
            request: hex::encode([8; 32]),
            text: B64.encode(b"answer"),
            body: hex::encode(answer::encode(b"answer", &ids)),
            trace: hex::encode(trace.to_bytes()),
            daa: TESTNET_H16_ACTIVATION_DAA,
            ..Default::default()
        },
        secret,
    )
}

#[test]
fn private_answer_roundtrip_has_valid_signature_and_request_binding() {
    let fixture = Fixture::new();
    let id = fixture.identity();
    let (request, secret) = sealed_answer(&id);
    let reply = check(request, &id).unwrap();
    let wire = hex::decode(reply["payload"].as_str().unwrap()).unwrap();
    let response = AiResponsePayload::deserialize(&wire).unwrap();
    let signer = response.responder.unwrap();
    assert!(verify_responder_signature(
        &signer.escrow_pubkey,
        &signer.signature,
        &response.signed_bytes()
    ));
    let plain = keryx_inference::open_response(
        &secret,
        &[8; 32],
        &id.pubkey,
        response.private_body.as_deref().unwrap(),
    )
    .unwrap();
    assert_eq!(
        answer::decode(&plain).unwrap(),
        (&b"answer"[..], vec![42, 43])
    );
    assert!(
        keryx_inference::open_response(
            &secret,
            &[6; 32],
            &id.pubkey,
            response.private_body.as_deref().unwrap()
        )
        .is_err()
    );
    assert!(
        !wire
            .windows(b"answer".len())
            .any(|window| window == b"answer")
    );
}

#[test]
fn answer_rejects_text_or_token_commitment_tampering() {
    let fixture = Fixture::new();
    let id = fixture.identity();
    let (mut request, _) = sealed_answer(&id);
    request.text = B64.encode(b"changed text");
    assert!(check(request, &id).is_err());
    let (mut request, _) = sealed_answer(&id);
    request.body = hex::encode(answer::encode(b"answer", &[44, 43]));
    assert!(check(request, &id).is_err());
    let (mut request, _) = sealed_answer(&id);
    let mut trace = hex::decode(&request.trace).unwrap();
    trace[40] = 1;
    request.trace = hex::encode(trace);
    assert!(check(request, &id).is_err());
}

#[test]
fn request_rejects_an_unlisted_recipient() {
    let fixture = Fixture::new();
    let id = fixture.identity();
    let another = keryx_inference::escrow_pubkey_of(&[3; 32]).unwrap();
    let (payload, _) = keryx_inference::seal_request(
        Lineup::H14.tiers()[2].model_id,
        16,
        100_000_000,
        1,
        b"private",
        &[another],
    )
    .unwrap();
    let request = Request {
        op: "request".into(),
        payload: hex::encode(payload.serialize()),
        ..Default::default()
    };
    assert!(check(request, &id).is_err());
}

#[test]
fn proof_gate_and_malformed_proofs_fail_closed() {
    let fixture = Fixture::new();
    let id = fixture.identity();
    for daa in [
        TESTNET_H15_ACTIVATION_DAA - 1,
        TESTNET_H15_ACTIVATION_DAA,
        TESTNET_H16_ACTIVATION_DAA - 1,
        TESTNET_H16_ACTIVATION_DAA,
    ] {
        let request = Request {
            op: "proof".into(),
            daa,
            proof: hex::encode([0; 73]),
            ..Default::default()
        };
        assert!(
            check(request, &id).is_err(),
            "invalid proof accepted at DAA {daa}"
        );
    }
}

#[test]
fn opening_bundle_bounds_and_trailing_bytes_are_enforced() {
    let body = vec![1, 2, 3];
    let mut bundle = vec![0xB0, 1];
    bundle.extend_from_slice(&(body.len() as u32).to_le_bytes());
    bundle.extend_from_slice(&body);
    assert_eq!(unbundle(&bundle).unwrap(), vec![body]);
    bundle.push(0);
    assert!(unbundle(&bundle).is_err());
    for bad in [
        &[0xB0][..],
        &[0xB0, 0],
        &[0xB0, 17],
        &[0xB0, 1, 3, 0, 0, 0, 1],
    ] {
        assert!(unbundle(bad).is_err());
    }
}

#[test]
fn unknown_json_fields_are_not_silently_ignored() {
    assert!(
        serde_json::from_str::<Request>(r#"{"op":"init","payout_override":"attacker"}"#).is_err()
    );
}

fn sealed_request(
    id: &Identity,
    tier: usize,
    max_tokens: u32,
) -> (Vec<u8>, keryx_inference::PrivateRequestSecret) {
    let (payload, secret) = keryx_inference::seal_request(
        Lineup::H18.tiers()[tier].model_id,
        max_tokens,
        100_000_000,
        1,
        b"Test prompt",
        &[id.pubkey],
    )
    .unwrap();
    (payload.serialize(), secret)
}

fn decision_answer(id: &Identity) -> (Request, Vec<u8>) {
    let (payload, _) = sealed_request(id, 0, 0);
    let plain = decision::DecisionAnswer {
        positions: vec![3, 6],
        scores: vec![1.5, -0.5],
    }
    .encode();
    let trace = TraceCommitment {
        trace_root: [5; 32],
        n_prompt: 8,
        n_pos: 8,
        stage: 2,
        tokens_root: Some(decision::DecisionAnswer::commitment(&plain)),
    };
    (
        Request {
            op: "answer".into(),
            payload: hex::encode(payload),
            request: hex::encode([8; 32]),
            text: B64.encode(b"yes"),
            body: hex::encode(answer::encode(&plain, &[])),
            trace: hex::encode(trace.to_bytes()),
            daa: TESTNET_H18_ACTIVATION_DAA + 10,
            request_daa: TESTNET_H18_ACTIVATION_DAA + 5,
            ..Default::default()
        },
        plain,
    )
}

#[test]
fn h18_decision_answer_is_signed_with_its_commitment() {
    let fixture = Fixture::new();
    let id = fixture.identity();
    let (request, _) = decision_answer(&id);
    let reply = check(request, &id).unwrap();
    let response =
        AiResponsePayload::deserialize(&hex::decode(reply["payload"].as_str().unwrap()).unwrap())
            .unwrap();
    assert!(response.responder.is_some());
}

#[test]
fn h18_decision_answer_rejects_tampering() {
    let fixture = Fixture::new();
    let id = fixture.identity();
    let (mut request, plain) = decision_answer(&id);
    let mut other = plain.clone();
    other[9] ^= 1;
    request.body = hex::encode(answer::encode(&other, &[]));
    assert!(check(request, &id).is_err());
    let (mut request, plain) = decision_answer(&id);
    request.body = hex::encode(answer::encode(&plain, &[42]));
    assert!(check(request, &id).is_err());
    let (mut request, _) = decision_answer(&id);
    let mut trace = TraceCommitment::from_bytes(&hex::decode(&request.trace).unwrap()).unwrap();
    trace.n_pos += 1;
    request.trace = hex::encode(trace.to_bytes());
    assert!(check(request, &id).is_err());
}

#[test]
fn h18_generation_budget_must_match_the_tier() {
    let fixture = Fixture::new();
    let id = fixture.identity();
    let ask = |tier: usize, max_tokens: u32| {
        let (payload, _) = sealed_request(&id, tier, max_tokens);
        check(
            Request {
                op: "request".into(),
                payload: hex::encode(payload),
                request_daa: TESTNET_H18_ACTIVATION_DAA,
                ..Default::default()
            },
            &id,
        )
    };
    let decision = ask(0, 0).unwrap();
    assert_eq!(
        (decision["tier"].as_u64(), decision["decision"].as_bool()),
        (Some(0), Some(true))
    );
    assert!(ask(0, 16).is_err());
    let text = ask(2, 16).unwrap();
    assert_eq!(
        (text["tier"].as_u64(), text["decision"].as_bool()),
        (Some(2), Some(false))
    );
    assert!(ask(2, 0).is_err());
}

#[test]
fn h18_text_answer_uses_the_h18_lineup() {
    let fixture = Fixture::new();
    let id = fixture.identity();
    let (payload, _) = sealed_request(&id, 2, 16);
    let (mut request, _) = sealed_answer(&id);
    request.payload = hex::encode(payload);
    request.request_daa = TESTNET_H18_ACTIVATION_DAA;
    assert!(check(request, &id).is_ok());
    let (mut request, _) = sealed_answer(&id);
    request.request_daa = TESTNET_H18_ACTIVATION_DAA;
    assert!(check(request, &id).is_err());
}

#[test]
fn init_lists_every_lineup() {
    let fixture = Fixture::new();
    let (_, value) = init(&fixture.init).unwrap();
    let models = value["models"].as_array().unwrap();
    assert_eq!(
        models.len(),
        Lineup::H14.tiers().len() + Lineup::H18.tiers().len() + Lineup::H19.tiers().len()
    );
    let listed: Vec<_> = models.iter().filter(|m| m["lineup"] == "h19").collect();
    assert_eq!(listed.len(), 9);
    assert_eq!(
        value["first_contact_daa"].as_u64(),
        Some(TESTNET_H19_ACTIVATION_DAA)
    );
    let keys = value["strike_keys"].as_array().unwrap();
    assert_eq!(keys.len(), 9);
    let identity: keryx_consensus_core::Hash = value["identity"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        keys[3].as_str().unwrap(),
        strike_key(&identity, 3).to_string()
    );
}

#[test]
fn strike_key_matches_the_shared_vector() {
    let identity = keryx_consensus_core::Hash::from_bytes([1; 32]);
    assert_eq!(
        strike_key(&identity, 3).to_string(),
        "1797eaf32ff9d286377bd555d415438beb94b93f114cb1251d160f1e07dbf71f"
    );
}

#[test]
fn audit_rules_follow_the_lineup_of_the_response() {
    for (network, gate) in [
        ("mainnet", H19_ACTIVATION_DAA),
        ("testnet", TESTNET_H19_ACTIVATION_DAA),
    ] {
        let feed = |tier, daa| {
            rules_at(network, tier, daa)
                .and_then(|r| r.chain)
                .map(|c| c.output_role_feed)
        };
        for tier in 0..8 {
            assert_eq!(feed(tier, gate - 1), Some(false));
        }
        for tier in 0..9 {
            assert_eq!(feed(tier, gate), Some(true));
        }
        assert!(rules_at(network, 8, gate - 1).is_none());
        assert!(rules_at(network, 9, gate).is_none());
    }
}

#[test]
fn lineup_and_pads_switch_at_first_contact() {
    use keryx_consensus_core::config::params::{POM_V5_PAD_TILES_H18, POM_V5_PAD_TILES_H19};
    assert_eq!(H19_ACTIVATION_DAA, 189_350_000);
    for (network, gate) in [
        ("mainnet", H19_ACTIVATION_DAA),
        ("testnet", TESTNET_H19_ACTIVATION_DAA),
    ] {
        let (before, after) = (lineup_at(network, gate - 1), lineup_at(network, gate));
        assert!(before == Lineup::H18 && after == Lineup::H19);
        assert_eq!((before.tiers().len(), after.tiers().len()), (8, 9));
        let pads = |lineup: Lineup| -> Vec<_> {
            (0..lineup.tiers().len() as u8)
                .map(|tier| pom_v5_pad_tiles(tier, true, lineup))
                .collect()
        };
        assert_eq!(pads(before), POM_V5_PAD_TILES_H18);
        assert_eq!(pads(after), POM_V5_PAD_TILES_H19);
        for tier in 0..9 {
            let decision = rules_at(network, tier, gate).unwrap().decision.is_some();
            assert_eq!(decision, tier == 0 || tier == 1 || tier == 3, "tier {tier}");
        }
    }
}

fn copy(r: &Request) -> Request {
    Request {
        op: r.op.clone(),
        payload: r.payload.clone(),
        request: r.request.clone(),
        text: r.text.clone(),
        body: r.body.clone(),
        trace: r.trace.clone(),
        daa: r.daa,
        request_daa: r.request_daa,
        ..Default::default()
    }
}

const FC: u64 = TESTNET_H19_ACTIVATION_DAA;

/// A text answer of `n` generated tokens to a tier 2 request, `n_prompt` positions long.
fn first_contact_answer(
    payload: Vec<u8>,
    text: &[u8],
    n: u32,
    n_prompt: u32,
) -> (Request, Vec<u8>) {
    let ids = (0..n).map(|i| 1000 + i % 50).collect();
    answer_with_ids(payload, text, ids, n_prompt)
}

fn answer_with_ids(
    payload: Vec<u8>,
    text: &[u8],
    ids: Vec<u32>,
    n_prompt: u32,
) -> (Request, Vec<u8>) {
    let tokens: Vec<_> = ids.iter().flat_map(|id| id.to_le_bytes()).collect();
    let trace = TraceCommitment {
        trace_root: [5; 32],
        n_prompt,
        n_pos: n_prompt + ids.len() as u32,
        stage: 2,
        tokens_root: Some(*blake3::hash(&tokens).as_bytes()),
    };
    let plain = answer::encode(text, &ids);
    (
        Request {
            op: "answer".into(),
            payload: hex::encode(payload),
            request: hex::encode([8; 32]),
            text: B64.encode(text),
            body: hex::encode(&plain),
            trace: hex::encode(trace.to_bytes()),
            daa: FC + 10,
            request_daa: FC + 5,
            ..Default::default()
        },
        plain,
    )
}

fn private_body(reply: &Value) -> Vec<u8> {
    let wire = hex::decode(reply["payload"].as_str().unwrap()).unwrap();
    AiResponsePayload::deserialize(&wire)
        .unwrap()
        .private_body
        .unwrap()
}

#[test]
fn first_contact_answers_are_compressed_and_open_for_the_requester() {
    let fixture = Fixture::new();
    let id = fixture.identity();
    let ask = |lineup: Lineup| {
        let (payload, secret) = keryx_inference::seal_request(
            lineup.tiers()[2].model_id,
            4096,
            100_000_000,
            1,
            b"Test prompt",
            &[id.pubkey],
        )
        .unwrap();
        (payload.serialize(), secret)
    };
    let text = "let answer = compute(42);\n".repeat(200);
    let (payload, secret) = ask(Lineup::H19);
    let (request, plain) = first_contact_answer(payload, text.as_bytes(), 2000, 4);
    let body = private_body(&check(request, &id).unwrap());
    let opened = keryx_inference::open_response(&secret, &[8; 32], &id.pubkey, &body).unwrap();
    assert!(opened.len() < plain.len() / 4);
    let mut inflated = Vec::new();
    flate2::read::DeflateDecoder::new(opened.strip_prefix(&COMPRESSED_MAGIC[..]).unwrap())
        .read_to_end(&mut inflated)
        .unwrap();
    assert_eq!(inflated, plain);

    let (payload, secret) = ask(Lineup::H18);
    let (mut request, plain) = first_contact_answer(payload, text.as_bytes(), 2000, 4);
    (request.daa, request.request_daa) = (FC - 1, FC - 5);
    let body = private_body(&check(request, &id).unwrap());
    let opened = keryx_inference::open_response(&secret, &[8; 32], &id.pubkey, &body).unwrap();
    assert_eq!(opened, plain);
}

#[test]
fn sealed_answer_size_limit_grows_at_first_contact() {
    let fixture = Fixture::new();
    let id = fixture.identity();
    // Incompressible: the sealed body stays past the former limit.
    let mut text = vec![0u8; 40 * 1024];
    blake3::Hasher::new().finalize_xof().fill(&mut text);
    let ids: Vec<u32> = (0..4096u32)
        .map(|i| i.wrapping_mul(2_654_435_761) >> 14)
        .collect();
    for (lineup, daa, ok) in [(Lineup::H18, FC - 1, false), (Lineup::H19, FC, true)] {
        let (payload, _) = keryx_inference::seal_request(
            lineup.tiers()[2].model_id,
            4096,
            100_000_000,
            1,
            b"Test prompt",
            &[id.pubkey],
        )
        .unwrap();
        let (mut request, _) = answer_with_ids(payload.serialize(), &text, ids.clone(), 4);
        (request.daa, request.request_daa) = (daa, daa);
        let result = check(request, &id);
        assert_eq!(result.is_ok(), ok, "{:?}", result.err());
        if let Ok(reply) = result {
            let former = keryx_inference::MAX_AI_RESPONSE_PRIVATE_BODY_LEN_H15;
            assert!(private_body(&reply).len() > former);
        }
    }
}

#[test]
fn prompt_in_parts_is_opened_once_complete() {
    let fixture = Fixture::new();
    let id = fixture.identity();
    let prompt = "word ".repeat(20_000);
    let (payload, parts, _) = keryx_inference::seal_request_in_parts(
        Lineup::H19.tiers()[2].model_id,
        64,
        100_000_000,
        1,
        prompt.as_bytes(),
        30_000,
        &[id.pubkey],
    )
    .unwrap();
    assert!(parts.len() > 1);
    let sealed = parts.concat();
    let ask = |sealed: &[u8]| {
        check(
            Request {
                op: "request".into(),
                payload: hex::encode(payload.serialize()),
                sealed: hex::encode(sealed),
                request_daa: FC,
                ..Default::default()
            },
            &id,
        )
    };
    let pending = ask(&[]).unwrap();
    assert!(pending["split"] == true && pending["prompt"].is_null());
    let open = ask(&sealed).unwrap();
    assert_eq!(open["prompt"].as_str().unwrap(), B64.encode(&prompt));
    assert!(ask(&sealed[..sealed.len() - 1]).is_err());

    let (mut request, _) = first_contact_answer(payload.serialize(), b"answer", 2, 20_000);
    assert!(check(copy(&request), &id).is_err());
    request.sealed = hex::encode(&sealed);
    assert!(check(request, &id).is_ok());
}

#[test]
fn split_request_for_other_miners_is_refused() {
    let fixture = Fixture::new();
    let id = fixture.identity();
    let another = keryx_inference::escrow_pubkey_of(&[3; 32]).unwrap();
    let (payload, _, _) = keryx_inference::seal_request_in_parts(
        Lineup::H19.tiers()[2].model_id,
        64,
        100_000_000,
        1,
        &[b'a'; 70_000],
        30_000,
        &[another],
    )
    .unwrap();
    let request = Request {
        op: "request".into(),
        payload: hex::encode(payload.serialize()),
        request_daa: FC,
        ..Default::default()
    };
    assert!(check(request, &id).is_err());
}

#[test]
fn announced_prompt_tokens_bound_the_trace() {
    let fixture = Fixture::new();
    let id = fixture.identity();
    let (payload, parts, _) = keryx_inference::seal_request_h19(
        Lineup::H19.tiers()[2].model_id,
        64,
        100_000_000,
        1,
        &[b'a'; 40_000],
        1000,
        &[id.pubkey],
    )
    .unwrap();
    assert!(parts.is_empty());
    let last = 1000 + CONTEXT_OVERHEAD_TOKENS;
    // 40,000 bytes ask for 2,500 positions when no token count is announced.
    for (n_prompt, ok) in [(999, false), (1000, true), (last, true), (last + 1, false)] {
        let (request, _) = first_contact_answer(payload.serialize(), b"answer", 2, n_prompt);
        assert_eq!(check(request, &id).is_ok(), ok, "{n_prompt} positions");
    }
}

mod escrow_claim {
    use super::*;
    use crate::claim::{self, ClaimInput};
    use keryx_consensus_core::{
        collateral::SERVICE_BOND_CSV_WINDOW_BLOCKS, hashing::sighash::SigHashReusedValuesUnsync,
        tx::PopulatedTransaction,
    };
    use keryx_txscript::{EngineCtx, EngineFlags, SigCacheKey, TxScriptEngine, caches::Cache};

    fn inputs(n: usize) -> Vec<ClaimInput> {
        (0..n)
            .map(|i| ClaimInput {
                txid: hex::encode([i as u8 + 1; 32]),
                index: 1,
                amount: 100_000_000,
                daa: 1_000,
            })
            .collect()
    }

    fn verify(
        tx: &keryx_consensus_core::tx::Transaction,
        entries: Vec<keryx_consensus_core::tx::UtxoEntry>,
    ) -> bool {
        let populated = PopulatedTransaction::new(tx, entries);
        let reused = SigHashReusedValuesUnsync::new();
        let cache = Cache::<SigCacheKey, bool>::new(16);
        let run = |i: usize, covenants_enabled: bool| {
            TxScriptEngine::from_transaction_input(
                &populated,
                &tx.inputs[i],
                i,
                &populated.entries[i],
                EngineCtx::new(&cache).with_reused(&reused),
                EngineFlags {
                    covenants_enabled,
                    ..Default::default()
                },
            )
            .execute()
            .is_ok()
        };
        // The engine must reach one verdict before and after the covenant rules.
        let verdicts = [false, true].map(|on| (0..tx.inputs.len()).all(|i| run(i, on)));
        assert_eq!(verdicts[0], verdicts[1]);
        verdicts[0]
    }

    #[test]
    fn escrow_script_matches_the_coinbase_layout() {
        let script = claim::escrow_script(&[0x11; 32], SERVICE_BOND_CSV_WINDOW_BLOCKS).unwrap();
        let mut expected = vec![0x03, 0xc0, 0x15, 0x0c, 0xb1, 0x20];
        expected.extend_from_slice(&[0x11; 32]);
        expected.push(0xac);
        assert_eq!(script.script(), &expected[..]);
        assert_eq!(script.version(), 0);
    }

    #[test]
    fn claim_passes_the_consensus_script_engine() {
        let fixture = Fixture::new();
        let id = fixture.identity();
        let (tx, entries) = claim::build(
            &id.pair,
            &id.payout_script,
            &inputs(3),
            SERVICE_BOND_CSV_WINDOW_BLOCKS,
        )
        .unwrap();
        assert_eq!(
            tx.outputs[0].value,
            3 * 100_000_000 - claim::claim_fee_sompi(3)
        );
        assert!(verify(&tx, entries));
    }

    #[test]
    fn claim_fee_covers_the_node_minimum() {
        use keryx_consensus_core::{config::params::MAINNET_PARAMS as P, mass::MassCalculator};
        let fixture = Fixture::new();
        let id = fixture.identity();
        let masses = MassCalculator::new_with_consensus_params(&P);
        for n in [1, 2, 3, claim::MAX_CLAIM_INPUTS] {
            let (tx, _) = claim::build(
                &id.pair,
                &id.payout_script,
                &inputs(n),
                SERVICE_BOND_CSV_WINDOW_BLOCKS,
            )
            .unwrap();
            let mass = masses.calc_non_contextual_masses(&tx);
            let minimum = (100 * mass.compute_mass.max(mass.transient_mass)).max(300_000);
            let fee = n as u64 * 100_000_000 - tx.outputs[0].value;
            assert!(
                fee >= minimum && fee <= minimum + minimum / 20,
                "{n}: {fee} {minimum}"
            );
        }
    }

    #[test]
    fn tampered_or_early_claims_fail_the_script_engine() {
        let fixture = Fixture::new();
        let id = fixture.identity();
        let (mut tx, entries) = claim::build(
            &id.pair,
            &id.payout_script,
            &inputs(2),
            SERVICE_BOND_CSV_WINDOW_BLOCKS,
        )
        .unwrap();
        tx.inputs[1].signature_script[10] ^= 1;
        assert!(!verify(&tx, entries));
        let (mut tx, entries) = claim::build(
            &id.pair,
            &id.payout_script,
            &inputs(1),
            SERVICE_BOND_CSV_WINDOW_BLOCKS,
        )
        .unwrap();
        tx.inputs[0].sequence = SERVICE_BOND_CSV_WINDOW_BLOCKS - 1;
        assert!(!verify(&tx, entries));
    }

    #[test]
    fn claim_rejects_empty_oversized_and_unfunded_batches() {
        let fixture = Fixture::new();
        let id = fixture.identity();
        assert!(
            claim::build(
                &id.pair,
                &id.payout_script,
                &[],
                SERVICE_BOND_CSV_WINDOW_BLOCKS
            )
            .is_err()
        );
        assert!(
            claim::build(
                &id.pair,
                &id.payout_script,
                &inputs(claim::MAX_CLAIM_INPUTS + 1),
                SERVICE_BOND_CSV_WINDOW_BLOCKS
            )
            .is_err()
        );
        let mut small = inputs(1);
        small[0].amount = claim::claim_fee_sompi(1);
        assert!(
            claim::build(
                &id.pair,
                &id.payout_script,
                &small,
                SERVICE_BOND_CSV_WINDOW_BLOCKS
            )
            .is_err()
        );
    }
}
