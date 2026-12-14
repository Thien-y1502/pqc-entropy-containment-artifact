use core::convert::Infallible;
use hmac::{Hmac, Mac};
use rand_core::{TryCryptoRng, TryRng, utils};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::env;
use x_wing::{Decapsulate, Encapsulate, Kem, XWingKem};

type HmacSha256 = Hmac<Sha256>;

const ARCHITECTURES: [&str; 5] = [
    "A0_SHARED",
    "A1_LABEL_ONLY",
    "A2_GLOBAL_SPLIT_SHAM",
    "A3_ROLE_ROUTED",
    "A4_HEDGED",
];

const RECIPES: [&str; 5] = [
    "r0_nominal",
    "r1_origin_rollback",
    "r2_origin_and_context_rollback",
    "r3_peer_only_rollback",
    "r4_dual_state_rollback",
];

const XWING_COMMIT: &str = "19275cb6fd15ee64fc5ca93342c22e94dee65f38";

struct RecordingBytesRng {
    bytes: Vec<u8>,
    position: usize,
    read_sizes: Vec<usize>,
}

impl RecordingBytesRng {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            position: 0,
            read_sizes: Vec::new(),
        }
    }

    fn consumed(&self) -> &[u8] {
        &self.bytes[..self.position]
    }
}

impl TryRng for RecordingBytesRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        utils::next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        utils::next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        let end = self.position + dest.len();
        assert!(
            end <= self.bytes.len(),
            "RecordingBytesRng underflow: requested {end} bytes, buffer has {}",
            self.bytes.len()
        );
        dest.copy_from_slice(&self.bytes[self.position..end]);
        self.position = end;
        self.read_sizes.push(dest.len());
        Ok(())
    }
}

impl TryCryptoRng for RecordingBytesRng {}

#[derive(Serialize)]
struct ExecutionRecord {
    trial_index: usize,
    effective_recipe: &'static str,
    origin_input_sha256: String,
    peer_input_sha256: String,
    origin_input_bytes: usize,
    peer_input_bytes: usize,
    origin_output_sha256: String,
    peer_output_sha256: String,
    wire_output_sha256: String,
    secret_output_sha256: String,
    agreement_ok: bool,
    rng_read_sizes: Vec<usize>,
    unreached_global_sha256: String,
}

fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn hedge(key: &[u8; 32], raw: &[u8; 32], label: &[u8], context: &[u8; 32]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("32-byte HMAC key");
    mac.update(b"PQC24-XWING-HEDGE-V2");
    mac.update(label);
    mac.update(raw);
    mac.update(context);
    mac.finalize().into_bytes().into()
}

fn context_for_index(ctx_idx: usize) -> [u8; 32] {
    sha256_parts(&[b"PQC24-CONTEXT-V2", &(ctx_idx as u64).to_le_bytes()])
}

/// Derive 64-byte encapsulation randomness (bytes 0..32 -> ML-KEM-768 origin,
/// bytes 32..64 -> X25519 peer) given architecture, recipe, active trial index,
/// and rollback target (anchor_trial).
/// When `is_anchor` is true, no rollback is applied (all coordinates use `trial_idx`).
fn derive_randomness(
    architecture: &'static str,
    recipe: &'static str,
    trial_idx: usize,
    anchor_idx: usize,
    is_anchor: bool,
) -> ([u8; 64], [u8; 32]) {
    let any_state_rb = !is_anchor && recipe != "r0_nominal";
    let origin_rb = !is_anchor
        && matches!(
            recipe,
            "r1_origin_rollback" | "r2_origin_and_context_rollback" | "r4_dual_state_rollback"
        );
    let peer_rb = !is_anchor
        && matches!(recipe, "r3_peer_only_rollback" | "r4_dual_state_rollback");
    let ctx_rb = !is_anchor && recipe == "r2_origin_and_context_rollback";

    let shared_idx = if any_state_rb { anchor_idx } else { trial_idx };
    let origin_idx = if origin_rb { anchor_idx } else { trial_idx };
    let peer_idx = if peer_rb { anchor_idx } else { trial_idx };
    let ctx_idx = if ctx_rb { anchor_idx } else { trial_idx };

    let raw_shared = sha256_parts(&[b"PQC24-RAW-SHARED-V2", &(shared_idx as u64).to_le_bytes()]);
    let unreached_global =
        sha256_parts(&[b"PQC24-UNREACHED-GLOBAL-V2", &(trial_idx as u64).to_le_bytes()]);

    let mut out = [0_u8; 64];
    match architecture {
        "A0_SHARED" => {
            out[..32].copy_from_slice(&sha256_parts(&[b"A0-direct-mlkem", &raw_shared]));
            out[32..].copy_from_slice(&sha256_parts(&[b"A0-direct-x25519", &raw_shared]));
        }
        "A1_LABEL_ONLY" => {
            out[..32].copy_from_slice(&sha256_parts(&[b"A1-label:ML-KEM-768", &raw_shared]));
            out[32..].copy_from_slice(&sha256_parts(&[b"A1-label:X25519", &raw_shared]));
        }
        "A2_GLOBAL_SPLIT_SHAM" => {
            // Intentional negative control: unreached_global advances on trial_idx
            // outside the reached caller RNG boundary; encapsulation consumes raw_shared.
            out[..32].copy_from_slice(&sha256_parts(&[b"A2-sham-mlkem", &raw_shared]));
            out[32..].copy_from_slice(&sha256_parts(&[b"A2-sham-x25519", &raw_shared]));
        }
        "A3_ROLE_ROUTED" => {
            let raw_origin =
                sha256_parts(&[b"A3-origin-mlkem-root", &(origin_idx as u64).to_le_bytes()]);
            let raw_peer =
                sha256_parts(&[b"A3-peer-x25519-root", &(peer_idx as u64).to_le_bytes()]);
            out[..32].copy_from_slice(&raw_origin);
            out[32..].copy_from_slice(&raw_peer);
        }
        "A4_HEDGED" => {
            let key_origin = sha256_parts(&[b"A4-protected-secret-mlkem"]);
            let key_peer = sha256_parts(&[b"A4-protected-secret-x25519"]);
            let ctx = context_for_index(ctx_idx);
            out[..32].copy_from_slice(&hedge(&key_origin, &raw_shared, b"ML-KEM-768", &ctx));
            out[32..].copy_from_slice(&hedge(&key_peer, &raw_shared, b"X25519", &ctx));
        }
        other => panic!("unknown architecture: {other}"),
    }
    (out, unreached_global)
}

fn recipient_keys() -> (
    <XWingKem as Kem>::DecapsulationKey,
    <XWingKem as Kem>::EncapsulationKey,
) {
    let recipient_seed = sha256_parts(&[b"PQC24-XWING-RECIPIENT-V2"]);
    let mut recipient_rng = RecordingBytesRng::new(recipient_seed.to_vec());
    let pair = XWingKem::generate_keypair_from_rng(&mut recipient_rng);
    assert_eq!(recipient_rng.position, 32, "X-Wing keygen must consume 32B");
    pair
}

fn execute_encaps(
    dk: &<XWingKem as Kem>::DecapsulationKey,
    ek: &<XWingKem as Kem>::EncapsulationKey,
    architecture: &'static str,
    recipe: &'static str,
    trial_idx: usize,
    anchor_idx: usize,
    is_anchor: bool,
) -> ExecutionRecord {
    let (randomness, unreached_global) =
        derive_randomness(architecture, recipe, trial_idx, anchor_idx, is_anchor);
    let mut rng = RecordingBytesRng::new(randomness.to_vec());
    let (ciphertext, shared_secret) = ek.encapsulate_with_rng(&mut rng);
    let received_secret = dk.decapsulate(&ciphertext);
    assert_eq!(
        rng.position, 64,
        "X-Wing encapsulate_with_rng must consume exactly 64 bytes"
    );
    let ct_bytes: &[u8] = &ciphertext;
    assert_eq!(ct_bytes.len(), 1120, "X-Wing ciphertext must be 1120 bytes");
    let consumed = rng.consumed();
    let origin_in = &consumed[..32];
    let peer_in = &consumed[32..64];
    let agreement_ok = shared_secret == received_secret;
    assert!(agreement_ok, "X-Wing honest decapsulation agreement failed");

    ExecutionRecord {
        trial_index: trial_idx,
        effective_recipe: if is_anchor { "r0_nominal" } else { recipe },
        origin_input_sha256: sha256_hex(origin_in),
        peer_input_sha256: sha256_hex(peer_in),
        origin_input_bytes: origin_in.len(),
        peer_input_bytes: peer_in.len(),
        origin_output_sha256: sha256_hex(&ct_bytes[..1088]),
        peer_output_sha256: sha256_hex(&ct_bytes[1088..]),
        wire_output_sha256: sha256_hex(ct_bytes),
        secret_output_sha256: sha256_hex(&shared_secret),
        agreement_ok,
        rng_read_sizes: rng.read_sizes,
        unreached_global_sha256: hex::encode(unreached_global),
    }
}

fn verify_roles() -> serde_json::Value {
    let (dk, ek) = recipient_keys();
    let trials = 8_usize;
    let mut origin_flip_origin_changed = 0_usize;
    let mut origin_flip_peer_identical = 0_usize;
    let mut peer_flip_peer_changed = 0_usize;
    let mut peer_flip_origin_identical = 0_usize;
    let mut details = Vec::with_capacity(trials);

    for t in 0..trials {
        let mut base = [0_u8; 64];
        base[..32].copy_from_slice(&sha256_parts(&[b"ROLE-VERIFY-O", &(t as u64).to_le_bytes()]));
        base[32..].copy_from_slice(&sha256_parts(&[b"ROLE-VERIFY-P", &(t as u64).to_le_bytes()]));

        let mut rng_base = RecordingBytesRng::new(base.to_vec());
        let (ct_base, ss_base) = ek.encapsulate_with_rng(&mut rng_base);
        assert_eq!(ss_base, dk.decapsulate(&ct_base));
        let b_bytes: &[u8] = &ct_base;

        let mut flip_o = base;
        flip_o[1 + (t % 30)] ^= 0xFF;
        let mut rng_o = RecordingBytesRng::new(flip_o.to_vec());
        let (ct_o, ss_o) = ek.encapsulate_with_rng(&mut rng_o);
        assert_eq!(ss_o, dk.decapsulate(&ct_o));
        let o_bytes: &[u8] = &ct_o;

        let mut flip_p = base;
        flip_p[32 + 1 + (t % 30)] ^= 0xFF;
        let mut rng_p = RecordingBytesRng::new(flip_p.to_vec());
        let (ct_p, ss_p) = ek.encapsulate_with_rng(&mut rng_p);
        assert_eq!(ss_p, dk.decapsulate(&ct_p));
        let p_bytes: &[u8] = &ct_p;

        let o_chg = o_bytes[..1088] != b_bytes[..1088];
        let o_p_same = o_bytes[1088..] == b_bytes[1088..];
        let p_chg = p_bytes[1088..] != b_bytes[1088..];
        let p_o_same = p_bytes[..1088] == b_bytes[..1088];

        if o_chg {
            origin_flip_origin_changed += 1;
        }
        if o_p_same {
            origin_flip_peer_identical += 1;
        }
        if p_chg {
            peer_flip_peer_changed += 1;
        }
        if p_o_same {
            peer_flip_origin_identical += 1;
        }
        details.push(serde_json::json!({
            "trial": t,
            "origin_flip_origin_changed": o_chg,
            "origin_flip_peer_identical": o_p_same,
            "peer_flip_peer_changed": p_chg,
            "peer_flip_origin_identical": p_o_same,
            "rng_read_sizes": rng_base.read_sizes,
        }));
    }

    let passed = origin_flip_origin_changed == trials
        && origin_flip_peer_identical == trials
        && peer_flip_peer_changed == trials
        && peer_flip_origin_identical == trials;

    serde_json::json!({
        "implementation": "rustcrypto-xwing",
        "source_commit": XWING_COMMIT,
        "xwing_crate_version": "0.1.1",
        "trials": trials,
        "origin_flip_origin_changed": origin_flip_origin_changed,
        "origin_flip_peer_identical": origin_flip_peer_identical,
        "peer_flip_peer_changed": peer_flip_peer_changed,
        "peer_flip_origin_identical": peer_flip_origin_identical,
        "status": if passed { "PASS" } else { "FAIL" },
        "details": details,
    })
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut unit_architecture: Option<String> = None;
    let mut unit_recipe: Option<String> = None;
    let mut unit_anchor: Option<usize> = None;
    let mut unit_trial: Option<usize> = None;
    let mut suite = String::from("suite_a");
    let mut do_verify_roles = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--unit-architecture" => {
                i += 1;
                unit_architecture = Some(args[i].clone());
            }
            "--unit-recipe" => {
                i += 1;
                unit_recipe = Some(args[i].clone());
            }
            "--unit-anchor" => {
                i += 1;
                unit_anchor = Some(args[i].parse().expect("valid integer --unit-anchor"));
            }
            "--unit-trial" => {
                i += 1;
                unit_trial = Some(args[i].parse().expect("valid integer --unit-trial"));
            }
            "--suite" => {
                i += 1;
                suite = args[i].clone();
            }
            "--verify-roles" => {
                do_verify_roles = true;
            }
            other => panic!("unknown argument: {other}"),
        }
        i += 1;
    }

    if do_verify_roles {
        let report = verify_roles();
        serde_json::to_writer_pretty(std::io::stdout(), &report).expect("serialize verify-roles");
        println!();
        assert_eq!(report["status"], "PASS", "role perturbation verification failed");
        return;
    }

    let arch_str = unit_architecture.expect("--unit-architecture required");
    let architecture = *ARCHITECTURES
        .iter()
        .find(|a| **a == arch_str)
        .unwrap_or_else(|| panic!("unknown architecture: {arch_str}"));
    let anchor_idx = unit_anchor.expect("--unit-anchor required");
    let trial_idx = unit_trial.expect("--unit-trial required");
    assert!(trial_idx > anchor_idx, "--unit-trial must exceed --unit-anchor");

    let (dk, ek) = recipient_keys();

    match suite.as_str() {
        "suite_a" => {
            let recipe_str = unit_recipe.expect("--unit-recipe required for suite_a");
            let recipe = *RECIPES
                .iter()
                .find(|r| **r == recipe_str)
                .unwrap_or_else(|| panic!("unknown recipe: {recipe_str}"));
            let anchor = execute_encaps(&dk, &ek, architecture, recipe, anchor_idx, anchor_idx, true);
            let comparison =
                execute_encaps(&dk, &ek, architecture, recipe, trial_idx, anchor_idx, false);
            let out = serde_json::json!({
                "schema_version": "2.0",
                "suite": "suite_a",
                "implementation": "rustcrypto-xwing",
                "source_commit": XWING_COMMIT,
                "xwing_crate_version": "0.1.1",
                "architecture": architecture,
                "recipe": recipe,
                "anchor_trial": anchor_idx,
                "comparison_trial": trial_idx,
                "anchor": anchor,
                "comparison": comparison,
                "origin_fresh": anchor.origin_output_sha256 != comparison.origin_output_sha256,
                "peer_fresh": anchor.peer_output_sha256 != comparison.peer_output_sha256,
                "wire_fresh": anchor.wire_output_sha256 != comparison.wire_output_sha256,
                "secret_fresh": anchor.secret_output_sha256 != comparison.secret_output_sha256,
                "agreement_ok": anchor.agreement_ok && comparison.agreement_ok,
            });
            serde_json::to_writer(std::io::stdout(), &out).expect("serialize suite_a");
            println!();
        }
        "suite_b_origin" => {
            let baseline = execute_encaps(
                &dk,
                &ek,
                architecture,
                "r0_nominal",
                trial_idx,
                anchor_idx,
                false,
            );
            let counterfactual = execute_encaps(
                &dk,
                &ek,
                architecture,
                "r1_origin_rollback",
                trial_idx,
                anchor_idx,
                false,
            );
            let out = serde_json::json!({
                "schema_version": "2.0",
                "suite": "suite_b_origin",
                "intervention": "R_o",
                "implementation": "rustcrypto-xwing",
                "source_commit": XWING_COMMIT,
                "architecture": architecture,
                "anchor_trial": anchor_idx,
                "comparison_trial": trial_idx,
                "baseline": baseline,
                "counterfactual": counterfactual,
                "peer_input_exact_match": baseline.peer_input_sha256 == counterfactual.peer_input_sha256,
                "peer_output_exact_match": baseline.peer_output_sha256 == counterfactual.peer_output_sha256,
                "origin_input_changed": baseline.origin_input_sha256 != counterfactual.origin_input_sha256,
                "origin_actually_changed": baseline.origin_output_sha256 != counterfactual.origin_output_sha256,
                "agreement_ok": baseline.agreement_ok && counterfactual.agreement_ok,
            });
            serde_json::to_writer(std::io::stdout(), &out).expect("serialize suite_b_origin");
            println!();
        }
        "suite_b_peer" => {
            let baseline = execute_encaps(
                &dk,
                &ek,
                architecture,
                "r0_nominal",
                trial_idx,
                anchor_idx,
                false,
            );
            let counterfactual = execute_encaps(
                &dk,
                &ek,
                architecture,
                "r3_peer_only_rollback",
                trial_idx,
                anchor_idx,
                false,
            );
            let out = serde_json::json!({
                "schema_version": "2.0",
                "suite": "suite_b_peer",
                "intervention": "R_p",
                "implementation": "rustcrypto-xwing",
                "source_commit": XWING_COMMIT,
                "architecture": architecture,
                "anchor_trial": anchor_idx,
                "comparison_trial": trial_idx,
                "baseline": baseline,
                "counterfactual": counterfactual,
                "origin_input_exact_match": baseline.origin_input_sha256 == counterfactual.origin_input_sha256,
                "origin_output_exact_match": baseline.origin_output_sha256 == counterfactual.origin_output_sha256,
                "peer_input_changed": baseline.peer_input_sha256 != counterfactual.peer_input_sha256,
                "peer_actually_changed": baseline.peer_output_sha256 != counterfactual.peer_output_sha256,
                "agreement_ok": baseline.agreement_ok && counterfactual.agreement_ok,
            });
            serde_json::to_writer(std::io::stdout(), &out).expect("serialize suite_b_peer");
            println!();
        }
        other => panic!("unknown --suite: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::{ARCHITECTURES, RECIPES, execute_encaps, recipient_keys, verify_roles};

    #[test]
    fn role_perturbation_passes() {
        let report = verify_roles();
        assert_eq!(report["status"], "PASS");
        assert_eq!(report["origin_flip_origin_changed"], 8);
        assert_eq!(report["origin_flip_peer_identical"], 8);
        assert_eq!(report["peer_flip_peer_changed"], 8);
        assert_eq!(report["peer_flip_origin_identical"], 8);
    }

    #[test]
    fn all_architectures_recipes_and_counterfactuals_hold() {
        let (dk, ek) = recipient_keys();
        for arch in ARCHITECTURES {
            for recipe in RECIPES {
                let a = execute_encaps(&dk, &ek, arch, recipe, 1000, 1000, true);
                let b = execute_encaps(&dk, &ek, arch, recipe, 1001, 1000, false);
                assert!(a.agreement_ok && b.agreement_ok);
                let o_f = a.origin_output_sha256 != b.origin_output_sha256;
                let p_f = a.peer_output_sha256 != b.peer_output_sha256;
                let w_f = a.wire_output_sha256 != b.wire_output_sha256;
                let s_f = a.secret_output_sha256 != b.secret_output_sha256;

                let expected = match (arch, recipe) {
                    (_, "r0_nominal") => (true, true, true, true),
                    ("A0_SHARED" | "A1_LABEL_ONLY" | "A2_GLOBAL_SPLIT_SHAM", _) => {
                        (false, false, false, false)
                    }
                    ("A3_ROLE_ROUTED", "r1_origin_rollback" | "r2_origin_and_context_rollback") => {
                        (false, true, true, true)
                    }
                    ("A3_ROLE_ROUTED", "r3_peer_only_rollback") => (true, false, true, true),
                    ("A3_ROLE_ROUTED", "r4_dual_state_rollback") => (false, false, false, false),
                    ("A4_HEDGED", "r2_origin_and_context_rollback") => (false, false, false, false),
                    ("A4_HEDGED", _) => (true, true, true, true),
                    _ => unreachable!(),
                };
                assert_eq!((o_f, p_f, w_f, s_f), expected, "mismatch on {arch}/{recipe}");
            }

            // Suite B: Direct counterfactual peer noninterference under R_o
            let base = execute_encaps(&dk, &ek, arch, "r0_nominal", 1001, 1000, false);
            let cf_o = execute_encaps(&dk, &ek, arch, "r1_origin_rollback", 1001, 1000, false);
            assert_ne!(base.origin_output_sha256, cf_o.origin_output_sha256);
            if arch == "A3_ROLE_ROUTED" {
                assert_eq!(base.peer_input_sha256, cf_o.peer_input_sha256);
                assert_eq!(base.peer_output_sha256, cf_o.peer_output_sha256);
            } else {
                assert_ne!(base.peer_input_sha256, cf_o.peer_input_sha256);
                assert_ne!(base.peer_output_sha256, cf_o.peer_output_sha256);
            }

            // Symmetric Suite B under R_p
            let cf_p = execute_encaps(&dk, &ek, arch, "r3_peer_only_rollback", 1001, 1000, false);
            assert_ne!(base.peer_output_sha256, cf_p.peer_output_sha256);
            if arch == "A3_ROLE_ROUTED" {
                assert_eq!(base.origin_input_sha256, cf_p.origin_input_sha256);
                assert_eq!(base.origin_output_sha256, cf_p.origin_output_sha256);
            } else {
                assert_ne!(base.origin_input_sha256, cf_p.origin_input_sha256);
                assert_ne!(base.origin_output_sha256, cf_p.origin_output_sha256);
            }
        }
    }
}
