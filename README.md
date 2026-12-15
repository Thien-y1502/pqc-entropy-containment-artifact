# Entropy-State Fault Containment in Hybrid and Dual Post-Quantum Key Establishment

**Public Reproducibility Code, Benchmark Datasets, External Production Library Audits, Kernel Cloning Testbed, and Pure-Vector Figure Artifact**

This repository contains the complete reproducible evaluation code, Docker build specifications, empirical datasets, SHA-256 integrity manifests, and pure-vector figure generation pipelines for both the baseline (`v1.0.0`) and extended (`q1_upgrade_v2/`) evaluations accompanying the manuscript.

## Repository Structure

### 1. Original Baseline Evaluation (`v1.0.0`)
- `src/`, `docker/`, `runners/`, `contracts/`, `scripts/` — Baseline Go TLS ClientHello, RustCrypto X-Wing, and liboqs ML-KEM-768 + HQC-3 containers, matched-pair harness, and process-level paired cost benchmark (3,600 observations across 40 complete randomized blocks).
- `experiments/`, `results/`, `figures_studio/` — Baseline matched-pair records, statistical analysis outputs, and original figure scripts.
- `SHA256SUMS.txt` & `MANIFEST.sha256` — Baseline SHA-256 integrity manifests.

### 2. Extended Evaluation (`q1_upgrade_v2/`)
The extended evaluation expands the framework across six technical dimensions:
- **Full Go 1.24.13 TLS 1.3 Client & Server Handshakes (`q1_upgrade_v2/code_core/go/`):** Complete authenticated TLS 1.3 `X25519MLKEM768` handshakes over `net.Pipe()` with 32-byte `ExportKeyingMaterial` verification (100% Client==Server agreement), automated 1-byte differential role-perturbation checks, and the stock Go 1.24.13 server-side `tls.Config.Rand` bypass audit (`crypto/tls/handshake_server_tls13.go:284`).
- **Complete 5-Architecture × 5-Recipe Decision Surface (`q1_upgrade_v2/results/pillars_1_3/`):** 1,600 matched pairs across four core paths (`Go TLS 1.3 Client`, `Go TLS 1.3 Server`, `RustCrypto X-Wing 0.1.1`, `liboqs 0.16.0 ML-KEM-768 + HQC-3` with RFC 5869 HKDF-SHA256) spanning all four separated observables (`Origin`, `Peer`, `Wire`, `Derived Secret`) with 800/800 bit-identical SHA-256 replay parity and 100% honest key agreement.
- **Bidirectional Direct Counterfactual Noninterference (`q1_upgrade_v2/results/pillars_1_3/suite_b_*`):** 320 direct counterfactual pairs proving that only the reached role-routed topology (`A3`) satisfies input-and-output noninterference in both origin-rollback and peer-rollback directions (64/64 pairs vs. 0/256 for `A0`, `A1`, `A2`, `A4`).
- **Independent External Production Library Audits (`q1_upgrade_v2/code_external_and_fork/openssl35/` & `circl/`):**
  - **OpenSSL 3.5.10** (128 pairs, 256 handshakes, 100% decapsulation): demonstrates `OSSL-ShamOverride` default-context fallback, single-`OSSL_LIB_CTX` coupling inside native `mlx_kem_encapsulate` (`X25519MLKEM768`), and full containment under explicit `OSSL-IsolatedLibCtx`.
  - **Cloudflare CIRCL 1.6.5** (160 pairs, 320 handshakes, 100% decapsulation + full clamping-safe `0x38` byte-sweep perturbation): exposes `CIRCL-UnreachedWrapper` global `crypto/rand.Reader` fallback and the `CIRCL-HybridShakeCoupled` SHAKE256 false-positive freshness trap (32/32 bytes coupled; caught at 0/8 by direct noninterference) versus clean 64-byte seed isolation on `circl/kem/xwing` (`CIRCL-RoleSplitSeed`).
- **Real Linux Kernel `fork(2)` + `MADV_WIPEONFORK` Testbed (`q1_upgrade_v2/code_external_and_fork/linux_fork/`):** 48 real twin-child `fork(2)` pairs (96 child processes) on Linux 6.18.58.1 linked against OpenSSL 3.5.10, measuring automatic kernel page zeroing, `getrandom(2)` reseeding, four-observable freshness across `S1`/`S2`/`S3`, honest server decapsulation (96/96), and per-child monotonic latency.
- **Fail-Closed Pure-Vector Figure Studio (`q1_upgrade_v2/figures_studio/`):** `generate_all_figures.py` and byte-identical `fig1.pdf`–`fig7.pdf` (native 7.16 in IEEEtran two-column width, 100% vector PDF with zero embedded raster images).
- **Integrity Manifest (`q1_upgrade_v2/SHA256SUMS.txt`):** SHA-256 digests covering every code, data, and figure file in `q1_upgrade_v2/`.

## Quick CPU Start (scikit-learn / NumPy / SciPy — No PyTorch Required)

All Go 1.24.13, RustCrypto X-Wing, liboqs, OpenSSL 3.5.10, Cloudflare CIRCL, C/Linux `fork(2)`, and Docker harnesses remain intact for end-to-end containerized execution. To run fast offline verification of all archived 1,600-pair Suite A, 320-pair Suite B noninterference, external-library (OpenSSL / CIRCL), 96-process Linux `fork(2)`, and paired process-cost outputs—including `scikit-learn` confusion-matrix oracle separation and exact Fisher/Wilcoxon diagnostics—with zero Docker, Go, Rust, or PyTorch dependencies:

```bash
pip install -r requirements_cpu.txt
py -3.12 run_sklearn_repro.py
```

Verified summaries and diagnostic plots are saved to `outputs_cpu/` in under 5 seconds.

## Quick Verification (Extended Artifact)

Install Python dependencies (`matplotlib`, `numpy`, `pymupdf`) and verify all recorded empirical digests and figures directly:

```bash
# 1. Verify all SHA-256 checksums inside q1_upgrade_v2/
cd q1_upgrade_v2
sha256sum -c SHA256SUMS.txt

# 2. Run independent adversarial audit of core matrices, counterfactual pairs, and cost hashes
python3 code_core/audit_outputs_pillars_1_3.py

# 3. Regenerate all 7 pure-vector IEEE figures directly from CSV/JSON results
python3 figures_studio/generate_all_figures.py
```

To rebuild and re-execute the containerized cryptographic workers from scratch, use the pinned Dockerfiles under `q1_upgrade_v2/code_core/` and `q1_upgrade_v2/code_external_and_fork/`.

## Citation & License

Released under the [MIT License](LICENSE). See `CITATION.cff` and `.zenodo.json` for structured citation metadata. Deterministic test RNG interfaces in this repository are strictly for reproducible fault-containment evaluation and must never be used for production key generation.
