# Executed results

## Scientific status

Both the original baseline evaluation (`v1.0.0`) and the extended evaluation (`q1_upgrade_v2/`, `v2.0.0`) are complete and verified within their declared artifact boundaries.

## Extended evaluation (`q1_upgrade_v2/`, v2.0.0 — matching revised manuscript)

### 1. Core five-by-five four-observable decision surface (`1,600` matched pairs)
Evaluated across four complete paths—**Go 1.24.13 TLS 1.3 Client**, **Go 1.24.13 TLS 1.3 Server**, **RustCrypto X-Wing 0.1.1**, and **liboqs 0.16.0 ML-KEM-768 + HQC-3 (HKDF-SHA256)**—across all 5 architectures (`A0`–`A4`), 5 rollback recipes ($r_0$ nominal, $r_1$ origin RB, $r_2$ origin+ctx RB, $r_3$ symmetric peer RB, $r_4$ dual-state RB), 8 pairs per cell, and primary + independently permuted replay schedules:
- **Honest key agreement / decapsulation:** `1,600 / 1,600` (`100%`).
- **Bit-for-bit primary vs. replay SHA-256 parity:** `800 / 800` (`100%`).
- **Four separated observables `(Origin, Peer, Wire, Derived Secret)`:**
  - `A0`, `A1`, `A2`: `(8,8,8,8)` under $r_0$; `(0,0,0,0)` under $r_1, r_2, r_3, r_4$.
  - `A3` (reached role-routed): `(8,8,8,8)` under $r_0$; `(0,8,8,8)` under $r_1, r_2$; `(8,0,8,8)` under $r_3$; `(0,0,0,0)` under $r_4$ (honest dual-reset collapse).
  - `A4` (context-hedged): `(8,8,8,8)` under $r_0, r_1, r_3, r_4$; `(0,0,0,0)` under $r_2$.

### 2. Bidirectional direct counterfactual noninterference (`320` pairs) and 1-byte role purity
- Across 320 direct same-trial counterfactual pairs (4 paths × 2 rollback directions $\mathcal{R}_o, \mathcal{R}_p$ × 5 architectures × 8 pairs), only **`A3`** achieved bit-for-bit protected-role input and output invariance (**`64 / 64`**), whereas `A0`, `A1`, `A2`, and `A4` all scored **`0 / 256`**.
- Clamping-safe 1-byte differential perturbation checks (interior bytes 1–30 in Go; XOR mask `0x38` on bits 3–5 in CIRCL) confirmed `8/8` role purity on all five core paths and `64/64` role-pure seed bytes on CIRCL X-Wing (`0–31` ML-KEM-768, `32–63` X25519) versus `32/32` cross-coupled seed bytes on CIRCL hybrid `X25519MLKEM768` (internal SHAKE256 expansion).

### 3. Independent external production library audits (`288` pairs)
- **Unmodified OpenSSL 3.5.10** (`128` pairs, `256 / 256` decapsulations): `OSSL-Shared`, `OSSL-ShamOverride` (null-context silent fallback), and `OSSL-NativeHybrid` (single-`OSSL_LIB_CTX` coupling) scored `0/8` direct peer invariance under $r_1$; only explicit **`OSSL-IsolatedLibCtx`** achieved `8/8` bidirectional direct invariance and `8/8` peer-context reach.
- **Unmodified Cloudflare CIRCL 1.6.5** (`160` pairs, `320 / 320` decapsulations): `CIRCL-UnreachedWrapper` fell back to global `crypto/rand.Reader` (`0/8`); `CIRCL-HybridShakeCoupled` triggered an `8/8` naive pairwise freshness trap yet failed direct noninterference at `0/8`; **`CIRCL-RoleSplitSeed`** on CIRCL X-Wing passed `8/8` bidirectionally.
- **Stock Go 1.24.13 TLS 1.3 Server:** uncovered an upstream bypass at line 284 of the TLS 1.3 server handshake handler where server ML-KEM-768 encapsulation bypasses `tls.Config.Rand` via OS randomness while X25519 still reads `tls.Config.Rand`.

### 4. Real Linux 6.18.58.1 kernel process-cloning testbed (`48` twin-child pairs = `96` child processes)
Linked directly against OpenSSL 3.5.10 (`96 / 96` honest server decapsulations):
- `S1` (unprotected clone): `0/16` fresh across Origin, Peer, Wire, and HKDF secret (mean `2,032.8 us`, range `1,772.9–2,782.5 us`).
- `S2` (peer page protected with `MADV_WIPEONFORK` + kernel reseed): `0/16` origin fresh, **`16/16`** Peer, Wire, and HKDF secret fresh (mean `2,017.4 us`, range `1,850.8–3,985.5 us`, exact Fisher $p = 3.3 \times 10^{-9}$).
- `S3` (both pages protected): **`16/16`** fresh across all four observables (mean `2,812.9 us`, range `1,937.6–4,672.1 us`).

---

## Baseline functional confirmation (`v1.0.0`)

Every count is `freshness preserved / 8 matched pairs`; the baseline table was identical
in Go TLS, RustCrypto X-Wing, and liboqs dual-PQC, in both primary and replay
execution (`360` primary + `360` replay units).

| Architecture | Recipe | Origin | Peer | Combined |
|---|---|---:|---:|---:|
| A0 shared | nominal | 8/8 | 8/8 | 8/8 |
| A0 shared | RNG reuse | 0/8 | 0/8 | 0/8 |
| A0 shared | RNG + context reuse | 0/8 | 0/8 | 0/8 |
| A1 label only | nominal | 8/8 | 8/8 | 8/8 |
| A1 label only | RNG reuse | 0/8 | 0/8 | 0/8 |
| A1 label only | RNG + context reuse | 0/8 | 0/8 | 0/8 |
| A2 unreachable split | nominal | 8/8 | 8/8 | 8/8 |
| A2 unreachable split | RNG reuse | 0/8 | 0/8 | 0/8 |
| A2 unreachable split | RNG + context reuse | 0/8 | 0/8 | 0/8 |
| A3 role routed | nominal | 8/8 | 8/8 | 8/8 |
| A3 role routed | RNG reuse | 0/8 | 8/8 | 8/8 |
| A3 role routed | RNG + context reuse | 0/8 | 8/8 | 8/8 |
| A4 hedge | nominal | 8/8 | 8/8 | 8/8 |
| A4 hedge | RNG reuse | 8/8 | 8/8 | 8/8 |
| A4 hedge | RNG + context reuse | 8/8 | 8/8 | 8/8 |

## Process-level cost characterization (`3,600` observations)

Measured across 40 randomized complete blocks per implementation and phase (6 × 40 × 15 = 3,600 runs plus 180 warmup runs). Ratios below are paired medians for the nominal recipe; brackets are 95% percentile-bootstrap intervals over complete blocks (10,000 resamples).

### Wall-time ratio relative to A0

| Implementation | Phase | A3/A0 | A4/A0 |
|---|---|---:|---:|
| Go TLS | primary | 0.970 [0.932, 1.031] | 1.017 [0.972, 1.068] |
| Go TLS | replay | 0.966 [0.930, 1.014] | 1.022 [0.972, 1.051] |
| RustCrypto X-Wing | primary | 0.992 [0.928, 1.038] | 1.042 [0.951, 1.091] |
| RustCrypto X-Wing | replay | 0.989 [0.906, 1.028] | 0.953 [0.931, 1.010] |
| liboqs dual-PQC | primary | 0.998 [0.935, 1.036] | 0.995 [0.966, 1.006] |
| liboqs dual-PQC | replay | 1.001 [0.997, 1.027] | 0.997 [0.988, 1.007] |

### Child-CPU-time ratio relative to A0

| Implementation | Phase | A3/A0 | A4/A0 |
|---|---|---:|---:|
| Go TLS | primary | 0.993 [0.923, 1.037] | 1.043 [0.984, 1.098] |
| Go TLS | replay | 0.960 [0.940, 1.005] | 1.020 [0.975, 1.043] |
| RustCrypto X-Wing | primary | 0.994 [0.893, 1.054] | 1.043 [0.937, 1.101] |
| RustCrypto X-Wing | replay | 0.974 [0.893, 1.020] | 0.958 [0.916, 1.018] |
| liboqs dual-PQC | primary | 0.999 [0.990, 1.011] | 1.000 [0.989, 1.011] |
| liboqs dual-PQC | replay | 1.000 [0.993, 1.005] | 0.997 [0.988, 1.004] |

All fixed nominal peak-RSS paired medians were `1.000 [1.000, 1.000]` relative to `A0`. Across all 36 nominal intervals (wall time, child CPU time, and peak RSS), every interval spanned `[0.893, 1.101]` and included `1.0`, indicating no statistically resolved directional process overhead rather than formal equivalence.

Complete values are in `results/performance-analysis/cell_summary.csv`, `results/performance-analysis/paired_contrasts.csv`, and `q1_upgrade_v2/results/`.
