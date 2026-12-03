# NovaSlim

> Sub-kilobyte transparent proofs for on-chain verification. No trusted setup. No curve cycle.

NovaSlim is a **Nova-family IVC** proof system: it folds a chain of identical step
circuits into one relaxed-R1CS accumulator and compresses that accumulator with a
transparent sumcheck argument. The result is a **~0.4–1.0 KiB slim proof** that
verifies on-chain in sub-millisecond time using only native field arithmetic — no
pairings, no trusted setup, no proving/verifying key, and no second curve.

The full on-chain payload is **~1.0–3.5 KiB** for Pedersen and Hash,
**~8.6–32 KiB** for Module-SIS, and **~10–12 KiB** for SIS `m = 128`.

The same code base supports **six elliptic curves** and several commitment
schemes (Pedersen, SIS/Ajtai, Hash, and an experimental Module-SIS), selectable
at runtime. Pick the curve/commitment pair that matches your chain and adversary
model.

The design and construction are described in the accompanying article
[`article.pdf`](article.pdf).

## The uses

NovaSlim's sweet spot is **public-witness computation with very small on-chain
proofs**. It is **not zero-knowledge**: proofs can reveal information about the
witness/execution trace, so it must not be used where that witness is secret.

Good contexts:

- **Public state-transition / rollup / IVC proofs** — validity proofs where the
  transaction or state data is already public, not confidential.
- **Proof aggregation / batch verification** — compress many public statements,
  signatures, or attestations into one small on-chain proof.
- **Light clients, bridges, checkpoint attestations** — proving headers, state, or
  consensus checkpoints where the data is public.
- **Disclosed-seed key-derivation audits** — proving a wallet/key was derived
  correctly after the seed or signing scalar is intentionally disclosed.
- **Post-Q-day fund recovery** — only once classical signatures are disabled and the
  signing scalar may be public, so the non-ZK proof has nothing left to hide.
- **On-chain verifier and proof-format R&D** — Plutus V3 cost benchmarking,
  witness-format design, and end-to-end proof plumbing for future backends.
- **PQ commitment/folding research** — SIS/Hash/Module-SIS commitments, Level-1/Level-2
  decider work, and soundness improvements.
- **Trusted-prover or validity-only attestations** — where the prover is trusted or
  the witness is public, so non-ZK is acceptable.
- **Future private systems only after adding ZK** — via NovaBlindFold-style blinding
  or an outer ZK layer; the current sub-KiB size/prover figures would not survive
  unchanged.

Not suitable for private signing, confidential transactions, private rollups, or any
adversarial-verifier setting where the witness must stay secret.

## Disclaimer

This project is in an **experimental stage**. It has **not been audited** and
should be used **at your own risk**. While the author strives to make it correct
to the best of his knowledge and skill, no warranty of correctness or security
is provided.

## What it does

A long computation is split into `N` identical step circuits, each proving
`state_{i+1} = f(step_i, state_i)`. The pipeline has four phases:

```
nova-slim params   → inspect a step circuit (n_pub_in must equal n_pub_out)
nova-slim fold     → NIFS-fold N step witnesses into one O(1) bundle
nova-slim compress → sumcheck compression (--slim for the on-chain variant)
nova-slim verify   → check bundle + proof
```

Folding is **off-circuit**: the prover runs the NIFS fold, so no curve cycle and
no in-circuit verification are required. Everything is transparent — only the
step circuit and its witnesses are needed.

## End-to-end example (VRF on BLS12-381)

This is the same circuit, field, and pipeline used by the CI equivalence script
and by [`cardano/cip197/E2E.md`](cardano/cip197/E2E.md). BLS12-381 is the field
Cardano uses on-chain, so the resulting proofs are directly verifiable by the
Aiken validator in `cardano/nova-slim-verifier/`.

Prerequisites: Rust, [circom](https://github.com/iden3/circom),
[snarkjs](https://github.com/iden3/snarkjs), Node.js, Python 3.

```bash
# 1. Build the CLI
cargo build --release --manifest-path cli/Cargo.toml
NOVA=cli/target/release/nova-slim

# 2. Compile the step circuit (BLS12-381 scalar field, same as Cardano Plutus V3)
circom --prime bls12381 \
  -l circom/Ed25519Verify/node_modules/circomlib/circuits \
  -l . \
  circom/VRF/vrf_verify_nova.circom \
  --r1cs --wasm --sym

# 3. Generate step witnesses (5 steps here; use any N ≥ 1)
python3 benchmarks/gen_vrf_witnesses.py \
  --wasm vrf_verify_nova_js/vrf_verify_nova.wasm \
  --steps 5 --dir poc_witnesses

# 4. Inspect the circuit
$NOVA params --curve bls12-381 --circuit vrf_verify_nova.r1cs

# 5. Fold N steps into one constant-size bundle
$NOVA fold --curve bls12-381 --commitment sis --sis-param 128 \
  --circuit vrf_verify_nova.r1cs --steps poc_witnesses/ \
  --out vrf.ivc.cbor

# 6a. Slim proof — on-chain payload (~0.4 KiB)
$NOVA compress --slim --curve bls12-381 --commitment sis --sis-param 128 \
  --circuit vrf_verify_nova.r1cs --steps poc_witnesses/ \
  --out vrf_slim.cbor
$NOVA verify --curve bls12-381 --commitment sis --sis-param 128 \
  --ivc vrf.ivc.cbor --slim-proof vrf_slim.cbor

# 6b. Full sumcheck proof — off-chain audit (~9–10 KiB)
$NOVA compress --curve bls12-381 --commitment sis --sis-param 128 \
  --circuit vrf_verify_nova.r1cs --steps poc_witnesses/ \
  --out vrf_full.cbor
$NOVA verify --curve bls12-381 --commitment sis --sis-param 128 \
  --ivc vrf.ivc.cbor --sumcheck-proof vrf_full.cbor
```

Swap `--commitment sis --sis-param 128` for `--commitment pedersen` or
`--commitment hash` without changing the pipeline.

## Proof modes

All modes are produced by `nova-slim compress` and consumed by `nova-slim verify`.
They form a size-vs-guarantee ladder.

| Mode | `compress` | `verify` | Proof content | Size / notes |
|---|---|---|---|---|
| **slim** | `--slim` | `--slim-proof` | sumcheck transcript only | ~0.4 KiB on-chain |
| **full sumcheck** | default | `--sumcheck-proof` | sumcheck + HashPC truth-table openings | audit-grade; size scales with `n_constraints` |
| **level-1** | `--level1` | `--level1-proof` | degree-2 sumcheck + openings + final-claim-zero + fold-log audit | ~1.7 KiB in Aiken on-chain format; Rust artifact includes fold-log |
| **level-1 + norm-range** | `--level1 --norm-range` | `--level1-proof --norm-range --circuit --steps` | level-1 + per-step range certs | ~34 KiB |
| **level-1 + norm-jl** | `--level1 --norm-jl` | `--level1-proof --norm-jl --circuit --steps` | level-1 + per-step JL certs | ~42 KiB |

- **slim** is sound in the **batch-proving model** (the prover is trusted during
  folding). It does not open the witness/error or verify the fold chain.
- **level-1** closes the free-`E` attack: it asserts the MLE-of-product residual
  vanishes and verifies circuit-backed PCS openings when `--circuit` is supplied.
- **norm-range / norm-jl** add audit-only per-step witness-shortness certificates;
  verification re-folds the chain and cross-checks the carried record.

Concrete post-quantum security for the SIS/Hash instantiations is **conjectured**;
Pedersen is classical-only. The experimental **Module-SIS** commitment upgrades
the concrete PQ label to **"standard-assumption (tight)"** (Ajtai
worst-case→average-case reduction), selectable via
`--commitment module-sis --module-sis-params <idx>`.

## Layout

| Path | What |
|---|---|
| `cli/` | The `nova-slim` command-line interface ([README](cli/README.md)) |
| `prover/` | Core library: R1CS, NIFS folding, sumcheck, commitments ([README](prover/README.md)) |
| `circom/` | Step circuits: Ed25519, SHA-256, VRF, Poseidon |
| `cardano/cip197/` | CIP-197 PoC and end-to-end walkthrough ([README](cardano/cip197/README.md), [E2E.md](cardano/cip197/E2E.md)) |
| `cardano/nova-slim-verifier/` | Aiken on-chain verifier (Plutus V3) |
| `benchmarks/` | Benchmark harness over real circom circuits |

## Supported curves and commitments

**Curves:** BLS12-381, BN254, Pallas, Vesta, Grumpkin, Bandersnatch.

**Commitment schemes:**

| Scheme | CLI flag | Security | Notes |
|---|---|---|---|
| Pedersen | `--commitment pedersen` | Classical (DLP) | Default; MSM-based |
| SIS/Ajtai | `--commitment sis --sis-param <m>` | Conjectured PQ | Fast matrix–vector fold |
| Hash | `--commitment hash` | Conjectured PQ | Blake2b-derived matrix entries |
| Module-SIS | `--commitment module-sis --module-sis-params <idx>` | Standard-assumption (tight) | Experimental; ring-domain folding |

## Testing

```bash
# Library tests
cargo test --release --manifest-path prover/Cargo.toml

# CLI integration tests (includes real-circuit end-to-end flows)
cargo test --release --manifest-path cli/Cargo.toml

# Aiken verifier
cd cardano/nova-slim-verifier
aiken check
aiken build

# CIP-197 equivalence (requires circom + snarkjs)
bash cardano/cip197/scripts/e2e_equivalence.sh 5
```

Use `--release`: debug builds are impractically slow on the real 7,724-constraint
step circuits.

## Benchmarks (snapshot)

Measured on a 4-core Intel i7-7500U @ 2.7 GHz, 31 GiB RAM, release builds.

| Circuit | Curve | Constraints | Steps | Slim proof | Slim verify |
|---|---|---|---|---|---|
| `vrf_verify_nova` | bls12-381 | 9 | 254 | **0.4 KiB** | **0.2 ms** |
| `ed25519_verify_nova` | bls12-381 | 7,724 | 255 | ~1.0 KiB | ~0.7 ms |
| `sha256_step_small_nova` | bls12-381 | 31,584 | — | ~0.8 KiB | ~0.6 ms |
| `sha256_step_big_nova` | bls12-381 | 58,973 | — | ~1.0 KiB | ~1.0 ms |

The slim proof size depends on `k = log2 n_constraints`, not on step count. The
level-1 proof is ~1.7 KiB CBOR and verifies in ~60 ms. The Plutus V3 on-chain
footprint is at most 7% of Cardano's per-transaction ExUnits budget.

Run `python3 benchmarks/run_benchmarks.py` to reproduce all numbers.

## Security

- **Classical:** Pedersen is secure under DLP against classical adversaries.
- **Post-quantum:** SIS/Hash commitments are conjectured PQ; the protocol-level
  QROM analysis is proved conditional on flagged ideal-primitive assumptions.
  Module-SIS upgrades the concrete label to "standard-assumption (tight)".
- **Audit trail:** the full sumcheck proof (off-chain) reconstructs the witness
  and can be checked against the slim proof's commitment hashes.

Because the fully untrusted single-instance verifier gap is closed only at
level-1 (and norm modes for SIS/Hash), NovaSlim is best positioned as a
**fund-recovery mechanism** — verified by a Plutus contract once classical
signatures are disabled on Cardano — rather than as a day-to-day signing scheme.

## Roadmap

Implemented (v0.3.0): slim/full/level-1 proofs, six curves, Pedersen/SIS/Hash
commitments, experimental Module-SIS commitment, Aiken on-chain verifier,
CIP-197 equivalence, fold re-verification, audit-only norm certificates, native
MSM backend.

See [`SUMMARY.md`](SUMMARY.md) for a concise feature map and
[`ChangeLog.txt`](ChangeLog.txt) for release history.

## License

Apache-2.0 — Copyright 2026 Paweł Jakubas
