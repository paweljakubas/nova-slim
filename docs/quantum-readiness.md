# Cardano quantum readiness

Last updated: 2026-12-04

## Executive summary

- The quantum-exposed surface is concentrated in **256-bit ECC and pairings**: Ed25519 keys/witnesses, ECVRF, KES, BLS12-381, secp256k1 ECDSA/Schnorr in Plutus, and EC/pairing ZK wrappers. Hashes are Grover-weakened, not Shor-broken. [Areas affected](#1-areas-affected)
- Two CIPs are in flight: **CIP-0197** is a ZK bridge for existing BIP32-Ed25519 keys; **CIP-0206** adds ML-DSA/SLH-DSA Plutus verification builtins. Neither is a complete PQ wallet standard. [Measures](#2-measures-in-flight)
- **CPS-0030** maps settlement-layer work; **CPS-0027** motivates PQ script signatures. The IO Research plan adds agility-led migration, PQ-VRF, history protection, and coin-migration governance. [Measures](#2-measures-in-flight)
- The Dec 2026 NSA/CISA/ONCD advisory makes 256-bit ECC/pairings an **immediate** migration item: put `X25519MLKEM768` at the edge soon, inventory all crypto, triage long-lived secrets, and make algorithms swappable. [Advisory actions](#3-advisory-actions)
- Missing standards and decisions: PQ HD derivation/addresses, native-script/CIP-1854 PQ policy, Byron/legacy recovery, PQ VRF/KES/aggregates, end-to-end PQ+ZK verification, migration window, deprecation and custody handling. [Open decisions](#4-open-decisions)

---

## 1. Areas affected

| Area | Cryptography | Exposure | Priority |
|---|---|---|---|
| Wallets and keys | Ed25519; BIP32-Ed25519; mnemonic/HMAC-SHA512 | Shor recovers signing keys from public keys; derivation is Grover-weakened, not the primary break | Immediate |
| Ledger credentials | Payment, stake, governance/DRep/CC, SPO cold and op certs, Byron addresses, native scripts/CIP-1854 | Ed25519 authorization and key hashes across spending, delegation, governance and pool operations | Immediate |
| Consensus | ECVRF, KES | Shor breaks leader-schedule privacy/randomness and KES forward security from old opcerts | Immediate |
| Aggregates | BLS12-381 in Mithril, Leios/Peras | Pairing assumption breaks; certificates and Mithril proofs can be forged | Immediate |
| Plutus scripts | Ed25519, secp256k1 ECDSA/Schnorr, BLS12-381 pairings, `expModInteger` | Existing script verifiers are ECC/pairing-dependent; `expModInteger` inherits the scheme it implements | Immediate |
| ZK systems | EC/pairing verifiers, BN254/BLS12-381 wrappers, KZG | A PQ statement is not PQ if the verifier/wrapper is ECC or pairing-based | Immediate |
| Transport and operations | TLS/X25519, PKI, SSH, HSM/firmware, vendor SDKs | Same 256-bit ECC class where present; not assessed by the ledger CIPs | Immediate inventory |
| Hashes | Blake2b, SHA-2/SHA-3, Keccak, RIPEMD-160, HMAC/KDFs | Grover reduces margins; no Shor break. 224-bit hashes have less margin | Next: parameter review |

Scope note: bridges, sidechains, wallet storage encryption and hardware-wallet firmware are integration surfaces, not ledger primitives. They still need their own inventory and migration plans.

---

## 2. Measures in flight

| Measure | State | Next |
|---|---|---|
| [CIP-0197 / PR #1242](https://github.com/cardano-foundation/CIPs/pull/1242) — ZK proof of knowledge of BIP32-Ed25519 seed/keys | Designed; opt-in bridge for existing keys, addresses and CIP-1854 credentials | Phase 1 off-chain proofs; Phase 2/2b need a PQ+ZK backend and sound decider. NovaSlim is non-ZK recovery only, not private signing |
| [CIP-0206 / PR #1300](https://github.com/cardano-foundation/CIPs/pull/1300) — ML-DSA/SLH-DSA Plutus verification builtins | Specified with versioned scheme IDs, test vectors and reference implementation | Hard fork, cost model, wallet adoption. Does not define PQ HD derivation, addresses, native-script policy or replace old builtins |
| [CPS-0027](https://github.com/cardano-foundation/CIPs/blob/master/CPS-0027/README.md) — Plutus PQ signatures | Problem statement; motivates CIP-0206 | Keep ML-DSA, FN-DSA, SLH-DSA, SQIsign and other candidates under agility review |
| [CPS-0030](https://github.com/cardano-foundation/CIPs/blob/master/CPS-0030/README.md) — settlement-layer quantum plan | Problem statement; priority Ed25519 → VRF → KES; also BLS aggregates and EC ZK | Choose and benchmark PQ VRF/KES/aggregate designs; protect history across protocol migration |
| IO Research plan — Cardano’s Post-Quantum Plan | High-level strategy: Ledger State and Consensus Backbone as separate modular programs | Community agreement → benchmarked CIP designs → hybrid era; port consensus proof to quantum attacker model; anchor classical-era history in PQ proofs |

---

## 3. Advisory actions

The [NSA/CISA/ONCD advisory](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), read with [Filippo Valsorda’s analysis](https://words.filippo.io/nsa-advisory/), signals an AI-assisted classical threat to 256-bit ECC and ~256-bit prime-order pairings. BLS12-381 has a 255-bit subgroup order. Move to ML-KEM/ML-DSA now; RSA-3072/P-384 are only stopgaps.

Evidence status: [Schneier](https://www.schneier.com/blog/archives/2026/12/nsa-urging-transition-to-post-quantum-cryptography.html) reads the priority list as a likely loss of confidence in 256-bit ECC, including P-256/X25519/Ed25519 and pairings, and notes claims that P-256 may be “broken” in the cryptographer’s sense of weaker than expected, not a demonstrated practical exploit. [CISA](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities) says recent SI advances are not an immediate widespread threat; [NIST](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) remains confident in its PQC standards while planning a more aggressive deprecation timeline. Treat this as urgent migration and crypto-agility work, not proof of a public practical break or a reason to replace NIST PQC with unreviewed schemes.

**Immediate — soon**

1. Enable `X25519MLKEM768` at internet-facing TLS termination: wallet backends, explorers, dApp gateways, CI/artifact/CDN. Verify node and peer transport; do not assume it is PQ-safe.
2. Run coding-agent sweeps across every repo — node, wallet, db-sync, CLI, Plutus, `bls`, Mithril, infra and vendor SDKs — for `Ed25519`, `secp256k1`, `ECDSA/ECDH`, `X25519`, `P-256`, BLS12-381/BN254, RSA, SSH, PKI/TLS, HSM, mnemonics and KDFs. Produce one owner + expiry + algorithm register.
   - **Rust code:** check with `cargo-cryptolint --policy cnsa-2.0 --recommendations cnsa-2.0 --no-fail` (install with `cargo install cargo-cryptolint`). Drop `--no-fail` in CI after the baseline is triaged. It covers Rust source only; keep separate sweeps for Haskell/TypeScript/Go, PKI/SSH/HSM and vendor SDKs.
3. Triage long-lived secrets by lifetime × public exposure × blast radius: stake-pool cold keys, genesis/root/DRep/CC keys, Mithril/aggregation keys, HSM and CI deploy keys, wallet mnemonics/backups. Rotate or upgrade roots before short-lived sessions.
4. Freeze new dependence on 256-bit ECC/pairings. Version and negotiate algorithms everywhere; CIP-0206’s scheme ID is the pattern to follow. Swapping ML-KEM or a PQ signature must be configuration, not a multi-year rewrite.

**Next**

5. Move auth roots and code signing to ML-DSA; use RSA-3072/P-384 only where ML-DSA is unavailable.
6. Replace Cardano’s ECC/pairing primitives per [Areas affected](#1-areas-affected): PQ VRF, PQ KES, PQ aggregates, PQ script verification, end-to-end PQ ZK.
7. Decide migration window, deprecation schedule, support for users who cannot recover/prove seeds, and treatment of inactive/lost/institutional-custody accounts.

---

## 4. Open decisions

- PQ HD derivation and address standard for new wallets.
- PQ native-script/CIP-1854 policy, and confirmation of how CIP-0197 covers existing multisig credentials.
- Explicit recovery path for Byron/legacy UTxOs.
- Selected PQ VRF, KES and aggregate-signature designs; consensus proof port to a quantum attacker model.
- End-to-end PQ ZK backend for private on-chain verification; sound decider for non-ZK recovery.
- Governance decisions on migration window, classical-signature deprecation, inactive accounts and custody support.

---

## 5. References

- [CIP-0197 / PR #1242](https://github.com/cardano-foundation/CIPs/pull/1242)
- [CIP-0206 / PR #1300](https://github.com/cardano-foundation/CIPs/pull/1300)
- [CPS-0027](https://github.com/cardano-foundation/CIPs/blob/master/CPS-0027/README.md), [CPS-0030](https://github.com/cardano-foundation/CIPs/blob/master/CPS-0030/README.md)
- IO Research — Cardano’s Post-Quantum Plan: A High-Level Overview (local PDF)
- [NSA/CISA/ONCD advisory](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF); [Filippo Valsorda analysis](https://words.filippo.io/nsa-advisory/); [Schneier analysis](https://www.schneier.com/blog/archives/2026/12/nsa-urging-transition-to-post-quantum-cryptography.html); [CISA statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities); [NIST statement](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)
- [Crypto agility in ledger protocols — 2020/887](https://eprint.iacr.org/2020/887); [retroactive history protection — 2022/1367](https://eprint.iacr.org/2022/1367); [PQ readiness in EdDSA chains — 2025/1368](https://eprint.iacr.org/2025/1368)
- [ZKPoSP — 2026/1508](https://eprint.iacr.org/2026/1508); [NovaSlim article](../article.pdf)
- Plutus builtin CIPs: [ECDSA/Schnorr](https://cips.cardano.org/cip/CIP-0049), [modular exponentiation](https://cips.cardano.org/cip/CIP-0109), [BLS12-381 MSM](https://cips.cardano.org/cip/CIP-0133), [BLS12-381 pairings](https://cips.cardano.org/cip/CIP-0381)
- Wallet/address CIPs: [CIP-1852](https://cips.cardano.org/cip/CIP-1852), [CIP-1854](https://cips.cardano.org/cip/CIP-1854), [CIP-0019](https://cips.cardano.org/cip/CIP-0019), [CIP-0003](https://cips.cardano.org/cip/CIP-0003)
