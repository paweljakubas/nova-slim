# Quantum readiness for Cardano: wallets and settlement layer

> A plain-language summary of [CIP-0197 / PR #1242](https://github.com/cardano-foundation/CIPs/pull/1242),
> [CIP-0206 / PR #1300](https://github.com/cardano-foundation/CIPs/pull/1300),
> [CPS-0027](https://github.com/cardano-foundation/CIPs/blob/master/CPS-0027/README.md),
> and [CPS-0030](https://github.com/cardano-foundation/CIPs/blob/master/CPS-0030/README.md):
> what Ed25519 and the other settlement-layer primitives do in Cardano, what a quantum
> computer breaks, what each CIP or CPS covers, and what is still missing.

Last updated: 2026-12-04.

## The short version

- **Ed25519 is quantum-vulnerable.** A large quantum computer running Shor's
  algorithm can recover an Ed25519 private key from its public key. It can then sign
  anything that key is allowed to sign.
- **Cardano uses Ed25519 for wallet signatures and for the keys behind addresses.**
  Cardano addresses are hashes of public keys, but spending a UTxO reveals the public
  key. From that point on, a quantum adversary can forge.
- **Key derivation is not the main break.** BIP32-Ed25519 derivation uses
  HMAC-SHA512, which is not broken by Shor. But every derived signing key is still
  Ed25519. The hierarchy also concentrates risk: one seed controls many credentials,
  and `role`/`index` steps are non-hardened. The hardened `account'` step is the
  security boundary.
- **Two complementary proposals:**
  - **CIP-0206 / PR #1300** adds native post-quantum signature *verification*
    builtins for Plutus: ML-DSA (FIPS 204) and SLH-DSA (FIPS 205). It is for new PQ
    keys and scripts. It does **not** define PQ HD derivation or a PQ address format.
  - **CIP-0197 / PR #1242** is a zero-knowledge bridge for **existing**
    BIP32-Ed25519 keys. It keeps keys and addresses unchanged and adds two proofs: a
    one-time derivation proof per account and a per-transaction signing proof. It
    requires a zero-knowledge backend.
- **CPS-0027 is the Plutus problem statement.** It asks for post-quantum signature
  *verification builtins* so scripts and dApps are not limited to Ed25519, secp256k1
  ECDSA and Schnorr. CIP-0206 is its first concrete answer.
- **CPS-0030 widens the lens beyond wallets.** It covers the whole settlement layer:
  Ed25519 signatures, VRFs, KES, BLS aggregate signatures (Mithril, Leios/Peras),
  elliptic-curve-based ZK systems, and script-level ECDSA/Schnorr. Ed25519 also
  secures native-script multisig, governance and Byron-era addresses. Plutus exposes
  BLS12-381 pairing builtins, which are Shor-broken too. Hash functions are weakened
  by Grover, not broken by Shor, but still need a parameter review.
- **Still missing:** a PQ HD derivation and address standard, explicit coverage for
  Byron-era derivation and native-script policies, wallet/hardware support, a
  production private on-chain ZK backend, and separate PQ designs for VRFs, KES, BLS
  aggregates, pairing-based Plutus verifiers, and elliptic-curve ZK. Wallet readiness
  alone does not make the chain quantum-safe.

In one sentence:

> **CIP-0206 gives Cardano new PQ locks for new keys. CIP-0197 gives old Ed25519 keys
> a quantum-safe proof that they are still controlled by the same seed. Neither is a
> complete PQ wallet standard on its own.**

For the rest of the chain, CPS-0030 supplies the missing map: VRF, KES, BLS
aggregates, Plutus BLS12-381 pairings and elliptic-curve ZK systems need their own
replacements.

---

## 1. Where Ed25519 appears in Cardano

Ed25519 is a signature scheme. It is not encryption, and it is not the address
format itself. The main ledger uses are:

| Use | What it means |
|---|---|
| Payment keys | Ed25519 keys that authorize spending from payment addresses. |
| Stake keys | Ed25519 keys that control staking, delegation and rewards. |
| Stake pool cold keys | Ed25519 keys that sign pool registration and operational certificates. |
| DRep and constitutional committee keys | Ed25519 credentials used for governance. |
| Transaction witnesses | Ed25519 signatures over the transaction body. |
| Shelley addresses | `blake2b-224(A)`, a hash of the Ed25519 public key `A` (CIP-0019). |
| Byron/bootstrap addresses | Legacy Ed25519 key-hash addresses; old UTxOs are still spendable. |
| Native scripts / CIP-1854 | Multisig policies use Ed25519 key hashes and Ed25519 witnesses. |
| Plutus scripts | Can verify Ed25519, secp256k1 ECDSA/Schnorr, and BLS12-381 operations. |

A CIP-1852 wallet derives all of these from one seed:

```text
seed / mnemonic
    |
    v
m / 1852' / 1815' / account' / role / index
    |                   |          |      |
    |                   |          |      +-- payment (role 0), stake (role 2), ...
    |                   |          +--------- non-hardened
    |                   +-------------------- last hardened step: account'
    +---------------------------------------- hardened
    |
    v
left half kL, right half kR, chain code
    |
    v
public key A = kL * B
    |
    v
address = blake2b-224(A)
```

The important detail is that **`account'` is the common ancestor of the whole
credential family**: payment, staking, DRep and committee keys all branch from it
through non-hardened `role`/`index` steps. That is why CIP-0197 anchors its proof at
`account'`: one proof can cover the account's credentials, and the anchor sits on a
hardened boundary.

### Hardened vs non-hardened

- **Hardened steps** (`1852'`, `1815'`, `account'`) require the parent private key.
  An attacker who only knows public data cannot walk upward through them.
- **Non-hardened steps** (`role`, `index`) can be derived from the parent public key
  and chain code. This is convenient for watch-only wallets and address discovery,
  but it means a proof or key relation built only from non-hardened steps is not a
  proof of seed ownership.

---

## 2. What a quantum computer breaks

### 2.1 Ed25519 signatures: broken by Shor

Ed25519 security rests on the discrete logarithm problem on Curve25519. Shor's
algorithm solves that problem in polynomial time on a sufficiently large quantum
computer. Given a public key `A = kL * B`, the adversary can recover `kL` and sign
arbitrary messages.

This creates a **"store now, forge later"** risk: public keys are public, so an
adversary can record them today and forge once a cryptographically relevant quantum
computer exists. The signature itself does not need to be secret.

### 2.2 Addresses: hashes help, but only until the key is revealed

A Cardano address contains a hash of the public key, not the public key itself. Shor's
algorithm does not invert `blake2b-224`. However:

- spending a UTxO reveals the public key in the witness;
- stake keys, governance keys and script keys are revealed when used;
- once the public key is known, the key is forgeable by a quantum adversary.

So hashed addresses provide some delay and privacy, not quantum security. The safe
statement is: **any Ed25519 public key that has been made public is a quantum
liability, and spending makes it public.**

### 2.3 Hash functions: weakened, not broken

Shor does not break SHA-256 or SHA-512. Grover's algorithm gives a quadratic speedup
for preimage search, which reduces the effective security margin. A 128-bit security
target therefore needs appropriate parameter choices. Hashes are not the reason
Ed25519 is vulnerable; the signature scheme is.

Cardano's hash inventory includes Blake2b-224 and Blake2b-256 (addresses, key hashes,
transaction and block hashes), SHA-256 and SHA-512 (transaction hashing, VRF, HD
derivation), and, in Plutus, SHA3-256, Keccak-256 and RIPEMD-160. HMAC-SHA512 and
other hash-based KDFs are used in wallet derivation. These need a parameter and
security-margin review, not a replacement with a different hardness assumption. The
224-bit hashes have less margin than the 256-bit ones.

### 2.4 Key derivation: not the main break, but a risk multiplier

BIP32-Ed25519 derivation uses HMAC-SHA512. That is a symmetric construction, and Shor
does not break it. The mnemonic-to-seed and wallet-recovery path is also hash-based,
not curve-based. The derivation scheme is therefore **not the primary quantum
break**; its exposure is the Grover parameter review, plus the fact that it produces
Ed25519 keys.

But derivation does not make the derived keys quantum-safe:

- every child key is still an Ed25519 key;
- one seed controls many credentials, so the blast radius of a compromised key can be
  the whole account subtree;
- non-hardened `role`/`index` keys can be derived from public information, which is
  why proofs must anchor at the hardened `account'` node;
- if a leaf private key is recovered, the non-hardened subtree may be exposed when
  the chain code and tweaks are available. Hardened steps prevent walking upward
  through them.

The practical conclusion is: **protect the seed and the account-level keys, not just
individual leaves.** CIP-0197 does this by proving the relation at `account'` and by
keeping the secret witness inside a zero-knowledge proof.

### 2.5 Beyond wallet Ed25519: the rest of the settlement layer

Wallet CIPs are not the whole chain. [CPS-0030](https://github.com/cardano-foundation/CIPs/blob/master/CPS-0030/README.md)
(Open, Category: Consensus) is a problem statement for Cardano's base settlement
layer. It deliberately leaves Plutus out of its main scope, but notes that Plutus is
still exposed through its signature builtins and script context. Its priority list is
Ed25519 signatures first, then VRFs, then KES; it also flags BLS aggregate signatures
and elliptic-curve ZK systems elsewhere in the Cardano stack.

| Primitive | Where it is used | Quantum issue | What breaks |
|---|---|---|---|
| Ed25519 | Payment, staking, governance, stake pool cold/operational keys, native scripts/CIP-1854, Byron addresses | Shor | Forge transaction authorization, move funds, take over stake pool operations |
| VRF | Private slot leader schedule and consensus randomness | Shor | Leader schedule is no longer private; randomness can be biased through grinding |
| KES | Block forging and operational certificates | Shor | Past KES keys can be recovered from old opcerts; forward security is lost; bootstrapping nodes can follow the wrong chain |
| BLS aggregate signatures | Mithril; Leios/Peras voting and certificates | Shor (pairing-based) | Aggregate certificates and Mithril proofs can be forged; voting and certification can be biased |
| Elliptic-curve ZK | ZK proof systems and verifiers that use EC groups or pairings | Shor | Proof soundness, binding or privacy assumptions can break |
| Plutus ECDSA/Schnorr | Scripts verifying secp256k1 ECDSA and Schnorr signatures | Shor | Script-level signature checks no longer provide quantum security |
| Plutus BLS12-381 | G1/G2 operations, hash-to-group, pairings and `finalVerify` | Shor (pairings) | BLS signature checks and pairing-based zkSNARK verifiers break |
| Hash functions | Addresses, hashes, HMAC, Merkle trees | Grover | Reduced security margin, not a full break; increase digest sizes or parameters |

**VRF and KES.** Cardano's VRF is elliptic-curve-based. If a quantum adversary
recovers a VRF private key, block production by that key is no longer private and the
randomness can be biased in the adaptive security model. A PQ VRF, or a move to a
public leadership schedule, needs its own design. KES gives block forging forward
security by evolving and deleting old keys. A quantum adversary can recover those old
keys from past operational certificates, which defeats that forward-security argument
and can trick bootstrapping nodes into following a forged chain.

**BLS aggregates.** Mithril relies on BLS-based aggregate signatures, and Ouroboros
Leios and Peras introduce aggregate-signature certificates for voting and
certification. BLS uses pairings, so Shor breaks the underlying assumption. These
systems need a PQ aggregate signature design; replacing wallet signatures alone does
not protect them.

**Elliptic-curve ZK and Plutus.** Any ZK system that verifies proofs with elliptic
curves or pairings is not post-quantum, even if the statement being proved is
quantum-safe. This matters for CIP-0197 Phase 2: a STARK inner proof wrapped in a
BN254 or BLS12-381 verifier is only as PQ as the wrapper. The same applies to
pairing-based commitments such as KZG. CPS-0030 also notes that Plutus
`verifyEcdsaSecp256k1Signature` and its Schnorr variant face the same Shor threat.

Plutus also exposes BLS12-381 G1/G2 arithmetic, hash-to-group, pairings and
`finalVerify` (CIP-0381 and CIP-0133), plus `expModInteger` (CIP-0109). The pairing
builtins are Shor-broken and are used both for BLS-style signatures and for
pairing-based zkSNARK verifiers. `expModInteger` is a general primitive, not a scheme,
but any RSA- or Diffie-Hellman-style construction built on it inherits the same
exposure. CIP-0206 adds new PQ signature verification builtins; it does not replace
these older primitives or make existing scripts quantum-safe.

**Hashes.** CPS-0030 puts SHA-256, SHA-512 and other hash-based constructions in the
Grover bucket: they are weakened, not broken, and can usually be handled with larger
parameters. They are not the weak link that makes Ed25519 or BLS fail.

**Scope note.** This inventory covers ledger, consensus, Plutus and wallet-derivation
cryptography. Off-chain wallet storage encryption, node/peer transports,
hardware-wallet firmware, bridges and sidechains are separate integration surfaces
and must be inventoried separately.

### 2.6 NSA advisory mapping (immediate vs next)

The [NSA/CISA/ONCD Dec 2026 advisory](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF),
as interpreted by [Filippo Valsorda](https://words.filippo.io/nsa-advisory/),
signals an AI-assisted classical threat to **256-bit ECC** (P-256, X25519, Ed25519)
and to pairing-based cryptography over ~256-bit prime-order groups (BLS12-381 has a
255-bit subgroup order). It calls for immediate PQC transition (ML-KEM/ML-DSA);
RSA-3072/P-384 are only interim stopgaps. This is not a Grover-only warning.

| Priority | Cardano surface | Why immediate / next | Action |
|---|---|---|---|
| Immediate | Ed25519 payment/stake/governance/SPO cold+op keys, tx witnesses | 256-bit ECC; auth and key compromise risk | Inventory exposure, freeze new dependence, ship CIP-0197 bridge and PQ migration path |
| Immediate | ECVRF (leader schedule/randomness) | 256-bit ECC class; leader privacy/grinding | Treat as urgent consensus migration; evaluate PQ VRF or public schedule |
| Immediate | KES (opcerts/forging) | Ed25519-based; old opcerts lose forward-security assumption | Design PQ/forward-secure replacement; limit opcert trust window assumptions |
| Immediate | BLS12-381 aggregates/pairings (Mithril, Leios/Peras, Plutus CIP-0381/133) | 255-bit pairing subgroup explicitly implicated | Replace aggregate/pairing uses; do not deploy new pairing-dependent security |
| Immediate | Plutus secp256k1 ECDSA/Schnorr, Ed25519, pairing verifiers | 256-bit ECC/pairings exposed to scripts | Migrate scripts to CIP-0206 PQ builtins; plan deprecation path for old builtins |
| Immediate | EC/pairing ZK verifiers/wrappers (BN254/BLS12-381/KZG) | PQ statement irrelevant if wrapper is ECC/pairing | Require end-to-end PQ verification; no ECC settlement wrap for PQ claims |
| Immediate | Edge TLS, PKI, SSH, vendor SDKs, HSM/firmware crypto | Same 256-bit ECC class if present | Apply the operational rules below |
| Next | PQ HD derivation + address format | Missing standard, blocks clean new-wallet migration | Separate CIP; bind to ML-DSA/SLH-DSA key material and backup UX |
| Next | Native-script/CIP-1854 PQ policy | No PQ native-script witness format today | Add ledger/script policy or migrate multisig to Plutus PQ path |
| Next | Byron/legacy UTxO recovery | Old Ed25519 UTxOs remain spendable | Define explicit recovery/migration coverage and wallet UX |
| Next | Hash/security-margin review | Grover-weakened, not Shor-broken | Confirm digest/KDF margins (Blake2b-224, HMAC-SHA512 use), no panic replacement |
| Next | Proof size/cost/audit program | Private on-chain PQ+ZK still blocked | Benchmark 128-bit PQ ZK, cost models, independent audits, conformance vectors |

Operational rules:

- **This week:** enable `X25519MLKEM768` at internet-facing TLS termination (wallet
  backends, explorers, dApp gateways, CI/artifact/CDN). If Cardano node transport has
  no confidentiality layer, record it explicitly rather than calling it PQ-safe.
- **Repo sweep:** run coding agents across every repo (node, wallet, db-sync, CLI,
  Plutus, `bls`, Mithril, infra, vendor SDKs) for `Ed25519`, `secp256k1`,
  `ECDSA/ECDH`, `X25519`, `P-256`, BLS12-381/BN254, RSA, SSH, PKI/TLS, HSM, mnemonics
  and KDFs. Output one owner + expiry + algorithm register.
- **Triage long-lived secrets first:** rank by lifetime × public exposure × blast
  radius — stake-pool cold keys, genesis/root/DRep/CC keys, Mithril/aggregation keys,
  HSM and CI deploy keys, wallet mnemonics/backups. Rotate/upgrade roots before
  short-lived sessions.
- **Agility over another 15-year standard:** version and negotiate algorithms
  everywhere. CIP-0206's scheme ID is the right pattern. Swapping ML-KEM or a PQ
  signature must be a config/parameter change with test vectors and deprecation
  windows, not a multi-year rewrite.

### 2.7 IO Research plan alignment

The IO Research overview (“Cardano’s Post-Quantum Plan: A High-Level Overview”) does not change the exposure map; it adds migration constraints:

- **Two layers, not one fork:** Ledger State (UTxO, wallets, native tokens, governance) and Consensus Backbone (VRF/KES/history). Treat them as separate transition programs.
- **Consensus proof work:** Ouroboros is expected to remain structurally sound once its crypto core is idealized as quantum-safe, but the full security proof must be ported to a quantum attacker model. PQ-VRF is the main open primitive; proof size, verification cost and P2P propagation latency are acceptance criteria.
- **Agility-led transition:** community agreement (CPS-0030) → benchmarked CIP designs (PQ-VRF, PQ-KES, PQ wallets) → hybrid era. Avoid a single disruptive cutover.
- **Retroactive history protection:** migrating protocol LA to PQ protocol LB must anchor LA history in LB's PQ consensus proofs, so classical-era blocks cannot be rewritten later.
- **Coin migration governance:** seed-knowledge proofs (CIP-0197's ZK path is one implementation) are one route; the community must decide migration window, support for users who cannot recover/prove, and handling inactive/lost/institutional-custody accounts. Every application using classical signatures needs its own plan.

---

## 3. The two proposals

### 3.1 CIP-0206 / PR #1300 — native PQ signature verification

CIP-0206 answers [CPS-0027](https://github.com/cardano-foundation/CIPs/blob/master/CPS-0027/README.md)
(Open, Category: Plutus), which asks for PQ signature verification to be available to
script and dApp developers. CPS-0027 points out that Plutus currently exposes Ed25519,
secp256k1 ECDSA and secp256k1 Schnorr verification, all of which Shor breaks. It sets
out selection criteria — security review, a reference implementation suitable for
`cardano-base`, signature and key sizes, verification time, and adoption — and argues
that multiple schemes may be needed. It lists ML-DSA, Falcon/FN-DSA, SLH-DSA and
SQIsign as candidates. It also raises a worst-case fallback: quantum-safe
smart-contract wallets that secure funds without changing the ledger directly.

CIP-0206 proposes two Plutus builtins:

- `verifyMlDsaSignature` for ML-DSA (FIPS 204);
- `verifySlhDsaSignature` for SLH-DSA (FIPS 205).

They use a versioned encoding that names the algorithm, so a future parameter set can
be added without a second format break. The initial options are:

| Scheme | Public key | Signature |
|---|---:|---:|
| ML-DSA-44 | 1312 B | 2420 B |
| ML-DSA-65 | 1952 B | 3309 B |
| ML-DSA-87 | 2592 B | 4627 B |
| SLH-DSA-SHA2-128s | 32 B | 7856 B |

What it solves:

- scripts can verify native post-quantum signatures;
- new wallets and applications get a standard target for PQ signing;
- Wallet developers can use standardized, NIST-finalized schemes.

What it does **not** solve:

- it is **verification only**; signing happens off-chain;
- it does not define key generation;
- it does not define PQ HD derivation;
- it does not define a PQ address format;
- it does not migrate existing BIP32-Ed25519 keys or funds;
- it requires a hard fork and a calibrated Plutus cost model;
- the signatures are large: ML-DSA is roughly 2.4–4.6 KB, SLH-DSA roughly 7.9 KB,
  a significant share of Cardano's 16 KB transaction limit.

So CIP-0206 is the beginning of a native PQ key system, not the whole system. It needs
a companion PQ HD derivation and address specification before ordinary wallets can
create and restore PQ wallets in the way they do today with CIP-1852.

### 3.2 CIP-0197 / PR #1242 — a ZK bridge for existing keys

CIP-0197 starts from a different constraint: **do not change existing keys,
addresses, hardware wallets, multisig or governance credentials.** It adds a
zero-knowledge proof alongside the existing Ed25519 key.

It defines two artefacts:

1. **Derivation certificate `tau`** — generated once per account. It proves that the
   account's public key really comes from the seed witness along the standard path.
2. **Signature `sigma`** — generated once per transaction. It proves that the signer
   holds the secret half of the key and approves this specific transaction.

The two are tied together by `hkR = SHA256(kRn)`, a public commitment to the secret
right half. A derivation proof from one account cannot be reused with a signing proof
from another.

The proof is anchored at the hardened `account'` node, not at the seed and not at a
non-hardened leaf. That keeps the proof small and fixed-size while still binding to a
legitimate key.

#### Why zero-knowledge is mandatory

`hkR` is public, but its preimage `kRn` is secret. If a non-zero-knowledge backend
leaks information about `kRn`, then after enough signing transcripts an adversary can
reconstruct `kRn`, mint a new `pi_sign` for an arbitrary transaction, and reuse the
existing derivation certificate because the `hkR` still matches. The verifier accepts
even though the adversary never knew the seed.

This is a **forgery break, not just a privacy leak.** Therefore both the derivation and
signing proofs must be produced by a zero-knowledge proof system.

That is also why NovaSlim, which is **not zero-knowledge**, is not a private signing
backend. It is relevant only to the non-ZK post-Q-day recovery path, after classical
signatures are disabled and the signing scalar may be public.

#### Backends and phases

- **Private backend today:** RISC Zero ZK-STARK is the reference baseline. It is
  ZK + plausibly PQ, but its default security target is roughly 96–100 bits and its
  proof is around 219 KB. A 128-bit STARK will be larger.
- **Smaller private proofs:** lattice ZK candidates (LatticeFold+, Neo, Lova,
  LaBRADOR with a ZK layer such as LatticeBlindFold or ZK-LaBRADOR) are promising, but
  their final proofs are still in the tens-to-hundreds-of-KB range and the ZK layer is
  not automatic.
- **Non-ZK recovery:** NovaSlim level-1 is small enough for on-chain Plutus V3
  verification, but it is not private. It is limited to fund recovery after Q-day and
  is conditional on Level-2 soundness for an untrusted prover.

CIP-0197's deployment plan:

| Phase | What happens | Consensus change? |
|---|---|---|
| Phase 1 | Off-chain ZK proofs; classical Ed25519 remains the on-chain witness | No |
| Phase 2 | Private on-chain ZK verification of existing keys | Yes, future |
| Phase 2b | Non-ZK NovaSlim fund recovery after Q-day | Yes, future |

Phase 1 is the practical near-term step: wallets, exchanges and indexers can verify
proofs out-of-band while Cardano still uses Ed25519 on-chain. It provides quantum
*readiness* without a migration. It does not by itself force quantum-safe settlement;
that needs Phase 2 or a post-Q-day rule.

### 3.3 How the two CIPs fit together

| Layer | Today | CIP-0206 | CIP-0197 |
|---|---|---|---|
| Key generation / derivation | BIP32-Ed25519 from one seed | Not specified | Unchanged BIP32-Ed25519, proved in ZK |
| Signing | Ed25519 | Native ML-DSA / SLH-DSA for new keys | ZK proof of signing authority for existing keys |
| Verification | Ed25519 builtin | ML-DSA / SLH-DSA builtins | Off-chain now; on-chain ZK later |
| Existing addresses | Ed25519-derived | Not changed | Not changed |
| New addresses | Ed25519-derived | Needs a separate PQ address/derivation standard | Not applicable |
| Migration | None | New keys and scripts | Bridge for old keys and funds |

They are not alternatives for the same key:

- **A new key** can use CIP-0206 once the builtins, wallet support and a PQ HD
  derivation/address standard exist.
- **An existing key** cannot produce an ML-DSA or SLH-DSA signature, and CIP-0206
  does not derive PQ keys from a BIP32-Ed25519 seed. It needs CIP-0197 as the bridge.
- **A complete ecosystem** needs both: new native PQ keys for the future, and a
  bridge for the existing UTxO set.

### 3.4 What CPS-0030 adds to the design space

CPS-0030 reviews more replacement primitives than CIP-0206's first two choices. Its
message is that there is no one-size-fits-all PQ signature, so Cardano needs
algorithmic agility and probably a combination of schemes:

| Scheme | Assumption | Signature size | Public key size | Notes |
|---|---|---:|---:|---|
| ML-DSA | Lattice (MLWE/MSIS) | ~2.4 KB | ~1.3 KB | Mature; basis of CIP-0206 |
| FN-DSA | NTRU lattice | ~690 B | ~897 B | Compact Falcon-family scheme; CIP-0206 defers Falcon; Gaussian sampling is hard to implement safely and is a side-channel concern |
| SLH-DSA | Hash functions only | 8–50 KB | ~32 B | Hash-based fallback; CIP-0206 uses 128s (~7.9 KB); slow signing, good for infrequent high-value keys |
| SQIsign | Isogenies | ~177 B | ~64 B | Very small, native ZK structure, but signing is slow and it is not standardized yet |
| FAEST | AES / VOLEitH | ~5–6 KB | — | Symmetric-based; side-channel concerns; still research |
| MAYO | Multivariate (UOV) | ~300–500 B | — | Compact and constant-time-friendly, but multivariate schemes have a history of breaks |

CPS-0030 also points at the wider migration pattern: Ethereum is replacing BLS
aggregates and KZG commitments, Algorand has shipped Falcon-based state proofs while
leaving its VRF elliptic-curve-based, and the XRP Ledger is planning a multi-year
transition. The lesson for Cardano is the same as for wallets: plan for agility and
migrate each primitive family, not just Ed25519.

### 3.5 Other CPS work

A scan of the current CPS series shows that only CPS-0027 and CPS-0030 contain
quantum-specific work; CPS-0026 has a passing PQ note, and the VRF CPSs are adjacent
but not quantum analyses.

| CPS | Quantum relevance | Use here |
|---|---|---|
| [CPS-0027](https://github.com/cardano-foundation/CIPs/blob/master/CPS-0027/README.md) | Direct: PQ signature verification for Plutus; motivates CIP-0206 | Section 3.1 |
| [CPS-0030](https://github.com/cardano-foundation/CIPs/blob/master/CPS-0030/README.md) | Direct: settlement-layer quantum exposures and replacement design space | Sections 2.5 and 3.4 |
| [CPS-0026](https://github.com/cardano-foundation/CIPs/blob/master/CPS-0026/README.md) | Passing: notes that TFHE is post-quantum secure, but this is FHE/confidentiality, not a signature migration | Context only |
| [CPS-0021](https://github.com/cardano-foundation/CIPs/blob/master/CPS-0021/README.md) | Indirect: randomness and grinding; no quantum-specific analysis, but relevant when the VRF is replaced | Watch item |
| [CPS-0025](https://github.com/cardano-foundation/CIPs/blob/master/CPS-0025/README.md) | Indirect: VRF tiebreakers and small-pool fairness; no quantum-specific analysis, but leader-election changes interact with a PQ VRF | Watch item |

---

## 4. Delivery order

Priority decomposition is in §2.6; this is only sequencing.

1. **This week:** apply the four operational rules in §2.6.
2. **Immediate:** inventory 256-bit ECC/pairing use; ship CIP-0197 Phase 1; complete CIP-0206 reference/cost/tests; start ECVRF/KES/BLS/transport migrations.
3. **Next:** specify PQ HD derivation+addresses and native-script/CIP-1854 policy; hard-fork CIP-0206 builtins; define Byron/legacy recovery; keep the hybrid era live until migration completes.
4. **Later:** private on-chain PQ+ZK verification or post-Q-day recovery; deprecate old ECC/pairing paths after migration.

---

## 5. Main open risks

- **256-bit ECC/pairing exposure now.** Ed25519, ECVRF, KES, BLS12-381, and secp256k1 script crypto are the urgent class; delays increase harvest/forge risk.
- **Migration gaps.** PQ HD derivation/addresses, native-script/CIP-1854 policy, Byron recovery, and PQ VRF/KES/aggregate designs are still missing or split across workstreams.
- **On-chain PQ+ZK gap.** Private verification is blocked by proof size/cost; NovaSlim recovery is non-ZK and needs stronger soundness/audit.
- **Assurance.** Need 128-bit targets, conformance vectors, independent audits, and verified transport/HSM/firmware migration.

---

## 6. References

- [CIP-0197 / PR #1242 — Post-Quantum ZK Signatures for HD Wallets](https://github.com/cardano-foundation/CIPs/pull/1242)
- [CIP-0206 / PR #1300 — ML-DSA and SLH-DSA Signature Verification Builtins](https://github.com/cardano-foundation/CIPs/pull/1300)
- [CPS-0027 — Post-quantum signature schemes](https://github.com/cardano-foundation/CIPs/tree/master/CPS-0027)
- [CPS-0030 — Quantum-secure settlement layer](https://github.com/cardano-foundation/CIPs/blob/master/CPS-0030/README.md)
- [CPS-0026 — Approaches to fully homomorphic encryption](https://github.com/cardano-foundation/CIPs/blob/master/CPS-0026/README.md)
- [CPS-0021 — Ouroboros Randomness Manipulation](https://github.com/cardano-foundation/CIPs/blob/master/CPS-0021/README.md)
- [CPS-0025 — Small pool disadvantage in VRF tiebreakers](https://github.com/cardano-foundation/CIPs/blob/master/CPS-0025/README.md)
- [ZKPoSP paper — ePrint 2026/1508](https://eprint.iacr.org/2026/1508)
- IO Research — Cardano’s Post-Quantum Plan: A High-Level Overview
- [Crypto Agility in Ledger Protocols — ePrint 2020/887](https://eprint.iacr.org/2020/887)
- [Agility of Consensus Protocols and Retroactive History Protection — ePrint 2022/1367](https://eprint.iacr.org/2022/1367)
- [Post-Quantum Readiness in EdDSA Chains — ePrint 2025/1368](https://eprint.iacr.org/2025/1368)
- [NovaSlim article](../article.pdf)
- [FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [FIPS 205 — SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [NSA/CISA/ONCD — Immediate Actions to Push Toward Post-Quantum Cryptography (Dec 2026)](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
- [Filippo Valsorda — What to Make of the NSA Advisory](https://words.filippo.io/nsa-advisory/)
- [CIP-1852 — HD Wallets for Cardano](https://cips.cardano.org/cip/CIP-1852)
- [CIP-1854 — Multi-signatures HD Wallets](https://cips.cardano.org/cip/CIP-1854)
- [CIP-0019 — Cardano Addresses](https://cips.cardano.org/cip/CIP-0019)
- [CIP-0003 — Wallet Key Generation](https://cips.cardano.org/cip/CIP-0003)
- [CIP-0381 — Plutus support for Pairings over BLS12-381](https://cips.cardano.org/cip/CIP-0381)
- [CIP-0133 — Plutus support for Multi-Scalar Multiplication over BLS12-381](https://cips.cardano.org/cip/CIP-0133)
- [CIP-0109 — Modular Exponentiation Built-in for Plutus Core](https://cips.cardano.org/cip/CIP-0109)
- [CIP-0049 — ECDSA and Schnorr signatures in Plutus Core](https://cips.cardano.org/cip/CIP-0049)
