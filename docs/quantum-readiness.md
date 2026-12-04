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
hardware-wallet firmware, bridges and sidechains are separate integration surfaces.
Most of their symmetric primitives are Grover-weakened rather than Shor-broken, but
they should be assessed separately rather than assumed safe because the ledger is
quantum-ready.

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

## 4. What "quantum ready" requires

Quantum readiness is not one switch. It is a set of workstreams:

| Workstream | What is needed | Where it stands |
|---|---|---|
| Existing wallet keys | ZK proof over BIP32-Ed25519 | CIP-0197 Phase 1 design; needs reference implementation and wallet integration |
| Existing funds on-chain | ZK + PQ proof that fits `maxTxSize` | Research; RISC Zero ~219 KB, lattice ZK ~50–100 KB |
| Existing funds after Q-day | Non-ZK recovery with sound decider | NovaSlim prototype; Level-2 and audit needed |
| Legacy / Byron addresses | Explicit recovery and migration coverage | CIP-0197 targets the CIP-1852 path; old UTxOs still use Ed25519 |
| New wallet keys | Native PQ signatures | CIP-0206 builtins proposed; hard fork and cost model needed |
| New wallet derivation | PQ HD derivation and address format | **Missing specification** |
| Wallets and hardware | Key storage, signing, backup, restore, UX | Depends on the above |
| Scripts | PQ signature verification | CIP-0206 builtins after hard fork |
| Native scripts / CIP-1854 | PQ native-script policy or migration to Plutus | CIP-0206 adds only Plutus builtins; CIP-0197 may cover CIP-1854 cosigners via credentials, but a PQ native-script policy is unspecified |
| Consensus VRF | PQ VRF or a public leadership schedule | CPS-0030 open question; separate workstream |
| Consensus KES | PQ KES or another forward-secure scheme | CPS-0030 open question; separate workstream |
| Aggregate signatures | PQ aggregates for Mithril, Leios and Peras | CPS-0030; separate workstream |
| EC-based ZK / pairings | End-to-end PQ proof and verifier | CIP-0197 backend constraint |
| Plutus ECDSA/Schnorr/BLS12-381 | PQ script verification or migration path | CIP-0206 only adds new PQ signature builtins; old scripts and pairings remain exposed |
| Hash parameters | Review digest sizes and security margins | Grover only; not a full break |
| Security level | 128-bit target, audits, ZK correctness | Open; 128-bit STARK is larger, NovaSlim is non-ZK |

### A practical sequence

1. **Now — protect existing keys off-chain.** Ship CIP-0197 Phase 1 proofs and
   verifiers. Keep classical Ed25519 on-chain. This is the fastest way to give
   existing wallets a quantum-safe attestation without a migration.
2. **Now — build the native PQ foundation.** Finish CIP-0206 reference code, test
   vectors and cost-model work. This prepares the hard fork and gives scripts a
   standard verification target.
3. **Next — specify PQ HD derivation and addresses.** This is the missing piece that
   turns CIP-0206 from "scripts can verify PQ signatures" into "wallets can create,
   back up and restore PQ wallets." It should be a separate CIP.
4. **Next — hard-fork in the builtins.** Add ML-DSA and SLH-DSA verification to
   Plutus with a calibrated cost model, then let new wallets adopt native PQ keys.
5. **During migration — run both paths.** New keys use CIP-0206. Old keys use
   CIP-0197 as the bridge. Existing funds do not need to move just to stay usable.
6. **After Q-day — switch off classical signatures and recover stragglers.**
   Enable the post-Q-day rule, use CIP-0197 Phase 2b non-ZK recovery only where the
   signing scalar is public, and use CIP-0197 Phase 2 private on-chain verification if
   a suitable ZK+PQ backend exists.
7. **In parallel — migrate the rest of the settlement layer.** KES, VRF, BLS
   aggregate signatures (Mithril, Leios/Peras), Plutus BLS12-381 pairings,
   elliptic-curve ZK verifiers, native-script policies and legacy Byron-era addresses
   need their own PQ designs or explicit migration paths. Wallet readiness alone does
   not make the chain quantum-safe.

---

## 5. Main open risks

- **Proof size vs `maxTxSize`.** The private on-chain path is blocked by proof size
  today. A 128-bit STARK is larger still; lattice ZK is smaller but not ready.
- **Zero-knowledge and decider soundness.** Non-ZK systems leak the witness and can
  enable forgery. NovaSlim's slim mode is a batch-proving attestation, and full
  untrusted-prover soundness awaits Level-2.
- **PQ HD derivation and addresses are unspecified.** CIP-0206 does not cover them;
  CIP-0197 preserves the old scheme. This is the largest missing wallet standard.
- **Wallet, hardware and UX support.** New key formats need backup, restore, signing
  and hardware-wallet workflows, not just on-chain builtins.
- **Consensus and aggregate cryptography.** KES, VRF, BLS aggregate signatures
  (Mithril, Leios/Peras) and elliptic-curve ZK verifiers are outside both wallet CIPs
  and need separate PQ designs.
- **Legacy and native-script coverage.** CIP-0197 targets the CIP-1852 path; Byron-era
  derivation and old UTxOs need explicit recovery coverage. CIP-0206 adds Plutus
  builtins but no general PQ native-script policy; CIP-0197's claim to cover CIP-1854
  cosigners should be confirmed.
- **Legacy script crypto.** CPS-0030 excludes Plutus from its main scope, but
  ECDSA/Schnorr and BLS12-381 pairing builtins, `expModInteger`-based constructions
  and elliptic-curve ZK verifiers remain quantum-vulnerable. CIP-0206 only adds new PQ
  signature verification builtins.
- **Standards and audits.** The schemes and proof systems need independent review,
  conformance vectors and a clear 128-bit security statement.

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
- [NovaSlim article](../article.pdf)
- [FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [FIPS 205 — SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [CIP-1852 — HD Wallets for Cardano](https://cips.cardano.org/cip/CIP-1852)
- [CIP-1854 — Multi-signatures HD Wallets](https://cips.cardano.org/cip/CIP-1854)
- [CIP-0019 — Cardano Addresses](https://cips.cardano.org/cip/CIP-0019)
- [CIP-0003 — Wallet Key Generation](https://cips.cardano.org/cip/CIP-0003)
- [CIP-0381 — Plutus support for Pairings over BLS12-381](https://cips.cardano.org/cip/CIP-0381)
- [CIP-0133 — Plutus support for Multi-Scalar Multiplication over BLS12-381](https://cips.cardano.org/cip/CIP-0133)
- [CIP-0109 — Modular Exponentiation Built-in for Plutus Core](https://cips.cardano.org/cip/CIP-0109)
- [CIP-0049 — ECDSA and Schnorr signatures in Plutus Core](https://cips.cardano.org/cip/CIP-0049)
