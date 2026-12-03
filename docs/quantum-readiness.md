# Quantum readiness for Cardano wallets

> A plain-language summary of [CIP-0197 / PR #1242](https://github.com/cardano-foundation/CIPs/pull/1242)
> and [CIP-0206 / PR #1300](https://github.com/cardano-foundation/CIPs/pull/1300):
> what Ed25519 does in Cardano, what a quantum computer breaks, what each proposal
> fixes, and what is still missing.

Last updated: 2026-12-03.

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
- **Still missing:** a PQ HD derivation and address standard, wallet/hardware
  support, a production private on-chain ZK backend, and a separate plan for
  consensus keys such as KES and VRF.

In one sentence:

> **CIP-0206 gives Cardano new PQ locks for new keys. CIP-0197 gives old Ed25519 keys
> a quantum-safe proof that they are still controlled by the same seed. Neither is a
> complete PQ wallet standard on its own.**

---

## 1. Where Ed25519 appears in Cardano

Ed25519 is a signature scheme. It is not encryption, and it is not the address
format itself. The main wallet uses are:

| Use | What it means |
|---|---|
| Payment keys | Ed25519 keys that authorize spending from payment addresses. |
| Stake keys | Ed25519 keys that control staking, delegation and rewards. |
| DRep and constitutional committee keys | Ed25519 credentials used for governance. |
| Transaction witnesses | Ed25519 signatures over the transaction body. |
| Addresses | `blake2b-224(A)`, a hash of the Ed25519 public key `A` (CIP-0019). |
| Scripts | Plutus can verify Ed25519 signatures with `verifyEd25519Signature`. |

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

### 2.4 Key derivation: not the main break, but a risk multiplier

BIP32-Ed25519 derivation uses HMAC-SHA512. That is a symmetric construction, and Shor
does not break it. The derivation scheme is therefore **not the primary quantum
break**.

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

### 2.5 Consensus keys are a separate problem

Wallet CIPs are not the whole chain. Cardano's node operational keys, KES
(key-evolving signatures) and VRF keys also rely on discrete-log-style cryptography.
They are outside the scope of both CIP-0197 and CIP-0206, and CIP-0197 explicitly
flags the VRF gap in its fallback planning. A chain-wide PQ plan needs a separate
workstream for these keys.

---

## 3. The two proposals

### 3.1 CIP-0206 / PR #1300 — native PQ signature verification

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

---

## 4. What "quantum ready" requires

Quantum readiness is not one switch. It is a set of workstreams:

| Workstream | What is needed | Where it stands |
|---|---|---|
| Existing wallet keys | ZK proof over BIP32-Ed25519 | CIP-0197 Phase 1 design; needs reference implementation and wallet integration |
| Existing funds on-chain | ZK + PQ proof that fits `maxTxSize` | Research; RISC Zero ~219 KB, lattice ZK ~50–100 KB |
| Existing funds after Q-day | Non-ZK recovery with sound decider | NovaSlim prototype; Level-2 and audit needed |
| New wallet keys | Native PQ signatures | CIP-0206 builtins proposed; hard fork and cost model needed |
| New wallet derivation | PQ HD derivation and address format | **Missing specification** |
| Wallets and hardware | Key storage, signing, backup, restore, UX | Depends on the above |
| Scripts | PQ signature verification | CIP-0206 builtins after hard fork |
| Consensus keys | PQ KES / VRF / operational keys | Separate workstream; not covered by either CIP |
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
7. **In parallel — migrate consensus keys.** KES, VRF and operational keys need their
   own PQ plan. Wallet readiness alone does not make the chain quantum-safe.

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
- **Consensus keys.** KES, VRF and operational keys are outside both CIPs.
- **Standards and audits.** The schemes and proof systems need independent review,
  conformance vectors and a clear 128-bit security statement.

---

## 6. References

- [CIP-0197 / PR #1242 — Post-Quantum ZK Signatures for HD Wallets](https://github.com/cardano-foundation/CIPs/pull/1242)
- [CIP-0206 / PR #1300 — ML-DSA and SLH-DSA Signature Verification Builtins](https://github.com/cardano-foundation/CIPs/pull/1300)
- [CPS-0027 — Post-quantum signature schemes](https://github.com/cardano-foundation/CIPs/tree/master/CPS-0027)
- [ZKPoSP paper — ePrint 2026/1508](https://eprint.iacr.org/2026/1508)
- [NovaSlim article](../article.pdf)
- [FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [FIPS 205 — SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [CIP-1852 — HD Wallets for Cardano](https://cips.cardano.org/cip/CIP-1852)
- [CIP-0019 — Cardano Addresses](https://cips.cardano.org/cip/CIP-0019)
- [CIP-0009 — Wallet Mnemonic Sequence](https://cips.cardano.org/cip/CIP-0009)
