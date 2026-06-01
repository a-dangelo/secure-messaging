# Encrypt-then-MAC: Security Formulation Analysis

**Status:** Decision needed before Phase 2 implementation

## Problem Statement

We want to prove that the Encrypt-then-MAC generic composition produces a secure
Authenticated Encryption with Associated Data (AEAD) scheme. Several papers are
relevant, and they use **different security formulations** that are not
equivalent. This document analyzes the mismatch and proposes resolutions.

## Background: What is Encrypt-then-MAC?

Authenticated encryption aims to provide both **confidentiality** (an adversary
cannot learn the plaintext) and **integrity** (an adversary cannot forge or
modify ciphertexts). The Encrypt-then-MAC construction achieves this by combining
two simpler primitives:

1. A **symmetric encryption scheme** (SE) providing confidentiality: algorithms
   `(KeyGen_e, Encrypt, Decrypt)` where `Encrypt(K_e, M)` produces a ciphertext
   `C` and `Decrypt(K_e, C)` recovers the message or signals failure.

2. A **Message Authentication Code** (MAC) providing integrity: algorithms
   `(KeyGen_m, Tag, Verify)` where `Tag(K_m, M)` produces a tag `τ` and
   `Verify(K_m, M, τ)` checks whether `τ` is valid for `M` under key `K_m`.

The Encrypt-then-MAC composition, first analyzed by Bellare and Namprempre [BN00,
Section 4.3], works as follows:

```
Key generation:
  K_e ← KeyGen_e()
  K_m ← KeyGen_m()
  return (K_e, K_m)         -- independent keys

Encryption:  Enc((K_e, K_m), M) =
  C  ← Encrypt(K_e, M)     -- encrypt the message
  τ  ← Tag(K_m, C)          -- MAC the ciphertext (not the message)
  return (C, τ)

Decryption:  Dec((K_e, K_m), (C, τ)) =
  if Verify(K_m, C, τ) ≠ 1 then return ⊥    -- reject if MAC fails
  return Decrypt(K_e, C)                      -- decrypt only if tag is valid
```

The critical design choice is that the MAC is applied to the **ciphertext**, not
the plaintext. This is what distinguishes Encrypt-then-MAC from the other two
generic composition methods analyzed in [BN00]: Encrypt-and-MAC (which MACs the
plaintext directly) and MAC-then-Encrypt (which MACs the plaintext and then
encrypts both message and tag together).

Rogaway [Rog02, Section 7] extends this to handle associated data — additional
data `H` that is authenticated but not encrypted (e.g., a message header):

```
Encryption:  Enc((K_e, K_m), H, M) =
  C  ← Encrypt(K_e, M)
  τ  ← Tag(K_m, (H, C))    -- MAC covers both header and ciphertext
  return (C, τ)
```

This extension is what we formalize, since the target interface (`AEADScheme` in
`SecureMessaging/AEAD/Defs.lean`) includes associated data.

### Where Encrypt-then-MAC is defined

- **[BN00] Section 4.3**: Original definition without associated data.
  `E(K_e‖K_m, M) = C‖Tag(K_m, C)` where `C = Encrypt(K_e, M)`.
- **[Rog02] Section 7, Figure 3 (left)**: Extended to include a nonce `N` and
  associated data (called "header" `H`). The MAC input is `⟨N, H, C⟩`.
- **[BS] Section 9.4.1** (Theorem 9.2): General EtM without AD.
  **[BS] Section 9.6** (Theorem 9.5): One-time EtM with AD.
  The MAC input is `(c, d)`.
- **[NRS14] Section 3**: Systematic enumeration of EtM variants for
  ivE + MAC → nAE conversion with AD and nonces. The "favored" EtM schemes
  (A5, A6) have MAC input `(N, A, C)`.
- **Our formalization**: Follows [BS] §9.6 structurally (one-time, AD, no
  nonce) with the real-or-random security game from [NRS14]/[ACD19]. The MAC
  input is `(AD, C)`.

## Security Notions Used in the Papers

Before comparing the papers, we define the security notions they use. All
notions are formulated as games between a challenger and an adversary.

### Confidentiality (privacy) notions

**Indistinguishability under Chosen-Plaintext Attack, left-or-right variant
(IND-CPA-lr).** The adversary queries an oracle `LR(M₀, M₁)` that encrypts
either `M₀` (if the hidden bit `b = 0`) or `M₁` (if `b = 1`). The adversary
guesses `b`. The advantage measures how much better than random guessing the
adversary can do. Used by [BN00].

**Indistinguishability from random under Chosen-Plaintext Attack, also called
real-or-random (IND$-CPA).** The adversary queries an oracle `Enc(M)` that
returns either a real encryption of `M` (if `b = 0`) or a uniformly random
string of the same length (if `b = 1`). The adversary guesses which. Used by
[Rog02] under the name "privacy" (PRIV). Also called "real-or-random
indistinguishability."

The IND$-CPA notion is **strictly stronger** than IND-CPA-lr: a scheme whose
ciphertexts look random certainly makes encryptions of different messages
indistinguishable, but the converse is not true.

**Indistinguishability under Chosen-Ciphertext Attack, left-or-right variant
(IND-CCA-lr).** Like IND-CPA-lr but the adversary additionally has access to a
decryption oracle `Dec(C)` that returns the plaintext (or rejects ciphertexts
that were outputs of the `LR` oracle). Used by [BN00].

**Indistinguishability under Chosen-Ciphertext Attack, real-or-random variant
(IND-CCA-ror).** Like IND$-CPA but the adversary additionally has a decryption
oracle. When `b = 0` (real branch), decryption works normally (rejecting the
challenge ciphertext); when `b = 1` (random branch), the decryption oracle
always returns ⊥. Used by [ACD19] and formalized in our `Defs.lean`.

### Integrity (authenticity) notions

**Integrity of Ciphertexts (INT-CTXT).** The adversary has access to an
encryption oracle and must produce a ciphertext that was never returned by the
oracle but that decrypts successfully. Used by [BN00].

**Integrity of Plaintexts (INT-PTXT).** The adversary must produce a ciphertext
that decrypts to a message never previously encrypted. Strictly weaker than
INT-CTXT. Used by [BN00].

**Authenticity (AUTH).** The adversary has access to an encryption oracle and
must output a ciphertext that was never returned by the oracle and that the
decryption algorithm accepts. Essentially the same as INT-CTXT but defined for
AEAD schemes (with associated data and nonces). Used by [Rog02].

### MAC security notions

**Strong Unforgeability under Chosen-Message Attack (SUF-CMA).** The adversary
has access to a tagging oracle and must output a pair `(M, τ)` that it never
received from the oracle, such that `Verify(K, M, τ) = 1`. The "strong" means
that even producing a new valid tag for a previously queried message counts as a
forgery. Used by [BN00].

**Pseudorandom Function (PRF).** The adversary must distinguish `Tag(K, ·)` from
a truly random function. PRF security implies SUF-CMA security (a random
function is unforgeable), but the converse is false. Used by [Rog02] and
[NRS14].

## The Papers

### [BN00] Bellare & Namprempre 2000

*Authenticated Encryption: Relations among notions and analysis of the generic
composition paradigm.* https://eprint.iacr.org/2000/025.pdf

**Security formulation:** left-or-right (IND-CPA-lr, IND-CCA-lr).

BN00 defines IND-CPA-lr and IND-CCA-lr using "left-or-right" games (Figure 3)
and the integrity notions INT-PTXT and INT-CTXT (Figure 5). The central insight
of the paper is a map of implications and separations between these notions
(Figure 1), with the key result:

> INT-CTXT ∧ IND-CPA-lr → IND-CCA-lr (Theorem 3.2)

That is, integrity of ciphertexts combined with even weak (chosen-plaintext)
privacy implies the stronger chosen-ciphertext privacy.

**Key theorems for Encrypt-then-MAC (Section 4.3):**

- **Theorem 4.3**: Encrypt-then-MAC is IND-CPA-lr if the symmetric encryption
  scheme is IND-CPA-lr.

  `Adv^{ind-cpa}_{EtM}(A) ≤ Adv^{ind-cpa}_{SE}(B)`

  The MAC is invisible to the IND-CPA-lr reduction because the adversary never
  sees a decryption oracle. The reduction samples its own MAC key, tags the
  ciphertext, and forwards. The tag is deterministic and consistent across both
  branches of the left-or-right game.

- **Theorem 4.4**: Encrypt-then-MAC is INT-CTXT if the MAC is SUF-CMA.

  `Adv^{int-ctxt}_{EtM}(I) ≤ Adv^{suf-cma}_{MAC}(F)`

- **Theorem 3.2** (general, not specific to Encrypt-then-MAC):
  INT-CTXT ∧ IND-CPA-lr → IND-CCA-lr.

  `Adv^{ind-cca}_{SE}(A) ≤ 2·Adv^{int-ctxt}_{SE}(A_c) + Adv^{ind-cpa}_{SE}(A_p)`

**Combined conclusion**: Encrypt-then-MAC is IND-CCA-lr secure assuming the
symmetric encryption scheme is IND-CPA-lr and the MAC is SUF-CMA.

**Assumptions used**: IND-CPA-lr for the encryption scheme, SUF-CMA for the MAC.

### [Rog02] Rogaway 2002

*Authenticated-Encryption with Associated-Data.*
https://web.cs.ucdavis.edu/~rogaway/papers/ad.pdf

**Security formulation:** real-or-random privacy (IND$-CPA) + authenticity (AUTH),
as two separate notions.

Rogaway defines AEAD security by requiring both:

- **Privacy (IND$-CPA)**: `Adv^{PRIV}(A) = Pr[A^{Enc_K} = 1] - Pr[A^{$} = 1]`
  where `$` returns uniformly random strings of the same length as real
  ciphertexts. This is IND$-CPA, strictly stronger than IND-CPA-lr.

- **Authenticity (AUTH)**: The adversary, given access to the encryption oracle,
  must produce a valid ciphertext not previously returned by the oracle.

**Key theorem for Encrypt-then-MAC (Theorem 6, Section 7):**

```
Adv^{PRIV}_{[Π,F]}(A) ≤ Adv^{priv}_{Π}(B) + Adv^{prf}_{F}(D)
Adv^{AUTH}_{[Π,F]}(A) ≤ Adv^{prf}_{F}(E) + 2^{-τ}
```

where `Π` is the base encryption scheme and `F` is the function family used as
MAC. The privacy bound requires BOTH the privacy of `Π` AND the PRF security of
`F`. The authenticity bound requires the PRF security of `F` (not just SUF-CMA).

**Assumptions used**: IND$-CPA (real-or-random privacy) for the encryption
scheme, **PRF** security for the MAC. The PRF assumption is strictly stronger
than SUF-CMA.

### [ACD19] Alwen, Coretti, Dodis 2019

*The Double Ratchet: Security Notions, Proofs, and Modularization for the Signal
Protocol.* https://eprint.iacr.org/2018/1037.pdf

**Security formulation:** real-or-random one-time IND-CCA-ror (combined game).

ACD19 (Definition 2, Figure 1) defines AEAD security via a single game that
combines privacy and integrity:

- `b ←$ {0,1}; K ←$ K`
- Encrypt oracle (one-time): if `b = 0`, return `Enc(K, a, m)` (real
  ciphertext); if `b = 1`, return a uniformly random element of the ciphertext
  space (random ciphertext).
- Decrypt oracle: if `b = 1` or `c = c*`, return `⊥`; else return
  `Dec(K, a, c)`.
- The adversary outputs a guess `b'` and wins if `b' = b`.

This is a **real-or-random IND-CCA** game. It combines Rogaway's privacy and
authenticity notions into a single experiment. It is the game formalized in our
`SecureMessaging/AEAD/Defs.lean`.

**Key differences from the other papers:** ACD19 is one-time (the encrypt oracle
may be called at most once), has no nonce, and uses a single combined game rather
than separate privacy/integrity notions.

### [BS] Boneh & Shoup (v0.6, Chapter 9)

*A Graduate Course in Applied Cryptography.*
https://toc.cryptobook.us/book.pdf

**Security formulation:** left-or-right (CPA, CCA), with explicit one-time
variants and associated-data extensions.

Boneh-Shoup Chapter 9 provides a comprehensive textbook treatment of
authenticated encryption. The key definitions and theorems form a chain:

**Definitions:**

- **AE-secure** (Definition 9.2): CPA-secure (Attack Game 5.2) + ciphertext
  integrity (Attack Game 9.1). Multi-query.
- **1AE-secure** (Definition 9.4): semantically secure (single-use key) +
  one-time ciphertext integrity. One-query.
- **CCA-secure** (Definition 9.5, Attack Game 9.2): left-or-right CCA with
  interleaved encryption and decryption queries.
- **1CCA-secure** (Definition 9.6): same as CCA-secure but restricted to a
  single encryption query (many decryption queries allowed).
- **1CCA-secure with AD** (Definition 9.10): 1CCA where encryption and
  decryption take associated data `d`. Decryption queries `(ĉ, d̂)` are
  rejected only if the pair `(ĉ, d̂)` was returned by the encryption oracle.

All CCA games use the left-or-right formulation: the adversary submits
`(m₀, m₁)` (or `(m₀, m₁, d)` for the AD variant) and receives `E(k, m_b)`,
guessing `b`.

**Key theorems:**

- **Theorem 9.1**: AE-secure → CCA-secure; 1AE-secure → 1CCA-secure.
  Bound: `CCAadv[A, E] ≤ CPAadv[B, E] + 2·Q_d · CIadv[B', E]`.

- **Theorem 9.2** (Encrypt-then-MAC, general):
  - If `E` is CPA-secure and `I` is a secure MAC → `E_EtM` is AE-secure.
  - If `E` is semantically secure and `I` is a one-time secure MAC → `E_EtM`
    is 1AE-secure.
  - Tight bounds: `CIadv[A, E_EtM] = MACadv[B, I]` and
    `CPAadv[A, E_EtM] = CPAadv[B, E]`.

- **Theorem 9.5** (Encrypt-then-MAC with AD, one-time):
  If `E` is semantically secure and `I` is a one-time secure MAC → `E_EtM` is
  **1CCA-secure with AD**. The MAC signs `(c, d)`.

**Section 9.6 (Theorem 9.5) is the closest structural match** to our target: it
is one-time, includes associated data, has no nonce, and proves CCA security.
However, it uses a **left-or-right** game, not the real-or-random game in our
`Defs.lean`.

**Assumptions used**: semantic security for the cipher (weakest possible),
one-time secure MAC (equivalent to one-time SUF-CMA). These are **strictly
weaker** than the assumptions in [Rog02] and [NRS14].

### [NRS14] Namprempre, Rogaway, Shrimpton 2014

*Reconsidering Generic Composition.*
https://eprint.iacr.org/2014/206.pdf

**Security formulation:** real-or-random combined game (ind$ + auth) with
associated data.

NRS14 revisits generic composition with careful attention to how results depend
on definitional choices — the type of encryption scheme (probabilistic, IV-based,
nonce-based) and the target security notion. The paper's central message is that
the conventional wisdom ("only Encrypt-then-MAC works") is an artifact of
considering only probabilistic encryption (pE) → probabilistic AE (pAE)
conversion.

**The nAE definition (Figure 4)** is a single combined game:

```
Adv^{nAE}(A) = Pr[A^{E(·,·,·), D(·,·,·)} => 1] - Pr[A^{$(·,·,·), ⊥(·,·,·)} => 1]
```

where `E(N, A, M)` returns real ciphertext, `D(N, A, C)` returns real
decryption, `$(N, A, M)` returns `|C|` random bits, and `⊥(N, A, C)` always
rejects. This is a **real-or-random CCA** game with associated data — the same
structure as ACD19's game and our `Defs.lean`.

**Key results:**

- **Theorem 1** (Security of A1–A9): For "favored" Encrypt-then-MAC variants
  composed from an IV-based encryption scheme `E` and a vector-input MAC `F`,
  the resulting nAE scheme is secure assuming `E` is ivE-secure (ind$) and `F`
  is PRF-secure. Reductions for schemes A1–A8 are **tight**.

- **Theorem 2** (Insecurity of other schemes): All A-schemes other than
  A1–A12 are insecure — concrete counterexamples are given.

- The eight "favored" A-schemes (Figure 2) systematically enumerate all secure
  ways to combine ivE + MAC → nAE, including both EtM-style (A5, A6: tag covers
  `(N, A, C)`) and MtE-style (A7, A8: tag covers `(N, A, M)`) variants.

**NRS14 supersedes [Rog02] for our purposes.** Both use real-or-random security
(ind$) and PRF assumptions, but NRS14 is more systematic: it identifies which
EtM variants are secure, proves tight bounds, and handles the IV-to-nonce
conversion carefully. [Rog02] remains relevant as the original source of the
AEAD-with-AD formalization and the PRF-based privacy argument.

**Differences from our target:** NRS14 is multi-query with nonces. Our target
([ACD19] / `Defs.lean`) is one-time and nonce-free. The security game structure
matches, but we need to adapt the one-time restriction from [BS] and drop the
nonce (justified by one-time key usage, as in [ACD19]).

**Assumptions used**: ivE-security (ind$, real-or-random) for the cipher,
**PRF** security for the MAC — same strength as [Rog02].

## The Mismatch

### The two axes of divergence

The references diverge on two independent axes:

1. **Game type: left-or-right vs. real-or-random.** [BN00] and [BS] use
   left-or-right games where the adversary submits `(m₀, m₁)` and guesses which
   was encrypted. [Rog02], [NRS14], and [ACD19] use real-or-random games where
   the adversary distinguishes real ciphertexts from uniformly random strings.
   Real-or-random is strictly stronger.

2. **Query model: multi-query vs. one-time.** [BN00], [Rog02], and [NRS14] allow
   multiple encryption queries. [ACD19] (and [BS] §9.6) restrict to a single
   encryption query (one-time). The one-time restriction matches the Signal
   protocol's key usage: each message key is used exactly once.

No single reference matches our target on both axes:

```
                       left-or-right          real-or-random
                     ┌──────────────────┬──────────────────────┐
  multi-query        │  BN00            │  Rog02, NRS14        │
                     │  (no AD)         │  (AD, nonces)        │
                     ├──────────────────┼──────────────────────┤
  one-time           │  BS §9.6         │  ACD19 / Defs.lean   │
                     │  (AD, no nonce)  │  (AD, no nonce)      │
                     └──────────────────┴──────────────────────┘
```

[BS] §9.6 occupies the bottom-left cell (one-time, left-or-right, with AD).
Our target ([ACD19] / `Defs.lean`) occupies the bottom-right (one-time,
real-or-random, with AD). Moving from left to right — from left-or-right
to real-or-random — requires the PRF assumption on the MAC.

### The hierarchy of security notions

```
IND-CCA-ror (ACD19, NRS14)                 -- strongest: real-or-random + CCA
        |
        |   equivalent to
        v
PRIV (IND$-CPA) + AUTH (Rog02, NRS14)      -- separated into two notions
        |               |
        | implies        | implies
        v               v
IND-CPA-lr (BN00, BS)   INT-CTXT (BN00, BS) -- weaker individual notions
```

### Why the game type matters for Encrypt-then-MAC

1. **BN00's IND-CPA-lr reduction for Encrypt-then-MAC (Theorem 4.3) works**
   because, in a left-or-right game, the MAC tag is consistent across both
   branches. The reduction samples its own MAC key `K_m` and computes
   `Tag(K_m, Encrypt(K_e, M_b))` regardless of which branch `b` the challenger
   selects. The tag structure is identical in both worlds, so it cancels out.
   [BS] Theorem 9.2 uses the same argument.

2. **The same reduction fails for IND$-CPA (real-or-random).** When the
   encryption oracle returns a random ciphertext `C_rand`, the reduction computes
   `(C_rand, Tag(K_m, C_rand))`. But the real-or-random game's `b = 1` branch
   should return a uniform element of `Ce × T`, not
   `(C_rand, Tag(K_m, C_rand))`. The MAC introduces a **deterministic
   correlation** between the two components that uniform sampling does not have.

3. **[Rog02] and [NRS14] bridge this gap with PRF security** of the MAC.
   [Rog02] Theorem 6 and [NRS14] Theorem 1 use PRF security of `F` to argue
   that `F_{K'}(H, C)` applied to a random input `C` is computationally
   indistinguishable from a uniformly random tag. This extra `Adv^{prf}_F` term
   in the bound is absent from [BN00] and [BS] precisely because those
   references use the left-or-right formulation where the correlation cancels out.

### What each reference contributes

| Reference | Structural match | Game match | Assumptions |
|---|---|---|---|
| [BN00] | No (no AD, multi-query) | No (left-or-right) | Weakest (CPA-lr + SUF-CMA) |
| [Rog02] | Partial (AD, but multi-query + nonces) | Yes (real-or-random) | PRF + IND$-CPA |
| [BS] §9.6 | **Best** (one-time, AD, no nonce) | No (left-or-right) | Weakest (semantic sec. + 1-time MAC) |
| [NRS14] | Partial (AD, but multi-query + nonces) | **Yes** (real-or-random CCA) | PRF + ivE |
| [ACD19] | Target | Target | — (what we want to prove) |

The natural proof strategy combines the structural template from [BS] §9.6
(one-time + AD + no nonce) with the real-or-random security argument from
[NRS14] (ind$ + PRF).

## Concrete Example of the Gap

To make the mismatch tangible, consider a "bad" MAC that is SUF-CMA secure but
is not a pseudorandom function:

```
Tag(K, M) = K ⊕ H(M)    where H is a collision-resistant hash function
```

This MAC is SUF-CMA secure: finding a new message with the same tag requires
either a hash collision or guessing the key `K`. However, it is NOT a
pseudorandom function: for a given key `K`, the tag is always of the form
`K ⊕ (something)`, which means only half the tag space is reachable.

With this MAC, Encrypt-then-MAC ciphertexts `(C, Tag(K', C)) = (C, K' ⊕ H(C))`
are distinguishable from uniformly random pairs `(C_rand, τ_rand)` because the
tag satisfies `τ = K' ⊕ H(C)` — a deterministic algebraic relationship with
`C` that a random `τ_rand` would not satisfy.

- **BN00's left-or-right game does NOT catch this.** The adversary sees
  `(Encrypt(K, M_b), K' ⊕ H(Encrypt(K, M_b)))` for `b ∈ {0, 1}`. The algebraic
  relationship `τ = K' ⊕ H(C)` holds in BOTH branches — it cancels out and
  provides no information about `b`.

- **ACD19's real-or-random game DOES catch this.** The adversary can distinguish
  `(Encrypt(K, M), K' ⊕ H(Encrypt(K, M)))` from `(C_rand, τ_rand)` by checking
  whether the algebraic relationship holds.

This example shows that BN00's result (under SUF-CMA) is genuinely insufficient
for ACD19's game. The gap is not merely technical — it reflects a real
security difference.

## Encrypt-then-MAC in libsignal

The Signal protocol's 1:1 message layer (`rust/protocol/`) is a concrete instance
of the Encrypt-then-MAC construction described above. This section maps each
formal component to the corresponding code paths.

### Key derivation — `MessageKeys::derive_keys` (`ratchet/keys.rs`)

The formal construction uses independently sampled keys `(K_e, K_m)`. In
libsignal, both keys are derived from a single chain-key seed via HKDF-SHA256:

```
HKDF-Expand(chain_key_material, "WhisperMessageKeys")
  → cipher_key (32 bytes) ‖ mac_key (32 bytes) ‖ iv (16 bytes)
```

**Formal mapping:**

| Formal | libsignal | Type |
|---|---|---|
| `K_e` | `(cipher_key, iv)` | `([u8; 32], [u8; 16])` |
| `K_m` | `mac_key` | `[u8; 32]` |

The keys are not independently sampled: they come from the same HKDF expansion.
From a security perspective this is standard — HKDF output is computationally
indistinguishable from independent keys when the input has sufficient
min-entropy.

The chain key itself advances after each message via
`ChainKey::next_chain_key`, ensuring each `MessageKeys` is used for exactly one
message. This one-time usage matches the one-time oracle model in [ACD19].

### Encryption — `message_encrypt` (`session_cipher.rs`)

The encryption path follows the formal EtM-with-AD template:

```
Formal                           libsignal
──────                           ────────
C  ← Encrypt(K_e, M)            ctext = aes_256_cbc_encrypt(ptext, cipher_key, iv)
                                           [session_cipher.rs:62]

    (serialize C into protobuf   serialized = version_byte ‖ protobuf(ratchet_key,
     wire message with protocol                counter, previous_counter, ctext,
     metadata)                                 pq_ratchet)
                                           [protocol.rs:88–103]

τ  ← Tag(K_m, (H, C))           mac = compute_mac(sender_id, receiver_id,
                                                    mac_key, serialized)
                                           [protocol.rs:104–109]

return (C, τ)                    serialized ‖ mac
                                           [protocol.rs:110]
```

### The MAC — `SignalMessage::compute_mac` (`protocol.rs`)

The MAC function is **HMAC-SHA256 truncated to 8 bytes**:

```rust
mac.update(sender_identity_key)      // associated data (part 1)
mac.update(receiver_identity_key)    // associated data (part 2)
mac.update(message)                  // version_byte ‖ protobuf (contains ciphertext)
result = finalize()[..8]             // truncated to MAC_LENGTH = 8
```

**Formal mapping to EtM-with-AD:**

| Formal | libsignal |
|---|---|
| Associated data `H` | `sender_identity_key ‖ receiver_identity_key` |
| Ciphertext `C` | `version_byte ‖ protobuf(ratchet_key, counter, ..., ctext)` |
| MAC input | `H ‖ C` (identity keys, then serialized message) |
| Tag `τ` | Truncated 8-byte HMAC-SHA256 |

This matches Rogaway's extension where the MAC covers both the header `H` and
the ciphertext `C`: `τ ← Tag(K_m, (H, C))`.

Note that the MAC input `C` here includes not only the raw AES-CBC ciphertext
but also protocol metadata (ratchet key, counters, PQ ratchet state) serialized
into the protobuf. From a security standpoint this is strictly stronger than
MACing the raw ciphertext alone — it authenticates the protocol framing as well.

### Decryption — `decrypt_message_with_state` (`session_cipher.rs`)

The decryption path follows the formal EtM order — **verify MAC first, then
decrypt**:

```
Formal                             libsignal
──────                             ────────
if Verify(K_m, C, τ) ≠ 1          mac_valid = ciphertext.verify_mac(
  return ⊥                            their_identity_key,
                                       local_identity_key,
                                       message_keys.mac_key())
                                   if !mac_valid → return error
                                           [session_cipher.rs:657–668]

return Decrypt(K_e, C)             ptext = aes_256_cbc_decrypt(
                                       ciphertext.body(),
                                       message_keys.cipher_key(),
                                       message_keys.iv())
                                           [session_cipher.rs:670–689]
```

The verify-then-decrypt order is critical: it ensures that `Decrypt` is never
called on unauthenticated data, preventing padding-oracle and related attacks.

### Summary of the mapping

| EtM component | Formal notation | libsignal code | File |
|---|---|---|---|
| Encryption key | `K_e` | `(cipher_key, iv)` | `ratchet/keys.rs:82–86` |
| MAC key | `K_m` | `mac_key` | `ratchet/keys.rs:84` |
| Key derivation | `KeyGen_e(), KeyGen_m()` | `MessageKeys::derive_keys` (HKDF) | `ratchet/keys.rs:90–112` |
| Encrypt | `Encrypt(K_e, M)` | `aes_256_cbc_encrypt(ptext, cipher_key, iv)` | `session_cipher.rs:62` |
| Tag | `Tag(K_m, (H, C))` | `SignalMessage::compute_mac(ids, mac_key, msg)` | `protocol.rs:178–196` |
| Verify | `Verify(K_m, C, τ)` | `SignalMessage::verify_mac(ids, mac_key)` | `protocol.rs:153–176` |
| Decrypt | `Decrypt(K_e, C)` | `aes_256_cbc_decrypt(body, cipher_key, iv)` | `session_cipher.rs:670` |
| Associated data `H` | header | `sender_id ‖ receiver_id` | `protocol.rs:190–191` |
| Ciphertext `C` | — | `version ‖ protobuf(metadata, ctext)` | `protocol.rs:99–103` |
| Tag output `τ` | — | 8-byte truncated HMAC-SHA256 | `protocol.rs:74, 194` |

### Differences from the textbook construction

1. **Key independence.** The formal construction samples `K_e` and `K_m`
   independently. libsignal derives both from a single chain-key seed via
   HKDF-SHA256. This is standard practice; a formal proof would model HKDF
   as a PRF/extract-then-expand and argue computational independence.

2. **MAC truncation.** The full HMAC-SHA256 output is 32 bytes; libsignal
   truncates to 8 bytes (`MAC_LENGTH = 8`). This weakens the MAC's
   forgery resistance from `2^{-256}` to `2^{-64}` per attempt. For
   INT-CTXT / SUF-CMA the relevant bound becomes
   `Adv^{suf-cma} ≤ q · 2^{-64}` where `q` is the number of forgery
   attempts, which is acceptable for online attacks.

3. **MAC scope.** The MAC covers more than just the raw ciphertext: it
   includes protocol metadata (version byte, ratchet key, counters,
   PQ ratchet state) as part of the serialized message, plus identity
   keys as associated data. This is a strengthening — it authenticates
   the protocol framing alongside the ciphertext.

4. **One-time usage.** Each `MessageKeys` is derived from a chain key that
   advances after every message, so each key is used at most once. This
   matches [ACD19]'s one-time oracle model and sidesteps multi-query
   complications (nonce reuse, key wear-out).

5. **No nonce in the AEAD interface.** Consistent with [ACD19], the AEAD
   scheme has no explicit nonce. Freshness comes from key uniqueness
   (each message gets a fresh `MessageKeys`), not from a nonce parameter.

### A second EtM construction: `aes256_ctr_hmacsha256` (`crypto.rs`)

There is a simpler EtM construction in `crypto.rs` used outside the message
layer (e.g., sealed sender encryption):

```rust
fn aes256_ctr_hmacsha256_encrypt(msg, cipher_key, mac_key):
    ctext = aes_256_ctr_encrypt(msg, cipher_key)    // AES-256-CTR
    mac   = hmac_sha256(mac_key, ctext)              // HMAC-SHA256
    return ctext ‖ mac[..10]                         // truncated to 10 bytes

fn aes256_ctr_hmacsha256_decrypt(ctext, cipher_key, mac_key):
    verify mac[..10] first (constant-time)
    then aes_256_ctr_decrypt(ctext, cipher_key)
```

This follows the same EtM pattern but with AES-256-CTR instead of AES-256-CBC,
no associated data, and a 10-byte (80-bit) truncated MAC. It is not part of the
Double Ratchet message layer and is not the focus of our formalization.

## Options for Phase 2

### Option A: Left-or-right 1CCA-lr with AD (BS-faithful)

Follow [BS] §9.6 (Theorem 9.5): prove Encrypt-then-MAC is 1CCA-secure with AD.

**What we prove:**
Encrypt-then-MAC one-time IND-CCA-lr advantage with AD ≤ symmetric encryption
semantic security advantage + MAC one-time SUF-CMA advantage.

**Assumptions:** Semantic security for encryption + one-time secure MAC — the
weakest possible.

**Primary reference:** [BS] Theorem 9.5.

**Pro:** Weakest assumptions. Clean textbook presentation with explicit bounds.
One-time + AD structure matches our setting exactly. No nonce.

**Con:** Does NOT connect to the game in `Defs.lean` (left-or-right vs.
real-or-random). Does not prove the property that the rest of the codebase
(Double Ratchet security proof) assumes.

### Option B: Real-or-random 1CCA-ror with AD (matches Defs.lean)

Prove Encrypt-then-MAC satisfies the existing game in `Defs.lean`.

**What we prove:**
Encrypt-then-MAC one-time IND-CCA-ror advantage with AD ≤ symmetric encryption
one-time IND$-CPA advantage + MAC one-time PRF advantage.

**Assumptions:** IND$-CPA (real-or-random privacy) for encryption + PRF security
for MAC.

**Primary references:** [BS] §9.6 for the one-time + AD structural template;
[NRS14] Theorem 1 / [Rog02] Theorem 6 for the real-or-random security argument
and PRF-based privacy bound.

**Pro:** Directly connects to `Defs.lean`. Proves the property that [ACD19]
actually uses. The stronger assumptions (IND$-CPA, PRF) are standard and
satisfied by all practical constructions (e.g., AES-CTR is IND$-CPA,
HMAC-SHA256 is a PRF).

**Con:** Stronger assumptions than Option A.

### Option C: Separate privacy + authenticity (Rogaway's decomposition)

Define privacy (IND$-CPA) and authenticity (AUTH) as separate AEAD notions.
Prove Encrypt-then-MAC satisfies both. Then prove that privacy + authenticity
implies ACD19's combined IND-CCA-ror game.

**What we prove:**
- Encrypt-then-MAC PRIV ≤ encryption IND$-CPA + MAC PRF
  ([Rog02] Theorem 6, line 1; [NRS14] Theorem 1, privacy half)
- Encrypt-then-MAC AUTH ≤ MAC PRF + 2^{−τ}
  ([Rog02] Theorem 6, line 2; [NRS14] Theorem 1, authenticity half)
- PRIV + AUTH → one-time IND-CCA-ror (general lemma)

**Primary references:** [NRS14] for the combined ind$ + auth definition;
[Rog02] for the original PRIV/AUTH separation.

**Pro:** Most modular. Each piece is reusable. The PRIV + AUTH → IND-CCA-ror
bridging lemma is independently useful.

**Con:** Most work. Three new definitions + three theorems.

### Option D: Both left-or-right and real-or-random

Prove both Option A ([BS]-faithful 1CCA-lr with AD) and Option B (real-or-random
1CCA-ror with AD, matching `Defs.lean`). This covers the full spectrum of
referenced papers.

**Pro:** Covers all referenced papers. Makes the left-or-right → real-or-random
gap explicit in the formalization itself.

**Con:** Most work overall.

### Option E: Left-or-right only, document the gap

Prove [BS]'s result (Option A). Document the gap with [ACD19]'s game as a known
limitation. Defer bridging to future work.

**Pro:** Simplest. Faithful to [BS].

**Con:** Leaves a gap between the construction's proven security and the game
that the rest of the codebase uses.

### Option F: NRS14-faithful with VCVio's `PRFScheme` (matches Defs.lean)

Follow [NRS14] Theorem 1 for scheme A5 (= A2.100_111, outer-tag EtM with
`T = F^tag(N, A, C)`), proven via Lemma 3 + Appendix A.2. Model the MAC as a
`PRFScheme` from VCVio rather than a `MacAlg`. Adapt to the one-time, nonce-free
setting of [ACD19]: our `etmAEAD` drops the nonce N (one-time key provides
freshness), uses independent keys (ke, km) instead of a shared PRF key L,
and has no IV derivation (deterministic cipher, IV absorbed into one-time key).

**What we prove:**
Encrypt-then-MAC one-time IND-CCA-ror advantage with AD ≤ PRF advantage of the
MAC + tag-guessing probability per decryption query + IND$-CPA advantage of
the base cipher.

```
Adv^{ot-cca-ror}_{EtM}(A) ≤ Adv^{prf}_F(B) + q_d/|T| + Adv^{ind$}_E(D)
```

where `q_d` upper-bounds the adversary's decryption queries.

**MAC primitive:** VCVio's `PRFScheme K (AD × C) T` — a keyed function
`eval : K → (AD × C) → T` with PRF security game `prfAdvantage`. No `Tag`/
`Verify` interface; verification is the equality check `t == prf.eval k (ad, c)`.

**Proof structure (following [NRS14] Lemma 3 + Appendix A.2, adapted to one-time):**

*Step 1 — PRF hybrid (game0 → game1).* Replace the real MAC `F_K(ad, c)` with
a random oracle `ρ(ad, c)` via a standard PRF reduction. Any adversary that
distinguishes the real EtM game from the ρ-world can be turned into a PRF
distinguisher. Cost: `Adv^{prf}_F(B)`.

*Step 2 — Auth bound (game1 → game2).* Disable decryption verification
(`verifyTag → pure false`). In the ρ-world, a decrypt query at `(ad*, c*)`
with `(ad*, c*) ≠ (ad, c)` requires guessing `ρ(ad*, c*)`, which is uniformly
random at a fresh point (probability `1/|T|`). Union bound over `q_d`
decryption queries gives `q_d/|T|`. Cost: `q_d/|T|`.

*Step 3 — Privacy reduction (game2 → game3).* Since verify is disabled in
both game2 and game3, no decryption query reaches `se.decrypt`. The IND$-CPA
reduction only needs to forward encryption to its oracle and always reject
decrypt. The `computeTag` change from random oracle to `$ᵗ T` is
distributional equality (cache written but never read; one-time fresh input =
uniform). Cost: `Adv^{ind$}_E(D)`.

**One-time adaptation from NRS14's multi-query setting:**

- Set `q_e = 1` (one encryption query). NRS14's nonce-non-repetition constraint
  is trivially satisfied.
- Drop the nonce parameter entirely: with a single encryption query and a fresh
  key (as in [ACD19]), the nonce serves no purpose. Formally, fix `N = ε` (the
  empty nonce) throughout.
- PRF security with `q_e = 1` query is weaker than multi-query PRF, so
  the bounds can only improve.
- The `q_d / 2^τ` authenticity term from NRS14 is retained faithfully as
  `q_d / |T|`. ACD19's "one-time" restricts encryption to one call; decrypt
  queries are unrestricted. The parameter `q_d` is kept explicit to avoid
  baking in a `q_d = 1` assumption. In Lean, `q_d` is tied to the adversary
  via `decryptQueryBound adv q_d`, which wraps VCVio's `IsQueryBoundP` on the
  decrypt-oracle index (following the Fiat-Shamir `signHashQueryBound` pattern
  in `VCVio.CryptoFoundations.FiatShamir.QueryBounds`).

**VCVio types and what needs to be defined:**

| Component | VCVio type | Status |
|---|---|---|
| MAC | `PRFScheme K (AD × C) T` | Available (`VCVio.CryptoFoundations.PRF`) |
| MAC security | `PRFScheme.prfAdvantage` | Available |
| Base cipher | `SymEncScheme` or equivalent | To be defined in `SecureMessaging` |
| Base cipher security | IND$-CPA advantage | To be defined in `SecureMessaging` |
| Decrypt query bound | `decryptQueryBound adv q_d` | Defined (`AEAD/Defs.lean`); wraps `IsQueryBoundP` |
| AEAD (composed) | `AEADScheme ProbComp M AD K C` | Already defined (`AEAD/Defs.lean`) |
| AEAD security | `distAdvantage` / `guessAdvantage` | Already defined (`AEAD/Defs.lean`) |

**Assumptions:** `prfAdvantage` for the MAC (from VCVio), IND$-CPA for the
base cipher (to be defined). Both are standard and satisfied by all practical
constructions (HMAC-SHA256 is a PRF, AES-CBC with random IV is IND$-CPA).

**Primary references:** [NRS14] Theorem 1 for A5, with bound from Figure 9;
proof via Lemma 3 (common decomposition) + Appendix A.2 (auth bound for A5).
Adapted to one-time by restricting `q_e = 1` and dropping nonces; `q_d` kept explicit.
[ACD19] Definition 2 / Figure 1 (target security game and one-time syntax).

**Pro:** Directly connects to `Defs.lean`. Uses existing VCVio infrastructure
(`PRFScheme`, `prfAdvantage`) without modification. Follows NRS14's proof
template, which is the cleanest real-or-random EtM proof in the literature.
The three-step structure (PRF hybrid → privacy reduction → authenticity bound)
is modular and each step corresponds to a self-contained Lean lemma.

**Con:** Stronger assumptions than Option A (PRF instead of SUF-CMA/one-time
MAC). Requires defining a base cipher type and IND$-CPA game in
`SecureMessaging` (VCVio does not provide these).

### VCVio gaps

Option F uses `PRFScheme` directly, bypassing `MacAlg`. However, the following
gaps in VCVio are worth tracking as upstream issues:

1. **No PRF → MAC bridge.** VCVio does not define a `MacAlg` from a
   `PRFScheme` (i.e., setting `tag k m := pure (prf.eval k m)` and
   `verify k m t := pure (t == prf.eval k m)`). This construction is
   standard and would let PRF-based proofs reuse `MacAlg`-based interfaces.

2. **MacAlg uses UF-CMA, not PRF or SUF-CMA.** The security game in
   `MacAlg.lean` is `UF_CMA_Advantage` (unforgeability on fresh messages),
   not strong unforgeability (SUF-CMA) or PRF security. For EtM proofs,
   SUF-CMA or PRF is needed; plain UF-CMA is insufficient (see the
   "Concrete Example of the Gap" section above for why).

3. **No PRF ⇒ UF-CMA reduction.** The standard result that PRF security
   implies UF-CMA (and SUF-CMA) is not formalized in VCVio.

These are upstream issues for `VCVio` (the `VCV-io` repository), not blockers
for Option F. Option F sidesteps all three by working with `PRFScheme` directly.

## Recommendation

**Option F** is the recommended approach. It achieves the same security goal as
Option B (one-time IND-CCA-ror with AD, matching `Defs.lean`) but is strictly
more concrete: it specifies the exact VCVio types, the proof structure, and
the security bound.

**Why Option F over Option B:**

- **Uses existing VCVio infrastructure.** The MAC is modeled as
  `PRFScheme K (AD × C) T` with `prfAdvantage` — both already defined in
  VCVio. No new MAC definition or security game is needed.

- **Follows NRS14 directly.** The three-step proof structure (PRF hybrid →
  privacy → authenticity) mirrors [NRS14] Theorem 1 for A5 (proven via Lemma 3
  + Appendix A.2), which is the cleanest real-or-random EtM proof in the
  literature. Each step is a self-contained Lean lemma.

- **One-time adaptation is straightforward.** Restricting to `q_e = 1` and
  dropping the nonce only simplifies NRS14's argument. The PRF assumption
  with a single query is weaker than multi-query PRF, so the bounds improve.

- **Option B is subsumed.** Option B describes the security goal and
  assumptions at a high level; Option F is its implementation plan with
  concrete types, proof steps, and bounds.

**What needs to be defined in `SecureMessaging`:**

1. A base symmetric encryption type (e.g., `SymEncScheme`) with an IND$-CPA
   security game.
2. The EtM construction composing a `SymEncScheme` and a `PRFScheme` into an
   `AEADScheme`.
3. Three reduction lemmas corresponding to Steps 1, 2a, and 2b of the proof.
4. The main theorem combining them into the bound
   `Adv^{ot-cca-ror}_{EtM} ≤ Adv^{prf}_F + Adv^{ind$}_E + q_d/2^τ`.

**Fallback:** Option A (BS-faithful 1CCA-lr) is the right choice if strict
faithfulness to a single textbook reference is the primary goal, accepting that
the result does not directly connect to the existing AEAD security game.

## Summary Table

### References comparison

| Aspect | BN00 | Rog02 | BS §9.6 | NRS14 | ACD19 / Defs.lean |
|---|---|---|---|---|---|
| Privacy game | lr (IND-CPA-lr) | ror (IND$-CPA) | lr (semantic) | ror (ind$) | ror (IND$-CPA) |
| CCA game | lr (IND-CCA-lr) | PRIV + AUTH | lr (1CCA-AD) | ror (nAE) | ror (IND-CCA-ror) |
| Encryption assumption | IND-CPA-lr | IND$-CPA | Semantic sec. | ivE (ind$) | — |
| MAC assumption | SUF-CMA | PRF | 1-time MAC | PRF | — |
| Nonce | No | Yes | No | Yes | No |
| Associated data | No | Yes | Yes | Yes | Yes |
| One-time | No | No | **Yes** | No | **Yes** |
| EtM security proved | IND-CCA-lr | PRIV + AUTH | 1CCA-lr + AD | nAE (ind$+auth) | ? (target) |
| Key theorem | 4.3 + 4.4 | Thm 6 | Thm 9.5 | Thm 1 | — |

### Option F — VCVio type mapping

| EtM component | Paper notation | VCVio / Lean type | Source |
|---|---|---|---|
| MAC scheme | F : K × X → {0,1}^τ | `PRFScheme K (AD × C) T` | `VCVio.CryptoFoundations.PRF` |
| MAC security | Adv^{prf}_F | `PRFScheme.prfAdvantage` | `VCVio.CryptoFoundations.PRF` |
| MAC key gen | K ←$ K | `PRFScheme.keygen` | `VCVio.CryptoFoundations.PRF` |
| MAC eval | F_K(ad, c) | `PRFScheme.eval k (ad, c)` | `VCVio.CryptoFoundations.PRF` |
| MAC verify | t = F_K(ad, c) ? | `t == prf.eval k (ad, c)` | Equality check (no `MacAlg`) |
| Base cipher | E : K_e × M → C | To be defined (`SymEncScheme`) | `SecureMessaging` (new) |
| Base cipher security | Adv^{ind$}_E | To be defined (IND$-CPA game) | `SecureMessaging` (new) |
| Composed AEAD | EtM[E, F] | `AEADScheme ProbComp M AD K C` | `SecureMessaging/AEAD/Defs.lean` |
| AEAD security | Adv^{ot-cca-ror} | `distAdvantage` / `guessAdvantage` | `SecureMessaging/AEAD/Defs.lean` |
| Bound | ≤ Adv^{prf} + Adv^{ind$} + 1/2^τ | Main theorem (new) | `SecureMessaging` (new) |

## References

- **[BN00]** Bellare, Namprempre. *Authenticated Encryption: Relations among
  notions and analysis of the generic composition paradigm.*
  ASIACRYPT 2000. https://eprint.iacr.org/2000/025.pdf

- **[Rog02]** Rogaway. *Authenticated-Encryption with Associated-Data.*
  CCS 2002. https://web.cs.ucdavis.edu/~rogaway/papers/ad.pdf

- **[ACD19]** Alwen, Coretti, Dodis. *The Double Ratchet: Security Notions,
  Proofs, and Modularization for the Signal Protocol.*
  EUROCRYPT 2019. https://eprint.iacr.org/2018/1037.pdf

- **[BS]** Boneh, Shoup. *A Graduate Course in Applied Cryptography.*
  Version 0.6, Jan. 2023. Chapter 9: Authenticated Encryption.
  https://toc.cryptobook.us/book.pdf

- **[NRS14]** Namprempre, Rogaway, Shrimpton. *Reconsidering Generic
  Composition.* EUROCRYPT 2014.
  https://eprint.iacr.org/2014/206.pdf
