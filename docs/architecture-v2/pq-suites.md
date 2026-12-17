# Architecture v2: hybrid post-quantum suites

> **Status: draft — pending Q01 external cryptographic review.** Milestone 1
> (§9-§10) pilots the hybrid signature on the box: keyd signs with it, `.com`
> verifies it through the critical-signature gate, and the webapp pins the
> box's ML-DSA key. Strict is enforced only where an installation's stored
> policy says so; no deployed installation has such a row. The encodings may
> still change. A deployed v1 byte string never changes because of this
> document (`IMPLEMENTATION-PLAN.md` §6.4).
>
> §26-§35 (2026-12-04) are the frozen Q01 v3 protocol family for 0.5 (plan `docs/security/q01-plan-v2.md`); they
> replace §19-§25 wherever both describe the same thing.

Implements plan packages Q02 (crypto implementation and cross-language
verification) and the protocol half of A04. Code:

| Piece | Rust | TypeScript |
|---|---|---|
| Strict parsing, v1 canonical bytes, v2 envelope header, suite registry | `rust/crates/flagship-protocol` | `packages/protocol/src/pqHybrid.ts` (header, purpose grammar); v1 encoders already in `packages/protocol/src/*.ts` |
| `flagship/hybrid-seal/v1`, `flagship/hybrid-sig/ed25519-mldsa65/v1`, key ids | `rust/crates/flagship-crypto` | `packages/protocol/src/pqHybrid.ts` |
| Shared vectors | `packages/protocol/test-vectors/pq-hybrid/` | same files |
| Key bindings, critical-signature gate (§9-§10) | `rust/crates/flagship-crypto/src/trust.rs` | `packages/protocol/src/pqTrust.ts`; webapp `lib/pqBinding.js` (verify only) |
| Binding and gate vectors | `packages/protocol/test-vectors/pq-binding/` | same file (`npx tsx tools/pq-binding-vectors.ts [--check]`) |

## 1. Notation

- `u8(n)`, `u16be(n)`, `u32be(n)`, `u64be(n)`: unsigned big-endian integers.
- `lp8(x) = u8(len x) || x`; `x` is at most 255 bytes wherever `lp8` is used.
- `||` is byte concatenation. ASCII strings are their bytes, no terminator.
- Integers carried in any v2 structure are at most `2^53 - 1`
  (`Number.MAX_SAFE_INTEGER`), so every port represents them exactly. Larger
  values are refused, not truncated.
- Error codes are stable strings, identical in Rust (`code()`) and TypeScript
  (`PqHybridError.code`), and are what the vectors' `expect` fields name.

## 2. Common rules

### 2.1 v1 canonical bytes (unchanged)

`tag|field|...|field`, UTF-8, as the TypeScript encoders build them with
`[...].join("|")`. The Rust builder (`flagship_protocol::CanonicalV1`)
reproduces every vector in `test-vectors/canonical-bytes.json` and the
`app-api-key`, `llm-promo-issue`, `backup-policy`, `service-env-change` and
`server-order` sets byte for byte. It accepts a strict subset of what the TS
encoders accept:

- text fields refuse `|` and control characters (0x00-0x1F, 0x7F) always,
  even where an older TS encoder did not guard;
- integers are `0..=2^53-1` (`int` allows `±(2^53-1)` for the `-1` marker);
- `js_number` accepts only values whose JavaScript `String(n)` and Rust
  rendering agree: integers up to `2^53-1`, and non-integers with
  `|n| >= 1e-6` (smaller ones switch to exponent form in JavaScript);
- list items are non-empty and contain no `,`; sorted lists sort by UTF-16
  code unit, as `Array.prototype.sort` does;
- bytes render as lowercase hex.

The strict parsing helpers (`flagship_protocol::parse`) are for every crate
that reads wire data: `parse_lower_hex(s, min, max)` (lowercase only, even
length, byte bounds checked before decoding), `parse_decimal_u64(s, max)`
(no sign, no leading zero), `split_fields_exact(s, n)` (exactly `n` fields),
`check_field_text`, `validate_purpose_tag`, `purpose_tag_of`.

### 2.2 Purpose tags

`<ns>/<segment>(/<segment>)*/v<N>`: `ns` is `flagship` (v2 always; v1 also
admits the legacy `pb`), 1 to 6 segments of `[a-z0-9][a-z0-9-]*` of at most
48 bytes, `N` in `1..=9999` without a leading zero, the whole tag at most 128
bytes. Every tag literal in `packages/protocol/src` passes (a Rust test scans
them). Error: `bad-purpose` (or `header-bad-value` inside a header).

### 2.3 Suite registry and key ids

| Id | Tag | Construction |
|---|---|---|
| `0x0001` | `flagship/hybrid-seal/v1` | X-Wing KEM, HKDF-SHA-512, AES-256-GCM |
| `0x0002` | `flagship/hybrid-sig/ed25519-mldsa65/v1` | Ed25519 AND ML-DSA-65 |

A suite id names one complete construction; there is no negotiation inside a
suite and no fallback between suites. Any other id is refused.

`keyId(suite, pk) = SHA-512(lp8("flagship/pq-key-id/v1") || u16be(suite) ||
u16be(len pk) || pk)[0..32]`. The suite is part of the input, so the same
bytes can never share an id across suites.

## 3. v2 envelope header (`flagship/envelope/v2`)

### 3.1 Wire

```
header = lp8("flagship/envelope/v2") || u16be(tlv_len) || TLV*
TLV    = u8(type) || u16be(len) || value
```

The whole header (21 + 2 + `tlv_len`) is at most **1024** bytes.

| Type | Field | Value | Presence |
|---|---|---|---|
| 0x01 | purpose | UTF-8 tag, 1..=128 bytes, §2.2 with ns `flagship` | required |
| 0x02 | suite | `u16be`, registered (§2.3) | required |
| 0x03 | sender key id | 32 bytes | required |
| 0x04 | recipient key id | 32 bytes | required for suite 0x0001, optional otherwise |
| 0x05 | installation id | 16 bytes | optional |
| 0x06 | authority generation | `u64be`, ≤ 2^53-1 | optional |
| 0x07 | session nonce | 32 bytes | optional |
| 0x08 | policy digest | 64 bytes (SHA-512) | optional |
| 0x09 | issued at (ms) | `u64be`, ≤ 2^53-1 | required |
| 0x0A | expires at (ms) | `u64be`, ≤ 2^53-1, > issued at | optional |
| 0x0B | body length | `u32be`, ≤ 1,048,576 + 4096 | required |

### 3.2 Rules

- Types appear in strictly ascending order. A repeated type is
  `header-duplicate-field`; a decrease is `header-field-order`.
- **Unknown types are refused** (`header-unknown-field`), including 0x00 and
  anything above 0x0B. There is no ignorable extension range: a new field
  needs a new header tag (`flagship/envelope/v3`), so an old verifier can
  never silently skip a field a new signer meant to be binding.
- Optional fields are absent or full length. A present-but-empty field is
  `header-field-length`; "unset" has exactly one encoding, absence.
- Fixed-size fields must have exactly their size (`header-field-length`).
- Decoders re-encode and compare with the input bytes; there is exactly one
  encoding per header.
- `decode_envelope` requires the bytes after the header to be exactly
  `body_len` long (`body-length`): no trailing data, no short bodies.
- Freshness (issued/expires against a clock), replay (session nonce) and
  generation policy are the caller's checks; the header only carries and
  binds them.

### 3.3 Decode check order (both ports)

1. fewer than 21 bytes: `header-truncated`; first 21 bytes not the magic:
   `header-bad-magic`; no length: `header-truncated`;
2. 23 + `tlv_len` > 1024: `header-too-large`; fewer bytes than that:
   `header-truncated`;
3. per TLV, in order: incomplete type/length/value `header-truncated`;
   unknown type; duplicate; order; length (`header-field-length`);
   value (`header-bad-value`: non-UTF-8 purpose, unregistered suite);
4. missing required field, checked purpose, suite, sender, issued at, body
   length: `header-missing-field`;
5. semantic checks: purpose length, purpose grammar, integers ≤ 2^53-1,
   expires > issued, body length bound (`header-bad-value`), seal without a
   recipient (`header-missing-field`);
6. re-encode mismatch: `header-bad-value`.

## 4. `flagship/hybrid-seal/v1`

Public-key encryption of one message to one recipient. **Not sender
authenticated**: the sender key id is bound into the key schedule but nothing
proves who sealed. Authority requires a signature (§5) over the sealed bytes
or inside the plaintext; that composition is an open question (§8).

### 4.1 X-Wing revision

The KEM is X-Wing as specified in **draft-connolly-cfrg-xwing-kem-11**
(2026-09-23, the newest revision when this was written).

- RustCrypto `x-wing 0.1.1` says it matches draft **06**; `@noble/post-quantum
  0.7.1` (`ml_kem768_x25519` in `hybrid.js`) cites the draft without a
  revision.
- The algorithm text of drafts 06 and 11 differs only editorially (SHAKE256
  output given in bits instead of bytes, ASN.1 module, implementation list);
  the change log since 06 lists no computational change. The Appendix C
  known-answer vectors of 06 and 11 are byte-identical, and identical to
  `x-wing`'s own `tests/test-vectors.json`.
- **Both implementations pass the draft-11 Appendix C vectors**
  (`xwing-draft11-kats.json`): key generation from the seed, derandomized
  encapsulation, decapsulation. Their combiners are the same:
  `SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")`.
- One behavioural difference was found and closed: the draft says nothing
  about an all-zero X25519 shared secret. noble throws on it (in encapsulation
  and decapsulation); `x-wing`'s default `DecapsulationKey` accepts it. The
  Rust side therefore uses `DecapsulationKeyRejectNonContrib` and validates
  recipient public keys (§4.2), so both refuse identically. CFRG has said the
  RFC will pick one behaviour; revisit when it does.

Sizes: public key 1216 (`pk_M` 1184 || `pk_X` 32), secret key 32 (the seed),
encapsulation 1120 (`ct_M` 1088 || `ct_X` 32), shared secret 32.

### 4.2 Keys

- Secret key: the 32-byte X-Wing seed. Generated from the OS RNG; never
  derived from an Ed25519 or other seed.
- Public key validation (`bad-public-key`): exactly 1216 bytes; the ML-KEM
  part passes the FIPS 203 §7.2 modulus check (every 12-bit coefficient below
  3329); the X25519 part is not in the small-order subgroup (checked as
  X25519 with a fixed clamped scalar yielding zero, which happens exactly for
  small-order points).
- `recipient key id = keyId(0x0001, pk)`.

### 4.3 Key schedule

```
(ss, enc) = X-Wing.Encapsulate(pk)              eseed = 64 fresh bytes:
                                                  [0..32) ML-KEM coins,
                                                  [32..64) X25519 ephemeral
header    = envelope header: suite 0x0001, recipient key id, sender key id,
            purpose, caller fields, body_len = 1120 + len(plaintext) + 16
info      = lp8("flagship/hybrid-seal/v1") || u16be(0x0001)
         || lp8(purpose) || sender_key_id (32) || recipient_key_id (32)
         || u32be(len header) || header
         || u8(n) || (u16be(len c_i) || c_i) for i in 1..n     caller context
         || enc (1120)
PRK       = HKDF-Extract(salt = "flagship/hybrid-seal/v1", IKM = ss)   SHA-512
OKM       = HKDF-Expand(PRK, info, 44)
key       = OKM[0..32]     nonce = OKM[32..44]
ct || tag = AES-256-GCM(key, nonce, aad = header || enc, plaintext)
```

The info binds suite id, purpose, sender id, recipient key id, every header
field, the caller's context fields (count and each length, so fields cannot be
merged, split, dropped or added) and the full encapsulation. The suite id,
purpose and key ids appear both inside the header and explicitly so the
binding does not depend on the header layout. The context is not transmitted:
both sides supply it (e.g. server name, boot session id).

**Nonce.** Every message has its own encapsulation, so each AES key encrypts
exactly one plaintext and any fixed nonce would be safe. The nonce is derived
from the same HKDF output rather than fixed so the construction has no
special constant and a future multi-message mode cannot silently inherit a
constant nonce. This does not protect against an RNG failure: a repeated
`eseed` with the same recipient and transcript repeats key and nonce, which
breaks GCM. `seal_with_randomness` / `hybridSealWithRandomness` exist only for
vectors (§8 asks whether to hedge).

### 4.4 Wire and bounds

`sealed = header || enc (1120) || ct || tag (16)`, with `len ct = len
plaintext`.

| Bound | Value | Error |
|---|---|---|
| plaintext | ≤ 1,048,576 bytes | `plaintext-too-large` |
| context | ≤ 16 fields, each ≤ 1024 bytes | `context-too-large` |
| header | ≤ 1024 bytes | `header-too-large` |
| body | exactly `body_len`, ≥ 1136 | `body-length` |

### 4.5 Opening, in order

1. caller inputs: expected purpose grammar (`bad-purpose`), context bounds;
2. header and body (§3.3);
3. suite is 0x0001 (`suite-mismatch`); purpose equals the expected purpose
   exactly (`purpose-mismatch`); recipient key id equals the opener's
   (`recipient-mismatch`);
4. body at least 1136 bytes (`body-length`); plaintext bound;
5. X-Wing decapsulation, refusing a non-contributory X25519 result; HKDF;
   AES-GCM open.

Every failure in step 5 is the single code `decrypt-failed` (ML-KEM's
implicit rejection, a low-order `ct_X`, wrong context, any tampered byte of
header, encapsulation, ciphertext or tag). Steps 1-4 refuse only on public
data and may name their cause.

## 5. `flagship/hybrid-sig/ed25519-mldsa65/v1`

### 5.1 Keys and encodings

| | Bytes | Layout |
|---|---|---|
| secret key | 64 | Ed25519 RFC 8032 seed (32) `||` ML-DSA-65 `KeyGen_internal` seed ξ (32) |
| public key | 1984 | Ed25519 key (32) `||` ML-DSA-65 key (1952) |
| signature | 3373 | Ed25519 signature (64) `||` ML-DSA-65 signature (3309) |

The two seeds are independent random values; neither is derived from the
other or from any existing Flagship key. Signer key id = `keyId(0x0002, pk)`.
Private material zeroizes on drop (Rust: `ed25519-dalek` and `ml-dsa` with
`zeroize`; TS: expanded ML-DSA keys are wiped after use, best effort).

### 5.2 Signed message

```
M' = lp8("flagship/hybrid-sig/ed25519-mldsa65/v1") || u16be(0x0002)
  || ed25519_pk (32) || mldsa65_pk (1952)
  || lp8(purpose) || u32be(len payload) || payload
```

- Ed25519 signs `M'` (pure Ed25519).
- ML-DSA-65 signs `M'` with the FIPS 204 context string
  `"flagship/hybrid-sig/ed25519-mldsa65/v1"` (38 bytes). The vectors use the
  deterministic variant (rnd = 32 zero bytes); production signing is hedged
  (32 fresh bytes). Verification is the same for both.

Binding both public keys into the message both components sign follows the
association-binding idea of the IETF LAMPS composite-signature drafts, so a
component cannot be lifted into a signature under a different key pairing.
Unlike those drafts there is no pre-hash: payloads are bounded at 1 MiB.

For a v2 envelope the payload is the encoded header followed by the body and
`purpose` is the header's purpose.

### 5.3 Verification

1. Public key (`bad-public-key`): 1984 bytes; the Ed25519 part is canonical,
   torsion-free and not the identity. The ML-DSA part is decoded as FIPS 204
   `pkDecode` (no further validity condition exists).
2. Purpose grammar (`bad-purpose`); payload ≤ 1 MiB (`payload-too-large`).
3. Signature exactly 3373 bytes, else `bad-signature`.
4. **Both** components must verify over `M'`; either failing is
   `bad-signature`. There is no classical-only or PQ-only mode.

**Strict Ed25519 profile.** Ports must agree on every signature, including
ones a malicious key holder crafts. `ed25519-dalek`'s `verify_strict` is
cofactorless and refuses small-order R and A; noble's verify is cofactored.
They can disagree only when R or A carries a torsion component. Both ports
therefore refuse non-canonical, small-order and torsion-carrying A (step 1)
and R (TS checks R explicitly; Rust's cofactorless equation cannot hold for a
torsion-carrying R once A is torsion-free), and refuse S ≥ L. The vector
`ed25519-cofactored-only` is a signature noble's plain verify accepts and both
strict verifiers refuse.

**Suite stripping.** Neither component signs anything but `M'`, which starts
with the hybrid suite tag. The vectors check that the Ed25519 half does not
verify over the payload, `purpose|payload`, `purpose || payload` or `M'`
without its tag, and that the ML-DSA half does not verify with an empty
context or over the bare payload. A verifier that only knows classical
Ed25519 cannot be handed a hybrid signature's component as a valid signature
on the payload.

## 6. Vectors

| File | Contents |
|---|---|
| `pq-hybrid/xwing-draft11-kats.json` | draft-11 Appendix C, transcribed verbatim |
| `pq-hybrid/vectors.json` | key ids, raw X-Wing cases, envelope headers (2 valid, 21 invalid), seals (3 valid, 24 invalid, 5 bad recipient keys, 3 bad inputs), signatures (3 valid, 18 invalid, oversize payload, suite-stripping checks) |

**The TypeScript port generates** `vectors.json` (`npx tsx
tools/pq-hybrid-vectors.ts`; `--check` fails if stale). The Rust tests
(`cargo test -p flagship-protocol -p flagship-crypto`) reproduce every
deterministic output byte for byte (public keys, key ids, sealed bytes,
signatures, `M'` digests) and refuse every invalid case with its exact code;
the TS tests (`npx vitest run packages/protocol/tests/pqHybridVectors.test.ts`)
do the same. Both run the draft KATs through their own X-Wing.

Negative coverage: each signature component zeroed, missing, reordered or
tampered; swapped key association (genuine halves from two signers under a
mixed public key); another signer's key; wrong purpose or payload; bad
Ed25519 keys (identity, torsion, non-canonical); tampered `ct_M`, `ct_X`,
all-zero `ct_X`, ciphertext, tag, header fields, stripped optional field,
rewritten purpose, suite or recipient id; wrong, dropped, added and merged
context; wrong recipient; truncation and trailing bytes; oversize inputs;
every header rule in §3.

## 7. Implementations and versions

All pinned exactly and at least two weeks old on 2026-10-23.

- Rust: `x-wing =0.1.1` (with `ml-kem 0.3.2`, `x25519-dalek =3.0.0`),
  `ml-dsa =0.1.1`, `ed25519-dalek =3.0.0`, `hkdf =0.13.0`, `sha2 =0.11.0`,
  `aes-gcm =0.11.1`, `zeroize =1.9.1`, `getrandom =0.4.3`, `rand_core
  =0.10.1`. Too-new transitive releases were held back in `Cargo.lock`
  (`ml-kem 0.3.3`, `ctutils 0.4.5`, `inout 0.2.5`, `libc 0.2.191`, `syn
  3.0.9`, `unicode-ident 1.0.27`).
- TypeScript: `@noble/post-quantum 0.7.1` (bundles `@noble/curves`,
  `hashes`, `ciphers` 2.4.0 for itself); the port's own Ed25519, HKDF, SHA-512
  and AES-GCM use the package's existing `@noble/curves 2.2.0`, `@noble/hashes
  1.8.0` and `@noble/ciphers 1.3.0`.
- None of these has had an independent audit of the versions pinned; the
  `x-wing` README says so, and noble's `hybrid.ts` header calls its hybrid
  *API* "flawed and likely redundant" (its X-Wing preset still matches the
  KATs). Randomness failure is a returned error in Rust (`randomness`), never
  a panic: provider APIs draw from a pre-filled buffer and a draw of the wrong
  size is refused.

## 8. Open questions for the Q01 reviewer

1. **Non-contributory X25519.** Both ports refuse an all-zero X25519 secret
   and small-order recipient keys. Confirm, and track CFRG's final choice.
2. **KDF over X-Wing.** X-Wing's output is already a binding KEM secret. Is the
   extra HKDF-SHA-512 with the full transcript in `info` (and the header again
   as AAD) sound and sufficient domain separation, and is the salt choice
   right?
3. **AEAD.** AES-256-GCM is not key-committing. Does any intended use (several
   recipients, key-search partitioning oracles) need a committing AEAD or a key
   commitment in the body? Should encapsulation randomness be hedged (e.g.
   mixed with a hash of the plaintext and a long-term secret) against RNG
   failure, or should the AEAD be nonce-misuse resistant?
4. **Sender authentication.** Specify how seal and signature compose (sign the
   sealed bytes with the sender key id as signer, or sign inside the
   plaintext), including replay windows for the session nonce and the issued
   and expires fields.
5. **Hybrid signature transcript.** Compare `M'` with the current LAMPS
   composite draft (prefix, label, pre-hash, context handling). Is binding both
   public keys plus the ML-DSA context string enough for non-separability and
   for preventing a component from being reused under another suite? Should
   the payload be pre-hashed for constrained devices?
6. **Key ids.** 32 bytes of SHA-512 over suite and key. Adequate as a binding
   identifier (collisions), or should the full key digest be bound where key
   ids appear?
7. **Strict Ed25519.** Refusing torsion components and the identity cannot
   affect honestly generated keys. Confirm the profile is acceptable for every
   planned verifier (boot client, Swift, Kotlin, Workers).
8. **Independent seeds.** Two independent 32-byte seeds versus one root seed
   expanded under documented labels: which is preferable for custody, backup
   and recovery?
9. **Bounds and side channels.** 1 MiB payload/plaintext, 16 × 1024-byte
   context, 1 KiB header. JavaScript offers no constant-time guarantee; are the
   noble implementations acceptable on the webapp and Workers for verification
   only (the keyless-web rule keeps private keys out of website JavaScript)?
10. **Error oracle.** `decrypt-failed` merges every post-header failure, but
    timing differs between an X25519 refusal and a GCM tag failure. It only
    reveals what the submitter chose; confirm that is acceptable.
11. **Rollout.** Nothing here implements the `legacy → capable → prepared →
    enforced → retired` state machine (§6.5). Suite ids are bound into every
    transcript so stripping is detectable, but anti-downgrade enforcement lives
    with Q03/Q04.

## 9. Key bindings: `flagship/pq-key-binding/v1`

Every identity that signs critical messages gets an ML-DSA-65 key bound to its
existing Ed25519 key. The binding is a mutual proof of possession: the two
keys sign one statement together with the hybrid suite (§5) under the public
key `ed25519_pk || mldsa65_pk`, so neither key can be paired with a key whose
holder did not sign.

### 9.1 Statement and wire

```
statement = "flagship/pq-key-binding/v1|<role>|<subjectId>|<ed25519PubHex>|<mldsa65PubHex>|<issuedAt>"
signature = hybrid-sig(sk = ed25519 seed || ML-DSA seed,
                       purpose = "flagship/pq-key-binding/v1", payload = statement)
wire      = { v: 1, role, subjectId, ed25519PubHex, mldsaPubHex, issuedAt, signature }
```

- `role` is one of `account-irk`, `admin-root`, `device`, `box-stk`,
  `boot-key`. The subject is the account name (IRK, admin root), the device id,
  or the server domain (STK, boot key).
- `subjectId` matches `^[a-z0-9][a-z0-9._:@-]{0,252}$` (so it is already
  canonical: lower case, no `|`).
- Hex is lowercase; `ed25519PubHex` 64 characters, `mldsaPubHex` 3904,
  `signature` 6746 (3373 bytes). `issuedAt` is milliseconds, `0..=2^53-1`.
- The wire object has exactly those seven keys and `v: 1`; anything else is
  `binding-malformed`.
- The ML-DSA seed is 32 fresh bytes from the OS RNG, never derived from the
  Ed25519 seed or any other key (§5.1, open question 8).

### 9.1.1 The compact `release-key` binding (wire `v: 2`)

The Ed25519 half of a hybrid signature signs the whole hybrid message M' (§5), which for a v1 binding is
6,095 bytes: the statement repeats the 1,952-byte ML-DSA public key as 3,904 hex characters, and M' carries
it again. The `release-key` role's Ed25519 key lives on a YubiKey, whose PIV applet takes about 3 KB of message
per signature (measured on firmware 5.7.4: 3,000 bytes sign; the 6,095-byte statement is refused). So the
release key uses a statement without the repeat; M' still contains `ed25519_pk || mldsa65_pk`, so both halves
still sign over both keys:

```
statement = "flagship/pq-key-binding/v2|<role>|<subjectId>|<ed25519PubHex>|<issuedAt>"
signature = hybrid-sig(sk, purpose = "flagship/pq-key-binding/v2", payload = statement)
wire      = { v: 2, role, subjectId, ed25519PubHex, mldsaPubHex, issuedAt, signature }
```

- Only `role: "release-key"` may use `v: 2`; any other role on `v: 2` is `binding-malformed`. Every other
  role stays on v1, and v1 release-key bindings keep verifying. No verifier tries one version after the other:
  the wire's `v` picks the statement and the purpose tag, and a different `v` is refused.
- The purpose tag differs, so a v1 signature is not a v2 binding and the reverse (vectors
  `bindingsV2.invalid`, adversarial AT-ENV-21g).
- The message the YubiKey signs is about 2,190 bytes for a binding, and 2,273-2,535 for the per-release
  companions (release endorsement, CA lease, box artifact); `scripts/pq-release-key.test.ts` fails if any of them
  grows past 2,700.
- Ports: TypeScript `pqTrust.ts` (`canonicalPqKeyBindingV2`), Rust `flagship-crypto` `trust.rs`
  (`canonical_binding_versioned`), the box installer's `installer/verify-box-artifact.sh`; vectors
  `bindingsV2` in `test-vectors/pq-binding/vectors.json` and the compact cases of `box-artifact/pq-vectors.json`.

### 9.2 Verification, in order (TS, Rust and webapp agree on every code)

The verifier supplies what it already trusts: `role`, `subjectId`, the
trusted Ed25519 key (pinned or registered), optionally the ML-DSA key it has
already pinned, `now`, and optionally `minIssuedAt`.

1. Wire shape, then the signature, Ed25519 and ML-DSA hex, then `issuedAt`:
   `binding-malformed`. An unknown role is `binding-role`; a subject outside
   the grammar is `binding-subject`.
2. Role and subject differ from the expected ones: `binding-role`,
   `binding-subject`.
3. `ed25519PubHex` is not the trusted key: `binding-key-mismatch`.
4. A pinned ML-DSA key exists and differs: `binding-pq-key-changed`.
5. `issuedAt > now + 300000`: `binding-future`. `issuedAt < minIssuedAt`:
   `binding-stale` (a binding older than the one already pinned).
6. The hybrid public key fails §5.3 step 1: `bad-public-key`.
7. The hybrid signature fails over the statement: `bad-signature`. A
   classical-only signature, either half alone, a half zeroed, a half lifted
   from another binding (substituted Ed25519 or ML-DSA key), or a relabelled
   role, subject or time all end here.

A binding is never re-used under another role or subject; a verified binding
is an in-memory value the gate accepts only from the verifier (TS: a
module-private registry; Rust: a type with private fields).

### 9.3 Where bindings live (milestone 1)

- **Box STK.** keyd generates `identity-mldsa.key` (hex, 0400) next to the
  STK on its first `serve`, in both backends, and signs with both keys through
  `sign.hybrid` under the same purpose list as `sign` (`docs/keyd.md`). keyd
  signs `flagship/pq-key-binding/v1` only as `box-stk`, only naming its own two
  keys, and never with `sign` alone.
- **`.com`** stores bindings in D1 `pq_key_bindings` (migration 0111) only
  when they verify under the key it already trusts (for `box-stk`, the
  registered STK), keeps the first ML-DSA key per Ed25519 key (a different one
  is `409 pq-key-changed`: whoever can forge the classical half must not be able
  to rebind it), and serves one only while its Ed25519 key is the identity's
  current key: `PUT`/`GET /api/server/:host/pq-key-binding`. `.com` is a relay,
  not a trust root.
- **Clients** verify under the STK they pinned and pin the ML-DSA key
  (`decideBoxPqKeyPin` in `boxKeyPin.ts`; webapp `acceptStkPqBinding`). A
  different ML-DSA key is a key change the owner must confirm, as for the STK.
- **Account IRK, admin root, device**: milestone 2, §11.
- **Boot key**: the format and vectors cover it; issuing it needs the boot
  client (the boot key's private half lives on `/boot`, outside the daemon).

## 10. The critical-signature gate: `verifyCriticalSignature`

### 10.1 Inputs

| Input | Meaning |
|---|---|
| `message` | v1-style canonical bytes, `<purpose>|...` |
| `expectedPurpose` | the purpose the verifier expects; §2.2 grammar with ns `flagship` |
| `envelope` | `{ suite, signature }`; `suite` is `ed25519/v1` (64-byte signature) or `hybrid-ed25519-mldsa65/v1` (3373 bytes), lowercase hex |
| signer | the Ed25519 key the verifier trusts for this signer |
| `binding` | the signer's verified binding (§9), or none |
| `policy` | the scope's `PolicyState` (`assurancePolicy.ts`); strict is in force when `profile = strict` and `rollout` is `enforced` or `retired` |

For a hybrid envelope the purpose passed to §5 is the message's own tag, so
the hybrid transcript binds it.

### 10.2 Rules, in order

1. `expectedPurpose` fails the grammar: `bad-purpose`. The message's tag
   (bytes before the first `|`, strict UTF-8) differs: `purpose-mismatch`.
2. Any other suite: `unknown-suite`. Signature not lowercase even-length hex:
   `bad-signature`. Signer key not 32 bytes of hex: `bad-public-key`.
3. A binding for another Ed25519 key: `binding-key-mismatch`.
4. **Strict in force**: a classical envelope is `strict-requires-hybrid`; no
   binding is `strict-requires-binding`.
5. Hybrid envelope: no binding is `no-binding`; otherwise both components must
   verify (§5.3) under the binding's key, else `bad-signature`.
6. Classical envelope (only outside strict): strict-profile Ed25519 over the
   message, else `bad-signature`.

The verdict names the suite accepted and whether strict was in force.

**No downgrade by stripping.** Which suite is required comes from the policy,
never from the envelope: removing the hybrid signature, relabelling it
`ed25519/v1`, or presenting its Ed25519 half as a classical signature is
refused under strict (step 4) and fails verification otherwise (the Ed25519
half signs `M'`, not the message; §5.3). A signature whose length does not
match its claimed suite fails. A hybrid signature that is offered must verify
even outside strict: a verifier never falls back to the classical signature
beside it.

### 10.3 Where the gate runs (milestone 1)

- `POST /api/daemon-status`: the box sends its classical `signature` (still
  verified, for clients that read it) and `pqSignature: { suite:
  "hybrid-ed25519-mldsa65/v1", signature }` once `.com` holds its STK binding.
  `.com` runs the gate whenever `pqSignature` is present or the installation
  is strict; a refusal is `403 signature refused: <code>`.
- `PUT /api/server/:host/boot-key`: beside the v1 signature the box sends
  `hybridSignature`, the STK's hybrid key over
  `flagship/boot-key-binding/v2|<serverDomain>|<bootPubHex>|<issuedAt>` (the
  same fields as v1, which stays readable). `.com` gates it (D1
  `server_boot_key_hybrid`) and serves it with the v1 wire. A client that has
  pinned the box's ML-DSA key refuses a boot-key binding without it.
- Policy state comes from D1 `assurance_policy_states` (scope `installation`,
  the server domain). No row is legacy; a row with a profile or rollout this
  code does not know is read as strict and enforced, so a corrupt or newer row
  never weakens a scope. Owner-signed changes write these rows (§11.3).

### 10.4 Vectors

`test-vectors/pq-binding/vectors.json`: three signers with fixed seeds; five
valid bindings (one per role) with their statements; 31 refusals (substituted
Ed25519 or ML-DSA key, swapped fields, either signature half missing or zeroed,
classical-only, wrong or relabelled role, subject, key, stale, future, every
malformed shape, an identity Ed25519 key); 27 gate cases (classical and hybrid
under compatibility, strict and the not-yet-in-force states, a stripped or
relabelled suite, no binding, another signer's binding, tampered messages,
wrong purpose, unknown suite, the boot-key binding v2). TS, Rust and the
webapp check every case; Rust re-signs every binding byte for byte.

### 10.5 Open questions for the Q01 reviewer (additions)

12. The binding statement repeats both keys that `M'` already binds; is the
    redundancy useful (explicit association in the signed text) or noise?
13. Freshness: bindings carry `issuedAt` but no expiry; anti-rollback is the
    verifier's `minIssuedAt` (its pin). Is a lifetime needed for long-lived
    identity keys?
14. First-ML-DSA-key-wins on `.com` and on clients means a lost keyd state
    needs an STK change to rebind. Is that the right recovery boundary?
15. A box reports `pqSignature` only after its binding is confirmed on `.com`,
    and `.com` refuses a hybrid signature it cannot check. Confirm that a
    failure to verify an offered hybrid signature must never fall back to the
    classical one.

## 11. Milestone 2: phone-held identities and the owner's policy

### 11.1 Ports

Swift (`apps/mobile/shared`) and Kotlin (`apps/mobile/android`) port §3–§5,
§9, §10 and `assurancePolicy.ts`, and read the same vector files as TS, Rust
and the webapp (`pq-hybrid` with the X-Wing KATs, `pq-binding`,
`assurance-policy`). The webapp ports the gate and the policy, verify-only
(`lib/pqBinding.js`, `lib/assurancePolicy.js`); it never holds an ML-DSA seed
(keyless-web rule) and seals nothing hybrid yet.

### 11.2 Keys on user devices

- One ML-DSA-65 key per identity per holding device: 32 fresh bytes from the
  OS RNG, never derived from the UMK, the admin root or any other key, never
  exported, escrowed, put in a pairing bundle or a recovery record. **Exception
  since 0.5 (§25):** the `account-irk` role's seed is derived from the IRK's own
  seed, so every holder of the account root holds the same key.
- Custody, labelled exactly: a software seed wrapped by a hardware key that
  needs biometric-or-credential authentication is **"PQ, hardware-wrapped"**
  (Android: an Android Keystore AES-GCM key; iOS 18–25: the Secure Enclave
  wrap the app already uses for the UMK). A key generated inside the Secure
  Enclave (`SecureEnclave.MLDSA65`, iOS 26 and later) is **"hardware PQ"**;
  it is used only for the `device` role, the only one that never leaves the
  device by design. Android 16's Keystore offers no ML-DSA.
- Roles: `account-irk` (subject = account name, key = the account IRK),
  `admin-root` (subject = account name, key = the pinned admin root),
  `device` (subject = the 32-hex device id, key = that device's grant key).
  The device that first holds the IRK or admin root binds it; `.com` keeps the
  first ML-DSA key per Ed25519 key, so the other devices act under strict
  through their own `device` bindings (policy changes take `admin-device`
  signers).
- When: account creation (IRK, device, admin root), device enrollment
  (device), admin-root setup or rotation (admin root). Existing accounts bind
  at the next unlock in the background with the keys that unlock already
  opened; nothing prompts again, and a refusal or a network failure waits for
  a later unlock.
- Studio (Mac, Windows, Linux) never signs as an account device (it only
  agrees an X25519 key for pairing and verifies recipes), so it holds no
  ML-DSA key.

### 11.3 `.com`

- `PUT /api/accounts/:u/pq-key-bindings` (no other auth: the binding proves
  possession) stores a binding only under the key `.com` already trusts for
  the identity: the account's current IRK, its pinned admin root, the live
  device row's key. `200`; `409 stale` (already stored); `409 pq-key-changed`
  (another ML-DSA key holds this Ed25519 key); `403 <code>`; `404` unknown
  device. `GET` (account read token) serves the current ones; the device-grant
  book (`GET /api/users/:u/device-grants`) carries them too: `pqKeyBinding` on
  each grant and `pqKeyBindings: { accountIrk, adminRoot }`.
- **Recovery** cannot install strict authority classically: a re-paired IRK
  becomes the current IRK only when the re-pair's wait/veto completes
  (`rePair.ts`), so the new IRK's binding is refused until then
  (`binding-key-mismatch`); an unrotated recovered root cannot rebind
  (`pq-key-changed`). Old bindings stop being served once their key is no
  longer current.
- **Policy** (D1 `assurance_policy_changes`, migration 0112):
  `POST /api/accounts/:u/assurance-policy` `{ change, signature: { suite,
  signature } }`. The scope must be the account's (installation = a server of
  the account; `service`/`data`/`connector` ids are `<serverDomain>:<name>`;
  `device` = a live device). The signer is the pinned admin root or a live
  device with an admin-root-signed `admin` grant; `signerKeyId` is its 64-hex
  Ed25519 key. The signature runs through the gate (purpose
  `flagship/assurance-policy/v1`, the signer's binding, the scope's current
  state), then `applyPolicyChange`; the change is appended by compare-and-swap
  at head + 1, so a second change for a generation is `409 fork` and an old
  one `409 stale-generation`.
- Rollout evidence `.com` can see moves a scope through `capable`
  (the box's STK binding verifies) and `prepared` (also: the boot-key binding
  is hybrid, the admin root or an admin device is bound, the account holds a
  signed N03 recovery record) before a change is applied. `GET
  /api/accounts/:u/assurance-policy/:kind/:id` (read token) serves the state,
  the chain and `evidence.recoveryChecked`.

### 11.4 Box and clients

- The device book verifies every binding it syncs under the key the box pins
  (grant key, config IRK, config admin root) and pins the first ML-DSA key per
  Ed25519 key on disk; `.com` cannot swap it.
- The box replays its installation's chain from legacy itself
  (`assurancePolicySync.ts`): each change through the gate under its own pins,
  only admin-root or admin-device signers, its own evidence for `prepared`
  (its STK binding is on `.com`, its boot-key binding is hybrid) plus
  `.com`'s `recoveryChecked`, which can only let the owner turn strict on. It
  keeps a verified prefix, refuses a chain older than what it holds
  (`adoptStoredState`), and reads an unreadable state file as strict until a
  verified chain arrives.
- While strict is in force, `authorizeSensitiveOrder` (every sensitive box
  order) needs the identified signer's hybrid signature by its bound key.
  Clients do not sign hybrid orders yet, and no client offers the strict
  opt-in yet (milestone 4), so nothing is strict outside tests.
- Clients replay a served chain with their port of `assurancePolicy.ts`; a
  strict server's boot-key binding needs the hybrid signature even before the
  client has pinned the box's ML-DSA key.

### 11.5 Open questions for the Q01 reviewer (additions)

16. The IRK's and admin root's ML-DSA halves live only on the device that
    bound them; losing that device leaves those roots classical until a
    rotation rebinds them. Is per-device strict authority (admin devices)
    enough, or should the roots' PQ halves travel in a hybrid-sealed
    device-to-device enrollment?
17. `recoveryChecked` is `.com`'s claim; it can only enable strict. Should
    the box require its own evidence of a tested recovery?


## 12. Milestone 3: release endorsements (`flagship/release-endorsement/v2`)

Code: TS `packages/protocol/src/releaseEndorsementPq.ts` (pin in
`releasePqPin.ts`), Rust `rust/crates/flagship-crypto/src/release.rs`;
vectors `test-vectors/release-endorsement-v2/vectors.json`
(`npx tsx tools/release-pq-vectors.ts [--check]`); ceremony and signing
`scripts/pq-release-key.mjs`, `scripts/endorse-release.mjs`; runbook
`docs/runbooks/pq-release-key.md`.

### 12.1 Keys

The release key is a hybrid pair: the existing Ed25519 release key (YubiKey
PIV slot 9c, the ca-track holder that signs v1 endorsements) and a fresh
ML-DSA-65 key. The ML-DSA seed is 32 bytes from the OS RNG, kept only
encrypted with age to two YubiKeys (age-plugin-yubikey, PIN and touch) and on
paper. Label, exactly: **"PQ release signature (software key,
YubiKey-encrypted at rest)"**. The age file's own protection is classical
(the YubiKeys' P-256 key agreement), so the file stays private on the owner's
Mac: published, it would reduce the PQ half to classical security.

The two keys are bound with `flagship/pq-key-binding/v1` (§9), role
`release-key`, subject `flagship-release`; the YubiKey signs the Ed25519 half
of `M'` and the in-memory seed the ML-DSA half (`hybridSignExternal`). The
binding lives in `.maintainers/release-pq/bindings/`. What the verifiers trust
is the **pin**, a code constant (`RELEASE_PQ_PIN`): the binding's hybrid key id
(`keyId(0x0002, ed25519 || mldsa65)`) and the cutover marker. It is code, like
`MAINTAINER_PINNED_MANDATE_HASH`, because the update gate reads `.maintainers/`
from fetched refs that nothing has verified yet.

### 12.2 Statement and wire

```
statement = "flagship/release-endorsement/v2|<releaseId>|<semverTag>|<commitHash>|<previousReleaseId>|<previousCommitHash>|<intermediateMerkleRoot>|<v1Digest>|<signedBy>|<keyId>"
v1Digest  = hex(SHA-256(maintainers v1 canonical bytes, "maintainers/release/v1|..."))
signature = hybrid-sig(purpose = "flagship/release-endorsement/v2", payload = statement)
wire      = { kind: "ReleaseEndorsementPq", version: 2, releaseId, commitHash, v1Digest, keyId, suite, signature }
```

Absent previous fields are empty. The wire has exactly those eight keys; it
sits beside the v1 file in `.maintainers/release-pq/endorsements/`. The v1
endorsement is unchanged, so old boxes keep verifying it.

### 12.3 Verification, in order (TS and Rust agree on every code)

1. No companion: `pq-missing`. Wire shape: `pq-malformed`.
2. `releaseId`, `commitHash` or `v1Digest` differ from the v1 endorsement's:
   `pq-mismatch`. A v1 that cannot be encoded: `v1-malformed`.
3. `keyId` not in the pin: `pq-key-not-pinned`. No verified binding with
   that key id: `no-binding`.
4. The v1 `signedBy` is not the binding's Ed25519 key:
   `binding-key-mismatch`. The v1 signature by `signedBy` fails strict
   Ed25519: `v1-signature`.
5. The gate (§10) over the statement under a fixed strict, enforced policy:
   `strict-requires-hybrid` for a suite relabelled classical,
   `unknown-suite`, `bad-signature` for either half stripped or zeroed.

A binding is considered only if its key id is pinned
(`pq-key-not-pinned` otherwise), then verified as §9.2 with its own Ed25519
key as the trusted one (the pin fixes both halves).

### 12.4 The rule

- Pin empty (today): every v1 endorsement that passes the maintainers chain
  check is a target, exactly as before.
- Pin names a key: an endorsement is a target only when its v1 signature AND a
  companion verify. Endorsements on the chain that ends at the pin's
  `requirePqAfter` (`releaseId` and `commitHash`, followed back through
  `previousReleaseId`) stay valid as predecessors but are never offered or
  applied. The marker is fixed by the pin rather than by a date, so a forger
  of the classical signature cannot backdate a new endorsement into the
  legacy set. Everything else without a companion is refused
  (`pq-signature-required` in the box's `endorsementErrors`).
- Where it runs: the box's `verifyStore` (`releaseVerifier.ts`), which feeds
  the update gate (`buildMaintainersReleaseGate`, used by
  `applyEndorsedUpdate` for owner orders, share updates and first-boot
  update), the box's release list (`updateReleases.ts`) and
  `scripts/latest-endorsed-release.mjs` (the appliance build); `.com`'s
  `/api/releases` catalog, which offers only eligible releases; Rust
  `flagship_crypto::release` for the future Rust updater and boot client.
  Native clients and the webapp verify no release endorsements, so they have
  no port. The 0.3 signed box artifact (`boxArtifact.ts`) is a separate,
  k-of-n classical signature and is not covered yet.

### 12.5 Open questions for the Q01 reviewer (additions)

18. The ML-DSA release key is a software key whose at-rest protection is the
    YubiKeys' classical P-256 key agreement plus physical custody of the
    file and the paper. Is that acceptable until PQ-capable signing hardware
    is procured (Q04), or must the ciphertext also be hybrid-sealed (for
    example age's ML-KEM recipients next to the YubiKey ones)?
19. The companion is a second signature beside the unchanged v1 one rather
    than a single hybrid signature replacing it, so old boxes keep working.
    Is binding the v1 digest into the hybrid statement sufficient to make
    the pair an AND-signature over the same release?
20. Security notices (`flagship/security-notice/v1`) are signed by the same
    YubiKey and are still classical only; clients would need the pin baked
    into four ports to require a PQ half.

## 13. Milestone 4: the PQ-authenticated session (`flagship/pq-session/v1`)

Code: TS `packages/protocol/src/pqSession.ts`, Rust `rust/crates/flagship-crypto/src/session.rs`,
Swift `apps/mobile/shared/Sources/FlagshipCore/PqSession.swift`, Kotlin
`apps/mobile/android/.../core/pq/PqSession.kt`; vectors `test-vectors/pq-session/vectors.json`
(`npx tsx tools/pq-session-vectors.ts [--check]`; 2 transcripts, 13 hello, 9 accept, 6 finish and
7 record refusals). The box: `packages/server-daemon/src/pqChannel.ts`. DRAFT, pending Q01.

### 13.1 Why an inner channel

Native clients cannot read a TLS exporter (URLSession, OkHttp), and the box's certificate is
WebPKI (classical). The session therefore runs inside the existing TLS connection and does not
depend on it: confidentiality comes from X-Wing, authentication from hybrid AND-signatures under
keys pinned through `flagship/pq-key-binding/v1`. Breaking X25519, Ed25519 and the certificate
together reveals nothing and authorizes nothing.

### 13.2 Messages

```
hello  = { v:1, responder, initiatorRole ("device"|"box-stk"), initiatorSubject,
           initiatorKeyId, responderKeyId, ephemeralPub (X-Wing, 1216), nonce (32), issuedAt }
helloBytes = lp8(hello tag) || lp8(responder) || lp8(role) || lp8(subject) || initiatorKeyId
           || responderKeyId || ephemeralPub || nonce || u64be(issuedAt)

(ss, enc) = X-Wing.Encaps(ephemeralPub)                        responder, fresh 64-byte eseed
tbsA  = "flagship/pq-session-accept/v1|<responder>|" || hex(SHA-512(SHA-512(helloBytes) || enc || nonceR || u64be(issuedAtR)))
sigR  = hybrid-sign(responder STK key, purpose accept tag, tbsA)
PRK   = HKDF-Extract(SHA-512, salt "flagship/pq-session/v1", ss)
X(l, th) = HKDF-Expand(PRK, lp8("flagship/pq-session-keys/v1") || lp8(l) || th, 32)
confirmR = HMAC-SHA-512(X("responder-confirm", th1), th1)[0..32],  th1 = SHA-512(tbsA || sigR)
accept = { v:1, enc, nonce, issuedAt, signature: sigR, confirm: confirmR }

tbsF  = "flagship/pq-session-finish/v1|<initiatorSubject>|" || hex(SHA-512(tbsA || sigR || confirmR))
sigI  = hybrid-sign(initiator key, purpose finish tag, tbsF)
confirmI = HMAC(X("initiator-confirm", th3), th3)[0..32],  th3 = SHA-512(tbsF || sigI)
finish = { v:1, signature: sigI, confirm: confirmI }

th4 = SHA-512(tbsF || sigI || confirmI)
sessionId = X("session-id", th4); k(i→r) = X("initiator-to-responder", th4); k(r→i) = X("responder-to-initiator", th4)
record(dir, seq, pt) = u64be(seq) || AES-256-GCM(k(dir), nonce = u32be(dir) || u64be(seq),
                       aad = lp8(record tag) || sessionId || u8(dir) || u64be(seq), pt)
```

Both signed messages are v1-style text so keyd's purpose check applies: keyd (TS and Rust) signs
the two session tags with both keys only, naming one server and one 128-hex digest. A response
carries its request's sequence number in the other direction; the responder accepts each request
number once inside a window of 1024 (concurrent calls arrive out of order). Hello and accept are
fresh within 5 minutes; a pending handshake lives 60 s and is single use; a session idles out
after 15 minutes and lives at most 12 hours. Records are at most 16 MiB.

### 13.3 Refusals, in order (all four ports)

Hello: shape, hex and lengths (`session-malformed`); responder name or pinned responder key not
this box (`responder-mismatch`); time (`session-stale`); initiator not a key this box trusts
under that role, subject and key id (`unknown-initiator`); ephemeral key fails the X-Wing check
(`bad-public-key`). Accept: shape (`session-malformed`, also a classical-length signature); time;
the hybrid signature under the pinned box key (`bad-signature`: either half zeroed, another box,
a tampered `enc` or nonce); decapsulation or confirmation (`confirm-failed`). Finish: shape;
signature; confirmation. Records: `decrypt-failed`, `replay`, `session-expired`.

### 13.4 Where it runs

- **Box** (`pqChannel.ts`): `POST /api/pq-session/{hello,finish,call}`. A call's record carries
  one inner HTTP request (`{method, path, headers, body}`, base64 body; never another session
  path), dispatched through the box's own handler chain and marked as having arrived over the
  channel. Phones are looked up in the device book (role `device`, their bound key); the account's
  other servers by `box-stk` bindings fetched from `.com`, verified under the STK `/pods` names and
  pinned on first sight per server (`pq-sibling-pins.json`; first ML-DSA key wins).
- **Strict guard**: while the installation is strict, a request with a paired-session token that
  did not come over the channel is refused (`403 pq-channel-required`), unless the owner's change
  to strict acknowledged `browser-without-pq-authentication` (then browser sessions pass);
  `/api/access-sync/*` needs a `box-stk` channel. Access sync to the other servers goes over the
  channel while strict (`pqSessionFetch`).
- **iOS / Android**: requests to a server the phone holds as strict go through the session from
  the request funnel (`PqBoxTunnel` / `PqChannelInterceptor`); a `pq-channel-required` answer
  marks the server strict and the request is asked again over the channel. With no pinned box key
  or no usable device key nothing is sent; the person gets a sentence.
- **Webapp**: no session (no PQ key in website JavaScript). A strict server refuses it unless the
  owner allowed browsers.

## 14. Security notices: the PQ half

`SecurityNotice.pq = { binding, signature }`: the release key's hybrid signature (purpose
`flagship/security-notice/v1`) over the notice's unchanged canonical bytes and its
`release-key` binding to `signedBy`. Pin empty (today): a notice without it is accepted as
before; one with it must verify. Pin set: required (`pq-missing`), its key id must be pinned
(`pq-key-not-pinned`), and it must verify (`pq-signature-invalid`). TS, webapp, Swift and Kotlin
check `test-vectors/security-notice/pq-vectors.json` (10 cases under both pins;
`npx tsx tools/security-notice-pq-vectors.ts`). `scripts/security-notice.mjs --sign` adds the half
once a release-key binding exists and refuses `--no-pq` once the pin is set;
`pq-release-key.mjs pin` writes the key ids into the three client copies too.

## 15. Milestone 4: the strict opt-in and what it enforces

- **The owner's act.** Strict is turned on per server (and per app or connector) by an
  owner-signed `flagship/assurance-policy/v1` change with the hybrid suite: iOS and Android sign
  with the admin root (iOS also with an admin device's bound key). The screen requires an answer
  to "Can browsers still reach this server?"; "Also browsers" is the loss code
  `browser-without-pq-authentication` signed into the change itself, so the box enforces exactly
  what the owner saw. Each classical connector (Flagship Inference, own AI keys) needs a choice:
  "Block it in strict" signs that connector's scope to strict; content-free pushes stay allowed.
  Leaving strict lists the losses (`classical-signatures-accepted`,
  `classical-key-exchange-accepted`, `browser-without-pq-authentication`) and signs them.
- **Readiness** shown before: this device is an admin device and bound, every device of the
  account is bound, recovery is checked (`.com`'s `recoveryChecked`), the server's STK binding is
  on `.com`.
- **Phones** replay each served chain under the pinned admin root (and their own device key)
  through the gate and keep the newest verified state per scope; an older chain is refused
  (anti-rollback). Sensitive orders (server order, update order) carry `pqSignature` beside the
  classical signature while any server is strict; `.com` passes it through opaque (server orders:
  D1 migration 0113; update deposits: the carrier) and the box verifies it.
- **Box**: connector scopes `<server>:ai-<provider>` gate every AI provider call
  (`connectorGate`); a service scope whose strict change did not allow browsers refuses browser
  requests to that app.
- **Custody labels**: "hardware PQ" only for a Secure Enclave ML-DSA key (iOS 26+ device keys);
  otherwise "PQ, hardware-wrapped". The webapp is verify-only and says it cannot change strict.
- **Wipe**: iOS `Keystore.wipe()` and Android `Keystore.wipe()` erase the profile's PQ seeds,
  Secure Enclave ML-DSA records and the held policy; sign out and Remove this device call it.
- **Rate limits** on `.com`: `pq-binding-put` (the three binding PUTs) and
  `assurance-policy-post`, per source and per server or account.

### 15.1 Open questions for the Q01 reviewer (additions)

21. The session is a new composition (signed-KEM, SIGMA-style, two confirmation MACs); §6.7 asks
    for external review before relying on it. Is binding the transcript by hash into a v1 text
    message (for keyd's purpose check) sound, and is the ephemeral-KEM-only design (no static
    responder KEM key) adequate for forward secrecy and KCI?
22. Sibling boxes are pinned on first sight from `/pods` + `.com`'s binding: a malicious `.com`
    at first contact can introduce an impostor sibling. Should sibling STKs come from the signed
    server order instead? (Done in §16.1: under strict they do, with each sibling's key id.)
23. Phones take rollout evidence as given when replaying (the box re-checks its own). Is a phone
    that believes "strict" when the box is not a safe failure in all paths?

## 16. Closing the classical gaps left after milestone 5

Each item below was a place where a classical-only or unauthenticated path could still decide
authority. DRAFT like the rest of this file; external review (Q01) still applies.

### 16.1 Siblings vouched for by the account, not `.com`

Answers §15.1 question 22. The server order (`flagship/server-order/v1`, admin root else IRK, and
its hybrid half) may carry `pqKeyIds`: per listed STK, the hybrid key id of that box's `box-stk`
binding as the signing phone pinned it, or `-`. The canonical bytes are the v1 string plus
`|pq=<ids comma-joined>`, so an order without them is byte-identical to v1 (vectors
`server-order/pq-vectors.json`, TS/Swift/Kotlin). iOS and Android name the ids while any server is
strict. A box (`siblingChainRefusal`, `pqChannel.ts`) accepts a sibling's PQ binding (for the
PQ session it opens and the ones it answers, so access sync too) only when, under strict, the
held order lists the sibling's STK, was hybrid-verified, and names exactly that key id; outside
strict only an order that names a different key id is refused. Gossip frames from a server the
hybrid-signed order does not list are dropped under strict (`admitSibling`), whatever the CGK MAC
says. `.com` still serves `/pods` and the bindings; it can no longer introduce a sibling.

### 16.2 The box artifact's k-of-n signatures

`flagship/box-artifact/v2|<sha256(v1)>|<signer>|<keyId>`, hybrid-signed by each signer under a
`release-key` binding with subject `flagship-box-artifact` carried in the manifest file
(`pqBindings`); the pin is `release/box-artifact-trust.json` `pq` (generated into
`BOX_RELEASE.trust.pq`, `BOX_ARTIFACT_PQ_PIN`). Empty pin: classical k-of-n. Pinned: a signer counts
only with its verified companion (`pq-signature-required` when the classical ones alone would have
met the threshold); manifests signed before the cut-over are listed by v1 digest
(`legacyManifests`). The installer's shell verifier checks the same with OpenSSL 3.5+ (Ed25519 and
ML-DSA-65 with the hybrid context string), vectors `box-artifact/pq-vectors.json`. Since milestone 6
`scripts/pq-release-key.mjs sign-box-artifact` adds a signer's companion and binding to a signed
manifest file.

### 16.3 CA endorsement leases

`flagship/ca-lease/v2|<endorsementId>|<sha256(v1)>|<signedBy>|<keyId>`, hybrid-signed by the
ca-track holder under a `release-key` binding with subject `flagship-ca-track`
(`.maintainers/ca-pq/`). Pin `CA_LEASE_PQ_PIN` (empty today); once set, the box (folder and
relay-trust material), and the Worker drop a lease with no verified companion unless its v1 digest
is in `legacyLeases`. Vectors `ca-lease-pq/vectors.json`. Since milestone 6 the phones and the
webapp gate the blessing's leases the same way, and `scripts/pq-release-key.mjs sign-ca-lease`
(or `rotate-and-endorse-ca.mjs --pq`) signs the companion.

### 16.4 Deposit reads

The consume-once GETs of `swk-`, `cgk-`, `pairing-` and `entitlement-deposit` need the named
server's own read token (`requireServerRead`, sub `s:<host>`); demo accounts read without one. The
box's pollers send it (`ownDepositFetch`).

### 16.5 keyd key slots

`provision.swk` / `provision.cgk` no longer take the first key offered. A sealed delivery must
carry the owner's signature over `flagship/<swk|cgk>-delivery/v1|<server>|<sealed>|<issuedAt>`,
checked by keyd under the owner key `migrate` (root, at each keyd start) pins in `owner.json`; a raw
key needs the boot ceremony's one-time token (`provision-ceremony.token`, written by keyd at start
while a slot is empty, valid ten minutes, readable by keyd and root only). TS and Rust keyd answer
byte for byte the same (rustBackend cross-check).

### 16.6 Identity assertions to apps

keyd signs `flagship/inject/v1` and `flagship/identity-header/v1` only in their fixed shapes: a
member's per-app id at member | manager | master, `anonymous|anonymous`, or `apikey:<id>|api` with
its scope (`identityAssertion.ts`, vectors `identity-assertion/`). On the box an invited person's
rank is what an admin's verified order set, else the app's default when an admin's key made the
invite, else Member: the manifest's `default_role` never raises anyone else, and the legacy
membership store never raises anyone.

## 17. Authenticated time

`POST /api/time {nonce}` answers `flagship/signed-time/v1|<nonce>|<ms>` signed by `.com`'s CA
operational key; the box accepts it only under a CA key its baked maintainer pin authorizes at that
time (`signedTime.ts`, `trustedClock.ts`). The box runs it forward on the monotonic clock, keeps a
floor on its disk and in `/boot/flagship-time-floor`, and expiry checks (CA leases, admin grants,
debug access, device book and sibling bindings, share acceptance) read `trustedNow()`: never
earlier than the floor or the authenticated estimate. The Rust boot client reads the floor, so a
clock set back cannot revive an expired auto-unlock lease. Without an answer it is the system clock
raised to the floor (`status().source`). Since milestone 6 the Go `flagship-unseal` helper reads it too
(`--time-floor-file`).

**0.5 (§13 gate): hybrid only.** Both time answers (`signed-time/v1` from `POST /api/time` and the
N07 `auth-time/v1` stamp from `GET /api/auth-time`) also carry `pq: { signature, caPq }`: the CA's
hybrid signature over the same bytes (purpose = the tag) and its `ca-key-pq/v1` statement (the
same CA hybrid key as feature rights and crowns). The box verifies it with `verifyCaHybridArtifact`
under the ca-track bindings in its checkout, and the hybrid key must be the CA key the classical
half named; a classical-only answer is `pq-required` and changes nothing (the clock stays on the
floor, the AuthClock unsynced). `.com` signs the hybrid half only once `FLAGSHIP_CA_MLDSA_SEED_HEX`
and the statement exist (the CA PQ ceremony), so that ceremony must precede the endorsed 0.5 box
release; the Ed25519 `signature` stays only for boxes from before 0.5.

## 18. Android: one prompt per session for hybrid signatures

The ML-DSA seeds are wrapped under a session KEK (software AES-256-GCM, `0x02 || iv || ct`,
AAD `flagship/pq-seed-wrap/v2`); the KEK is wrapped by a per-use-auth Keystore key and opened by the
CryptoObject of the session's unlock prompt (`PqSessionKek`, `BiometricGate.evaluateUnlockingPq`).
It stays in memory until the session locks, like the account key. Seeds under the old 300 s window
are rewrapped right after that prompt; without a vault the old wrapping stays. iOS was not affected
(its seeds open under the session's LAContext).

## 19. Milestone 6: boot unlock v2 (`packages/protocol/src/bootUnlockV2.ts`)

DRAFT like the rest of this file; external review (Q01) and the N10 TPM policy review still apply.
Vectors: `test-vectors/boot-unlock-v2/vectors.json` (TS generates; Rust `flagship-boot`, Go
`flagship-unseal`, Swift and Kotlin check every case, with the downgrade cases).

### 19.1 Keys

| Key | Where | Custody label |
|---|---|---|
| boot key Ed25519 | `/boot/flagship-boot-key.pem` (unchanged) | software, on /boot |
| boot key ML-DSA-65 seed | `/boot/flagship-boot-mldsa.key` (0600, made by the daemon) | software, on /boot |
| lease key (X-Wing seed) | sealed to the TPM in `/boot/flagship-lease-kem.tpm/`, else `/boot/flagship-lease-kem.key`; escrowed in the encrypted root (`<dataDir>/boot-pq/lease-kem.key`) | `tpm` or `software` (in the STK's statement) |
| reply key (X-Wing) | per request, in the premount's `/run` (tmpfs), deleted after its one open; in-process for the Rust `unlock` flow | ephemeral |
| owner key | `/boot/flagship-owner-pq.pub`: the account IRK's hybrid key from the binding the device book verified | n/a |

The boot key binds its ML-DSA half with `flagship/pq-key-binding/v1` (role `boot-key`, subject the
server domain). The STK's hybrid key (keyd `sign.hybrid`, hybrid-only purpose) vouches for both:
`flagship/boot-key-binding/v3|<domain>|<bootPub>|<bootHybridKeyId>|<leaseKemKeyId>|<custody>|<issuedAt>`.
`.com` stores the material (D1 **0114** `server_boot_key_pq`) only when it verifies under the stored
`box-stk` binding and names the boot key it just verified, and serves it as `pq` beside the
boot-key binding. Phones verify it again under the STK binding they pinned.

### 19.2 Messages

- Request: the v1 request (the worker's gate checks it) plus `pq: { v: 2, replyKemPubHex, signature }`,
  the boot hybrid key over `flagship/secret-request/v2|<domain>|<bootPub>|unlock-key|<nonce>|<replyKemKeyId>|<issuedAt>`.
  The worker parks `pq` (D1 0114 `boot_request_pq`, shape-checked) for the phone's listing.
- Reply: `flagship/hybrid-seal/v1` to the reply key, purpose `flagship/boot-reply/v2`, context
  (domain, boot key, `unlock-key`, nonce), header session nonce = the request nonce; plaintext
  `u16be(n) || disk key || owner hybrid signature` over
  `flagship/boot-reply/v2|<domain>|<bootPub>|unlock-key|<nonce>|<replyKemKeyId>|<sha512(key)>|<issuedAt>`.
  It travels in the unchanged `sealed` field (a v2 envelope starts with its magic; a v1 seal with an
  X25519 point).
- Lease v3: the v2 lease JSON the worker checks, whose `sealedKey` is a hybrid seal to the lease key
  (purpose `flagship/auto-unlock-lease/v3`, context domain, boot key, lease id, header issued/expires)
  carrying the disk key and the owner's hybrid signature over
  `flagship/auto-unlock-lease/v3|<domain>|<bootPub>|<leaseKemKeyId>|<leaseId>|<sha512(key)>|<issuedAt>|<expiresAt>|<maxUses>`,
  so `.com` cannot change the id, times or cap the box checks.

### 19.3 Downgrade

The box decides, never the reply. **Strict from genesis (0.5 gate B-1, §21.4):** once the box holds any v2
material (`/boot/flagship-owner-pq.pub`) every reply and lease must be v2 (`strict-refuses-v1`) in the Go helper,
the Rust compat CLI and the Rust `unlock` flow, whatever `/boot/flagship-unlock-policy` says or whether it exists;
without v2 material only an explicit `strict` is strict (only a v1 reply could exist). The daemon still writes
`strict` beside the material. A phone sends only v2: without the box's verified material, the request's verified
`pq` or the account key's ML-DSA half it refuses (`box-has-no-v2`, `phone-cannot-sign-hybrid`) and sends nothing;
it never falls back to v1, and it deposits only v3 leases (`chooseReplyVersion` / `chooseLeaseVersion` in TS,
Swift and Kotlin; vectors `replyChoice`, `leaseChoice`, `policy`). The webapp derives the account key's ML-DSA half
(§25) and answers v2 and deposits v3 leases only, in the same order of checks (2026-12-04). Watch quick approve and the
co-manager's share boot reply (D11) are v1 and so refused (open: Q-B1-4, B-12b).
Expiry reads the clock raised to `/boot/flagship-time-floor` in both helpers.

What a file on /boot cannot give: integrity. Whoever holds the powered-off disk can delete the
policy file (compat) or the v2 files. The TPM's PCR policy covers the boot chain, not these files;
a measured `/boot` (UKI) is BO02's remaining work.

### 19.4 The TPM (`packages/server-daemon/src/bootPqTpm.ts`, `rust/crates/flagship-boot/src/tpm.rs`)

On a box where `tpm2_getcap` answers (`/dev/tpmrm0`, or `TPM2TOOLS_TCTI`), the daemon seals the
lease seed as a sealed data object under the owner hierarchy's ECC P-256 primary (re-created from
the TPM's seed: `-C o -g sha256 -G ecc256:aes128cfb`), attributes `fixedtpm|fixedparent|noda`, no
usable password: its only authorization is `PolicyPCR` over the measured candidates among PCRs
0, 2, 4, 7, 8, 9 (firmware, option ROMs, boot loader and EFI images, Secure Boot state, GRUB
commands, and the kernel and initrd GRUB measured). No measured PCR: software custody. The
premount unseals it with tpm2-tools (staged by the initramfs hook with the TCTI and TPM modules)
into a pipe to the helper. A changed chain or another machine: the TPM refuses, the box asks the
phone, and after that approved boot the daemon reseals the same escrowed seed under the new chain,
so deposited leases keep working. Label: the TPM is classical custody gating a PQ-sealed key; it is
not PQ attestation and not a quote (no fresh-release policy yet). The PCR set is not reviewed (N10).

### 19.5 keyd: master needs the owner's evidence (closes §16.6's open item)

keyd signs a `master` identity assertion only through `sign.identity`, with evidence it checks
itself (`checkMasterEvidence`, vectors `identity-assertion/master-evidence.json`, TS and Rust keyd
cross-checked): the member id is the per-app id keyd derives from the SWK and the sign-in key, and
the owner's device grant for that key with the `admin` scope (under the admin root `owner.json`
pins from the box's config; the IRK on a box without one), unexpired, or an admin order raising
that key to master in this app. Plain `sign` refuses master. The daemon passes the device book's
grant for an admin device and asserts manager when it has no evidence or keyd refuses. keyd also
refuses evidence the owner took back (2026-11 review finding 6): the daemon hands keyd every
admin-root-signed device revocation (with the revoked grant, so the key is refused too) and every
rank order it is offered (`evidence.note`, `noteRevocation`); keyd verifies each under `owner.json`
and keeps them in its own `revocations.json` (latest order per app and target), then refuses a
revoked grant or key (`revoked`), a grant whose device a later order demoted or refused, or an
order a later one replaced (`superseded`), and anything dated over 5 minutes ahead (`future`).
keyd learns these only from the daemon: a compromised daemon can withhold one it has not handed
over yet, but cannot forge one or make keyd forget one. Rank orders stay standing (no age limit),
as on the box. Left open: an order signed by a delegated admin device (not the root) is not kept,
and an admin-root rotation after the boot ceremony leaves `owner.json` on the seed root until
keyd's next start.

### 19.6 Open questions for the Q01 reviewer (additions)

24. The reply key is generated per request and kept in the initramfs's `/run` between the request
    and the poll (two helper invocations). Is tmpfs residency for up to 6 hours acceptable, or must
    the relay move into one process (the Rust `unlock` flow) before strict is offered?
25. The owner signature sits inside the seal (sign-then-encrypt). Should the statement also bind
    the reply's envelope header bytes, not only issuedAt and the nonce?
26. Lease v3 keeps the worker's classical outer signature for its own checks. Is anything lost by
    the box ignoring the outer signature once the inner hybrid one verifies?

## 20. Quantum-safe stage 1: the admin root's own records (`packages/protocol/src/pqAuthorityRecords.ts`)

Two records still let a classical signature by an account root create authority that the strict gate
(§10) then trusted: an admin-root rotation (`flagship/admin-root-rotation/v1`, the old root's Ed25519
signature, with the new root's ML-DSA key taken first-come from `.com`) and a device capability grant
(`flagship/device-capability-grant/v2`, signed by the admin root or the IRK; a forged grant admits an
attacker's device, whose own binding then passes the gate). Each now carries a hybrid companion beside
its v1 signature.

### 20.1 Rotation

```
statement = "flagship/admin-root-rotation/v2|<username>|<oldRootHex>|<newRootHex>|<issuedAt>|<newRootKeyIdHex>"
companion = { signature: { suite: "hybrid-ed25519-mldsa65/v1", signature }, newRootBinding }
```

`newRootKeyIdHex` is the hybrid key id (§3) of the new root's own `admin-root` binding (§9), which
travels as `newRootBinding`. The old root signs the statement with its hybrid key. A verifier checks
the new root's binding (role `admin-root`, subject the account, key the rotation's new root), then the
statement through `verifyCriticalSignature` with the old root's binding as the verifier itself pins it.
A classical suite in the companion is `strict-requires-hybrid`, any other suite `unknown-suite`.

- **Box** (`adminRootRotationConsumer.ts`): a hop with a companion must verify it, under the box's
  binding for the pinned root on the first hop and the binding the previous hop named after that.
  While strict is in force a hop without one stops the replay. The pin (`admin-root-pin.json`) keeps
  the last hop's `newRootBinding`, and the device book uses it for the pinned root over whatever
  `.com` relays. Replays the box runs before its policy is wired (a pin lost at boot) take classical
  hops: a known gap.
- **`.com`** (`adminRootRotation.ts`, D1 **0138** `admin_root_rotations.pq_json`): a companion that is
  sent must verify under the old root's stored binding (403 with the gate's code otherwise); it is
  served with the hop, and the new root's binding is stored as the account's `admin-root` binding.
- **Escrow.** The passkey escrow holds the Ed25519 seed only (§11.2), so under strict a recovered root
  cannot rebind (§11.3) and cannot rotate without the old root's PQ half: a strict account that loses
  every device holding the admin root's ML-DSA seed must leave strict to recover.

### 20.2 Device grants

The companion is the signing root's hybrid signature over the grant's own canonical bytes (purpose
`flagship/device-capability-grant/v2`), `pqSignature: { suite, signature }` beside `signatureHex`.

- **Box** (`accessPrincipals.ts`): the device book verifies the companion under the binding of the
  root the classical signature verified under (admin root, or IRK). One that is sent and fails drops the
  device, even outside strict; one the box cannot check yet (no binding for that root) counts as absent.
  While strict is in force, a device without a verified companion is not a device of the account: it
  classifies as nobody, holds no admin grant and its own binding is not served to the gate.
- **`.com`** (D1 **0138** `device_capability_grants.pq_signature_json`): `POST /devices/admit` takes
  `grantPqSignature`, account bootstrap takes `grant.pqSignature`; both are shape-checked, stored and
  relayed on the device-grant book as `pqSignature`. `.com` does not verify them (the box does).

### 20.3 Vectors and ports

`packages/protocol/test-vectors/pq-authority/vectors.json` (`tools/pq-authority-vectors.ts`; CI runs
`--check`): the rotation's and both grants' canonical bytes, 11 rotation cases and 7 grant cases.
TypeScript, Rust (`flagship_crypto::authority_records`), Swift (`PqAuthorityRecords.swift`) and Kotlin
(`core/pq/PqAuthorityRecords.kt`) check every case and re-sign both companions (Swift only the ML-DSA
half byte for byte: CryptoKit's Ed25519 is hedged).

### 20.4 Who signs them

- **Phones** (iOS `QuantumSafetyService`, Android `keystore/QuantumSafetyService`): Rotate admin key
  sends the old root's companion with a fresh ML-DSA key and binding for the new root (Android keeps
  the new seed only once `.com` accepts); Add a device puts the signing root's companion in the pairing
  bundle (`grantPqSignature`, omitted when absent) and the joining phone passes it to `/devices/admit`;
  account creation signs the founding grant's companion. A phone signs a companion only with a PQ key
  `.com` holds for that root (this device bound it), except at account creation, where it is the only
  holder: a companion under another device's key would make a box drop the device it vouches for.
- **`.com`**: a re-pair's `refreshedGrants[].pqSignature` is stored like the others; a demo account's
  admin root has a derived ML-DSA half (`deriveDemoAdminRootMldsaSeed`), its binding stored at
  provisioning and its primary grant signed hybrid.
- **No binding to check against.** A rotation companion that `.com` or a non-strict box holds no
  old-root binding for is relayed (`.com`) or counted as absent (box), so companions can ride along
  before every account's root is bound. Under strict the box stops the replay (`strict-requires-binding`).
- **Not ported:** the webapp (verify-only; it never signs hybrid, and as a joining device it does not
  yet pass `grantPqSignature` on, so a browser added by a phone does not count under strict).

### 20.5 The IRK in the crypto graph

Every box path an IRK signature authorizes under strict goes through `gateSigner` with the IRK's
`account-irk` binding (owner update, stack switch, rescue and offline control, share and access orders
signed through `authorizeSensitiveOrder`, GPU approvals in `flagship-gpu`), and the IRK's ML-DSA seed
is fresh per device, never derived from the UMK. Those edges are compatibility-only in
`crypto-graph.json`. The IRK's remaining classical uses (the LUKS deposit sealed to it, the boot gate
and lock clear, SWK delivery, the RCK, the DNS broker, re-pair recovery, `.com`'s device admission)
keep `key.irk` a classical source.

## 21. Strict by default (0.5)

**Release decision updated 2026-12-03.** This section describes the earlier implementation. Follow the [mandatory PQ release gate](../runbooks/0.5-RESUME.md#13-post-quantum-release-gate) for 0.5. Its per-operation evidence requirement supersedes the blanket exceptions and opt-out below.

Owner decision 2026-11-27: every server runs strict, with two labelled classical exceptions the owner can avoid:
browsers (the webapp and Remote) and AI providers (Flagship Inference and the owner's own keys). DRAFT like the
rest of this file; "quantum-safe" is a product term until the external review (Q01).

- **The change.** `defaultStrictChange` (TS `assurancePolicy.ts`, Swift/Kotlin `QuantumSafety`): generation 1 from
  genesis, `next: strict`, `acknowledgedLoss: [browser-without-pq-authentication]`, hybrid. AI connectors stay allowed
  by never having their `<server>:ai-*` scope signed strict (§15). `defaultStrictEligible` allows it only for a scope at
  generation 0, so a scope an owner ever changed (including leaving strict) is never moved again. The box and `.com`
  apply it with the unchanged rules (§11.3 readiness, §15).
- **Who signs, when.** No owner step. After each unlock's binding pass (Android `PqIdentityUpgrade.afterBind`, iOS
  `PqIdentityBindingService.setAfterUpgrade` → `DefaultStrictSweep`) an admin phone runs `applyDefaults`: (1) the
  grant companions below, (2) a fresh readiness check, (3) the change for each eligible, ready server, signed by the
  admin root when this device holds its bound PQ half, else by this admin device's bound key, from keys the unlocked
  session holds (no prompt), (4) with two or more servers, the server order again with its hybrid half and `pqKeyIds`
  (§16.1), without which a strict box drops its siblings. iOS holds the admin root only when the session opened it, so
  with several servers it waits for it; Settings → Quantum-safe protection → "Turn on now" runs the same pass with one
  Face ID. Android also reruns when a server comes online, so a new server goes strict as soon as it registers its
  keys. A server is not created strict from its recipe: the change needs the server's scope on `.com` and the box's own
  STK and boot-key bindings, which exist only after it registers. The webapp does not run the pass.
- **Readiness** (the app lists what is missing instead of forcing): this device admin and bound, every device bound,
  every device's grant with its companion (`devicesWithoutRecord`), the server's STK binding and hybrid boot key, and a
  signed recovery record that carries the passkey's key (`.com` `rolloutEvidence.recoveryChecked`): under strict only
  the passkey path releases a recovery record, so without it strict would end cloud recovery.

### 21.1 How an order arrived (`server-daemon/src/pqAuthority.ts` `TransportAuthority`)

Almost every owner order (access modes, ranks, API keys, egress, copies, debug access, chat approvals …) reaches the
box with only its classical signature, so a strict box would refuse them all. Under strict `gateSigner` now also
accepts a classical-only order when the request that carries it came over a path that is itself quantum-safe for that
signer, set per request by the runtime (`setTransportAuthority`, an AsyncLocalStorage the handlers run inside):

| `kind` | when | may carry |
|---|---|---|
| `device` | the PQ channel (§13), whose handshake a live device of the device book signed hybrid | that device's key, the account key, and the admin root when the device is an admin device |
| `sibling` | the PQ channel from a server the hybrid server order vouches for, and access-sync entries such servers relayed | any (each entry was admitted once by the box that took it from the owner) |
| `browser` | a live paired browser session, no channel, while the strict change acknowledged the browser loss | any (the labelled classical path) |

The classical signature is still checked first; a transport never stands in for it. A request that came any other
way carries nothing. Orders that reach the box through a `.com` deposit carry their own hybrid half (`pqSignature`,
relayed opaque by `.com`, stored inside the deposit's JSON): decommission (`serverDecommission.ts`), migration
(`serverMigration.ts`) and an account's self-delete (`accountDeletion.ts`, in the carrier); iOS and Android sign it
while any server is strict (`orderPqSignature`). App copies go through the relay while strict (`strictAwareLanFetch`),
so the source sees the order over the channel. Open: the webapp signs no deposit's hybrid half, so a webapp-only
owner's Delete or Migrate does not wipe a strict box; that owner's servers are not moved to strict either.

### 21.2 Grant companions added later

`POST /api/accounts/:u/device-grants/:grantId/pq-signature {pqSignature}` (rate budget `pq-binding-put`): `.com`
verifies the companion under the stored binding of the root that signed the grant (`signerRoot` admin-root →
`admin-root`, else `account-irk`) and stores it only when the grant has none, since a companion that fails makes a box
drop the device (§20.2). The sweep signs one for every grant without, with whichever root's bound PQ half this
device holds. A device no admin phone can sign for stays listed as missing.

### 21.3 Labels

Remote, the AI keys screens and Quantum-safe protection say plainly that browsers and AI providers are reached with
classical protection, as labelled exceptions (webapp, iOS, Android; `i18n/`). ~~Leaving strict stays possible for an
admin, with the losses screen (§15).~~ **0.5 (§13 gate): no downgrade path.** `.com` refuses a change to
`compatibility` for every scope but a connector's (`compatibility-withdrawn`, `assurancePolicy.ts`
`compatibilityWithdrawn`), the box stops its replay at one issued on or after `COMPATIBILITY_WITHDRAWN_AT`
(2026-12-05), and the webapp has no Turn off. The phones' leave-strict screens are still in the iOS and Android
code (refused by `.com` if used) and go with their next build (0.5-RESUME §10, PQ inventory).

### 21.4 Strict from genesis (0.5 gate B-1)

0.5 PQ gate (0.5-RESUME §13.4): strict is no longer an owner-signed change applied after enrolment; every scope
except a connector's is strict from its first operation.

- **The rule** (`assurancePolicy.ts` `genesisStrict`, `effectivePolicy`, `effectiveAcknowledgedLoss`; webapp, Swift
  and Kotlin ports). The owner's chain is still replayed exactly as before (§11.3, §15, the no-downgrade cut-over of
  §21.3): it is history and the anti-rollback floor, and its head says what the owner acknowledged. What is enforced
  is `effectivePolicy(replayed)`: strict and enforced for every installation, service, data and device scope, at any
  generation, including a pre-0.5 chain whose head left strict. A connector's scope (`<server>:ai-<provider>`) stays
  the owner's choice of an outside service. `legacyPolicyState` remains only the replay's starting point.
- **Browsers until B-5.** A scope strict from genesis with no strict change of its own carries the default change's
  one acknowledged loss (`GENESIS_ACKNOWLEDGED_LOSS` = `browser-without-pq-authentication`), so the webapp and Remote
  keep the labelled classical path they had under the default change. An owner's own strict change that said "only
  the Flagship app" still closes it. Gate B-5 removes the exception.
- **Box** (`assurancePolicySync.ts`): `policy()` returns the effective policy (so `gateSigner`, the device book's
  companion rule, the PQ-channel guard, the sibling rule, `/boot`'s unlock file and every `strictInForce` site are
  strict from the first boot); `replayedState()` is the chain's own state; `browsersAllowed()` reads the effective
  loss. Unreadable state is still strict without the browser exception.
- **Unlock** (§19.3): v2 replies and v3 leases only, on every client and every box with v2 material.
- **Phones**: every server reads strict (`isStrict`, `anyStrict`), so every sensitive order and deposit carries the
  signer's hybrid half, requests to a server whose policy the phone has replayed go over the PQ channel, and the
  Quantum-safe screen offers no Turn on or Turn off. The default-strict sweep (§21) still runs: it signs grant
  companions, the hybrid server order with `pqKeyIds` and a generation-1 change, all of which strict boxes need.
- **`.com`** keeps its chain state as stored (the intake of the sweep's change is unchanged). Its box-report gates
  (daemon status, health) still follow the stored chain: a box whose keyd is down falls back to a classical health
  report; since 2026-12-04 that fallback signs hybrid with the boot key's ML-DSA half and `.com` takes it under the
  boot key's v3 material (§25.3, owner answer Q-B1-3). The gate itself is not switched to genesis strict. Recovery's passkey-only rule
  (`accountUnderStrict`) also follows the stored chain: decision pending (0.5-RESUME §10, 2026-12-04 B-1 entry).
- **Demo accounts**: provisioning binds the admin root (derived ML-DSA seed, as before) and now the provisioner
  device; the account key is left to the first device that holds it (a reviewer's phone binds it). The demo update
  order carries the admin root's hybrid half.
- **Provisioned before the first reboot** (`server-daemon/src/installPq.ts`, `install-helper.ts provision-pq`, run by
  the bootstrap right after the boot key's binding): the STK's ML-DSA key bound on `.com` (keyd's seed if it has one,
  else a fresh one beside the STK that `flagship-keyd migrate` moves in), the boot key's v2 material in software
  custody (the daemon reseals to the TPM after the first approved boot), the account key's hybrid key verified under
  the recipe's account key, and `strict`, all before the initrd is built. It waits up to 2 minutes for the account
  key's binding; every client binds the account key's derived hybrid key at create (§25), so only an account whose
  binding is still missing (a pre-0.5 account never unlocked since, or a failed bind) installs with a classical first
  unlock. The daemon writes `strict` only beside
  the owner's key: an explicit `strict` without v2 material would refuse the only reply anyone could send.

## 22. Device pairing v2 (`packages/protocol/src/devicePairingPq.ts`, 0.5 gate B-2)

The pairing bundle carries the account root (UMK). Before 0.5 it crossed `/qr-pipe` under an AES key from one
X25519 exchange, so a recorded relay transcript opened once X25519 falls. Now:

- **Hello.** The incoming device makes a fresh X-Wing key for this pairing only (OS RNG, never stored) and announces
  `phonePk = base64url(X25519 handshake key (32) || X-Wing key (1216))`. The relay DO checks only base64url, so its
  wire is unchanged. A 32-byte hello (v1) is refused (`bad-hello-key`): there is no classical pairing left.
- **Leg key and code.** `ss = X25519(own, peer)`, `kid = keyId(0x0001, X-Wing key)`;
  `kEnc = HKDF-SHA256(ss, salt "flagship/qr/v2", info "flagship/qr/enc/v2" || kid, 32)`,
  `sas = HKDF-SHA256(ss, salt "flagship/qr/v2", info "flagship/qr/sas/v2" || kid, 4) mod 10^6`. The code the human
  compares therefore commits to the X-Wing key; an all-zero `ss` is refused.
- **Leg 1** (incoming → admin): `{ devicePubHex, deviceId, returnSid, returnPkB64u }` under `kEnc` (public data only).
- **Leg 2** (admin → incoming): `AES-GCM(kEnc, hybridSeal(X-Wing key, purpose flagship/device-pairing-bundle/v2,
  sender = SHA-256(admin X25519 key), context [admin X25519 key, incoming X25519 key, utf8(deviceId)], bundle))`.
  The outer layer keeps the SAS-checked (classical) authentication of the admin; the inner seal makes the content
  quantum-safe: reading the bundle from a transcript needs X25519 broken for the leg key AND X25519 + ML-KEM-768 for
  the seal. The bundle's grant still carries its own hybrid companion (§20.2).
- **Where.** Every direction runs the same code: web (`lib/pairingRelay.js`), iOS (`FlagshipCore/DevicePairingPq.swift`,
  `LivePairingRelayClient`, Add a device / Join an account), Android (`core/pq/DevicePairingPq.kt`,
  `LiveDevicePairingRelay`, `QrSession.pairV2`). Vectors: `test-vectors/device-pairing-relay.json`
  (`tools/device-pairing-relay-vectors.mjs`; TS protocol, web and node:crypto agree; Swift `LivePairingRelayTests`,
  Kotlin `LiveDevicePairingRelayTest` reproduce the code, the inner seal byte for byte and every refusal).
- **Not covered here.** Remote's companion ticket and Studio's builder pairing still use the v1 leg (B-3).
- **Q01.** 27. The admin's authenticity toward the incoming stays the SAS over a classical exchange (now committing to
  the X-Wing key). Is that acceptable for a ceremony whose secrets are sealed PQ, or must the admin also sign the
  hello with its hybrid key?

## 23. The box's receive key (`packages/protocol/src/boxKem.ts`, 0.5 gate B-11)

Before 0.5 the owner's SWK, CGK, their re-keys after an account-key change and the disk passphrase of a keyslot change
were sealed to the STK's X25519 form, so `.com`'s deposit lanes held material that opens once X25519 falls.

- **Key.** keyd makes an X-Wing seed once, next to the STK and its ML-DSA seed (`identity-kem.key`, OS RNG; TS
  `packages/keyd`, Rust `flagship-keyd`, both backends read the same file; `reset` makes a new one). `pq.status`
  answers `kemPublicKey`. Custody label: software, keyd's state on the encrypted root.
- **Binding.** `flagship/box-kem-binding/v1|<serverDomain>|<stkPubHex>|<kemKeyIdHex>|<issuedAt>`, hybrid-only purpose
  signed by keyd's `sign.hybrid` (keyd signs it only for its own STK and its own receive key). Wire
  `{ v: 1, serverDomain, stkPubHex, kemPubHex, issuedAt, signature }`. The daemon sends it after the STK binding
  (`ensureBoxKemBinding`): `PUT /api/server/:host/box-kem`, stored by `.com` only when it verifies under the stored
  box-stk binding of the server's current STK (D1 **0181** `server_box_kem`), served publicly by GET while it names that
  STK. Phones and the webapp fetch both bindings and verify the box-stk binding under the STK they pinned, then the
  receive key under it (`fetchVerified`; codes `kem-malformed`, `kem-stk`, `kem-signature`); nothing is sealed to a
  box whose receive key did not verify (the deposit markers stay for the next pass).
- **Seals.** `flagship/hybrid-seal/v1` to the receive key, sender id 32 zero bytes, context `[utf8(serverDomain)]`
  plus the decimal epoch for re-keys: purposes `flagship/swk-delivery/v2`, `flagship/cgk-delivery/v2` (first
  delivery; the IRK signs `flagship/<swk|cgk>-delivery/v2|<domain>|<hex(sealed)>|<issuedAt>`),
  `flagship/swk-rekey-seal/v1`, `flagship/cgk-rekey-seal/v1` (re-keys; the admin root's `*-rekey/v1` signatures are
  unchanged, over the new sealed bytes), `flagship/disk-rekey-seal/v1` (the passphrase for a keyslot change; its
  plaintext names the epoch). keyd opens each only under its own purpose and its own server name, so a seal cannot
  be replayed as another kind, to another box or (re-keys) for another epoch. The X25519 forms are refused
  (`provision.*` takes no sealed blob shorter than a hybrid seal; the old `*-delivery/v1` tag no longer verifies).
- **Not in this step.** The owner's signatures over deliveries are still the IRK's Ed25519 (B-4); the pairing order
  (`unseal` purpose `pairing-order`) and a granted ACME account key are still sealed to the STK's X25519 form.
  A box without keyd (developer runs) has no receive key and takes no delivery.
- **Vectors.** `test-vectors/box-kem/vectors.json` (`tools/box-kem-vectors.ts`: binding, every seal, refusals, an SWK
  delivery carrier); `test-vectors/server-rekey/vectors.json` now seals to `boxKemPubHex`. Checked by the protocol
  package, TS keyd, the Rust keyd through the differential test (`packages/keyd/tests/rustBackend.test.ts`), `.com`,
  the webapp, Swift (`BoxKemVectorTests`, `ServerRekeyVectorTests`) and Kotlin (`BoxKemVectorsTest`,
  `ServerRekeyVectorsTest`).

## 24. The disk key's copy on `.com` (`packages/protocol/src/diskDeposit.ts`, 0.5 gate B-12)

> **Replaced by §31.2 and deleted (Q01 P23, clean cutover).** `diskDeposit.ts`, the `account-kem` route and table
> reads, the `flagship/luks-deposit/v2` purpose, the IRK-signed `/rekey` re-seal, the `/hybrid` move and the
> 2027-06-30 classical fallback are gone from every client, `.com` and the box. The old D1 tables
> (`sealed_luks_keys`, `account_kem`) are no longer read or written; dropping them is an owner decision. The text
> below is kept as the record of what 0.5 shipped before Q01.

Before 0.5 the installer sealed each server's LUKS passphrase to the owner's IRK (or a per-server BAK) in its X25519
form and `.com` kept that copy, so `.com`'s table held every disk key in a form that opens once X25519 falls.

- **Key.** The account receive key is an X-Wing key derived from the account root:
  `accountKemSeed = HKDF-SHA256(UMK, salt "", info "flagship/account-kem/v1", 32)`. It is derived, not random, so
  every device of the account (and a recovered account) opens the copy without a key exchange, and an account-key
  change moves with the account root. This departs from §4.2's "PQ seeds are never derived" on purpose: the copy must
  open on any device that holds the UMK, as the classical copy did with the UMK-derived IRK. **Q01 question for the
  external review:** is a UMK-derived X-Wing seed acceptable here (the UMK is the account's root secret already)?
- **Binding.** `flagship/account-kem-binding/v1|<username>|<irkPubHex>|<kemKeyIdHex>|<issuedAt>`, signed by the
  account key (Ed25519; B-4 makes it hybrid). Wire `{ v: 1, username, irkPubHex, kemPubHex, issuedAt, signature }`.
  `PUT /api/accounts/:u/account-kem` stores it only under the account's registered IRK (D1 **0182** `account_kem`);
  GET serves it publicly. The webapp, iOS and Android publish it before a recipe exists (create flow) and under the new
  account key during an account-key change; the installer and the box verify it under the IRK they pin.
- **Deposit.** `flagship/hybrid-seal/v1` to the account receive key, purpose `flagship/luks-deposit/v2`, sender id 32
  zero bytes, context `[utf8(serverDomain)]`. The installer (`install-helper.ts seal-deposit`, replacing
  `seal-for-bak`) fetches and verifies the binding, waiting up to 20 minutes for it; the box seals the passphrase of a
  keyslot change the same way (`diskRekey.ts`). `.com` refuses any other form on PUT and on the account-key-change
  re-seal (400 `deposit-not-hybrid`).
- **The one move of a pre-0.5 copy.** GET `sealed-luks-key` answers `form: "hybrid"` or `form: "classical"` with
  `migrateBy`. A device that opens a classical copy (an unlock approval, a share, a transfer, a re-key) seals the same
  passphrase to the account receive key and posts `POST /api/server/:host/sealed-luks-key/hybrid` with
  `flagship/luks-deposit-hybrid/v1|<domain>|<sha256(new copy)>|<sha256(the copy it read)>|<issuedAt>` signed by the IRK.
  `.com` replaces the copy only if the digest names the copy it holds and that copy is still classical, so the move
  happens once and never goes back. The phone or browser does it, not the box: the box no longer holds the disk key
  after the premount, and the account root never reaches the box. After `CLASSICAL_DEPOSIT_READ_UNTIL`
  (2027-06-30; owner to confirm) `.com` answers 410 `deposit-classical-expired` for a copy that was never moved; the
  server still unlocks with its own passphrase only through a reinstall or an owner-held backup. Residual risk: a
  classical copy harvested before the move stays openable by a future quantum attacker until the keyslot passphrase
  changes (a disk re-key after an account-key change does that).
- **Not in this step.** The share boot copy (D11, gate B-12b) is still sealed to the share member's Ed25519 key in its
  X25519 form. Design: each acceptance carries a per-share member X-Wing key
  (`HKDF(UMK, "flagship/share-member-kem/v1|<shareId>")`), signed with the member key in the acceptance the box already
  verifies; the owner seals the boot copy to it (`flagship/share-boot-copy/v2`) and the box and `.com` refuse the v1
  copy. The transfer hand-off (giver → acquirer) and the classical owner signatures (B-4) are separate.
- **Vectors.** `test-vectors/disk-deposit/vectors.json` (`tools/disk-deposit-vectors.ts`: derivation, binding,
  deposit, refusals, the move of a deterministic classical copy). Checked by the protocol package, `.com`
  (`luksKeys.test.ts`, `luksRekey.test.ts`), the installer helper, the box (`diskRekey.test.ts`), the webapp
  (`webappDiskDeposit.test.ts`), Swift (`DiskDepositVectorTests`) and Kotlin (`DiskDepositVectorsTest`).

## 25. The account key's ML-DSA half (`packages/protocol/src/accountIrkPq.ts`, 0.5 gate B-1)

Under strict from genesis a v2 unlock reply (§19.2) and a v3 lease must be signed by the account key's (IRK's) hybrid
key. With §11.2's rule (a fresh ML-DSA seed on the device that binds the IRK first) only that one device could unlock
any server: a second phone, the webapp and the watch could not. Owner decision Q-B1-1 (c), 2026-12-04: derive it.

### 25.1 Construction

- **Seed.** `accountIrkMldsaSeed = HKDF-SHA256(IKM = the IRK's 32-byte Ed25519 seed, salt "", info
  "flagship/account-irk-mldsa/v1", 32)`, as §24's receive key: HKDF-SHA256, empty salt, a versioned info label, 32
  bytes, used as the ML-DSA-65 `KeyGen_internal` seed. The IRK seed is itself `HKDF(UMK, <scheme, version>)`
  (`deriveIrkSeedInScheme`: web, iOS and Android each have their own label), so the half is a two-step,
  domain-separated derivation from the account root.
- **Why the IRK seed, not the UMK directly.** Each ML-DSA key belongs to exactly one IRK: a re-pair or Wipe & restart
  (a new IRK version from the same UMK) and an account-key change (a new UMK) each give a new key, and a device can
  never derive a half that is not the one beside the Ed25519 key it signs with (no scheme or version bookkeeping at
  the call sites: every store already holds the IRK's private key when it signs).
- **Hybrid key.** `Ed25519(IRK seed) || ML-DSA-65(derived seed)`, signed and bound as before
  (`flagship/pq-key-binding/v1`, role `account-irk`, subject the account name).
- **Custody.** Phones keep the derived seed exactly like any other identity seed ("PQ, hardware-wrapped"); the webapp
  derives it for one signature from the unlocked account key and wipes it. The other roles (`device`, `admin-root`)
  keep §11.2's fresh seeds.

### 25.2 Binding, existing accounts and recovery

- **Every client binds at create** (iOS and Android through their binding pass, the webapp right after the account
  exists), so the installer's 2-minute wait for the owner's key (§21.4) finds it for every new account, and binds again
  under a chosen name (a rename keeps the same key; `.com` already requires that).
- **First key wins, unchanged.** `.com` keeps the first ML-DSA key per Ed25519 key (§11.3). A pre-0.5 account whose
  current IRK was bound to a random key keeps it: the device that holds that seed keeps signing; every other device
  (and the webapp) finds a key other than its derived one on file and sends nothing (`phone-cannot-sign-hybrid`), never
  a reply the box would refuse. The account moves to the derived key with its next IRK: an account-key change binds the
  new IRK's derived key in its hybrid companion (`flagship/account-key-rotation/v2`, `newIrkBinding`), which only the
  admin root's hybrid half can sign. Nothing new is needed on `.com`, and no path lets a device replace a bound key.
- **Recovery.** A re-pair's new IRK is accepted as the account key (and so as a binding) only when the re-pair's wait
  completes (§11.3, unchanged). A recovery that restores the same UMK restores the same IRK and therefore the same
  ML-DSA half: it gives no more authority than the classical half it already restored, and it rebinds nothing (the key
  is already bound). Phones still never bind roots a classical recovery restored (`markRecovered`).
- **Not affected.** The admin root (§20) and device keys stay per device; under strict the policy and order gates still
  take admin-device signers.

### 25.3 The health timer's fallback (owner answer Q-B1-3)

When keyd cannot answer, the timer runs `healthBootSign.js` (server-daemon): the boot key signs the tagged report and
its ML-DSA half (`/boot/flagship-boot-mldsa.key`, §19.1) adds the hybrid signature; openssl's classical signature is
the last resort when node cannot run. `.com` (`serverHealth.ts`) checks a boot-key report's hybrid half under the boot
key's own `boot-key` binding inside the stored v3 material, after verifying that material again under the stored
`box-stk` binding of the current STK. The health and daemon-status gates still follow `.com`'s stored chain.

### 25.4 Vectors and ports

`test-vectors/account-irk-pq/vectors.json` (`tools/account-irk-pq-vectors.ts`): the derivation, the chain from one
account root through the three IRK schemes, a deterministic binding. Checked by the protocol package, the webapp
(`lib/accountIrkPq.js`), Swift (`FlagshipCore/AccountIrkPq.swift`, `AccountIrkPqVectorTests`) and Kotlin
(`core/pq/AccountIrkPq.kt`, `AccountIrkPqVectorsTest`). The webapp's boot unlock v2 port (`lib/bootUnlockV2.js`)
reproduces `boot-unlock-v2`'s material, request, reply and lease cases byte for byte.

### 25.5 Open question for the Q01 reviewer (addition)

28. The account key's ML-DSA-65 seed is HKDF-SHA256 of the IRK's Ed25519 seed (itself HKDF of the UMK), departing from
    §11.2 ("never derived") and §4.2's spirit as §24 does. Is the derivation acceptable? Points to weigh: an attacker who
    breaks Ed25519 recovers the clamped scalar `SHA-512(seed)[0..32]`, not the seed, so the ML-DSA seed stays out of
    reach; every holder of the UMK (each device, the webapp, a cloud recovery) now holds strict account-key authority,
    exactly as it already held the classical half; the same IKM feeds both Ed25519 and HKDF (different primitives,
    domain-separated by the info label). Would the reviewer prefer HKDF(UMK, info naming the IRK) instead?

## 26. Q01 protocol family (0.5): common rules

> **Status: REVISION 2 (R2, 2026-12-05), open to the reviewer; not frozen.** R1 was frozen for implementation by P00
> on 2026-12-04. The design re-review of 2026-12-05
> ([q01-rereview-2026-12-05.md](../security/q01-rereview-2026-12-05.md), eight findings) and the owner's decisions on it
> produced R2. The authorization, enrolment, boot and recovery interfaces stay open to the reviewer's next answer.
> §26-§35 are the normative specification of [q01-plan-v2.md](../security/q01-plan-v2.md) §1; where the plan's sketch
> and these sections differ, these sections win. The packet ([q01-rereview-packet.md](../security/q01-rereview-packet.md))
> answers each finding with pointers here. A package may change an encoding only by amending this file in the same
> commit and regenerating the affected vectors. Every rule R2 changed or added is marked **[R2]**; the delta plan
> (plan-v2 §3.R2) says which built packages must change. Where an R1 rule is struck through (~~like this~~) it no
> longer applies and is kept only so readers of R1 code can find what replaced it.

#### 26.0 What R2 changed (index)

| Finding / question | Change | Sections |
|---|---|---|
| F1 freshness (R-8, R-13) | Freshness is a **hard bound from `.com` head receipts** (`flagship/head-receipt/v1`, a dedicated `.com` key certified by the cold CA key). Without a receipt younger than 24 h, sensitive actions stop (a stall, never stale authority). Holders cross-check receipts, so `.com` equivocation is detected. **Checkpoints, the checkpoint key and the `checkpoint` permission are deleted** (re-derived: a device's signature on an old head says nothing about the latest head). A credential's own signature never proves freshness. Every op is classified individually. | §26.7, §27.1, §28.4, §28.7, §28.8, §29.5 |
| F2 recovery (R-9, R-12) | Four results (signature-valid, pending, cancelled, effective); every authority-consuming path uses the **effective head**; signed `.com` decisions; a cancel counts by **receipt at `.com` by the deadline**; **the recovery factors are the authority** (owner, 2026-12-05: "we believe anyone who has all the factors"): factors are **per admin individual** (each admin person has their own passkey + passphrase, + TOTP when on, bound to that person in the state); starting a recovery needs one admin person's full factors and restores **that person's** access only; **any admin person's factors may cancel** a pending recovery; a cancel **deletes the initiating passkey** and retires that factor set atomically, so nobody can start again; admin devices do not cancel; an admin device sets or replaces its own person's factors **immediately** (notices to all admins); the 72 h wait stays only on starting a recovery; several escrow records wrap the same UMK through per-person escrow KEM keys; new transition `recovery-retire`, a `recovery-replace` is a per-person delta; the O-12 retry rule is gone; history kept apart from the pending record; rollback-resistant local wait; canonical `proposalHash`; a clean-device order. | §28.3, §28.10, §32.1-§32.4, §32.6, §32.7 |
| F3 boot | Projection entries carry `expiresAt`, checked against explicit boot time; request and reply bind projected version, state hash and share generation (exact agreement); a newer client answers an older box deliberately; an independent lease verifier with durable consume-before-release; unattended redeposit only under effective consent; atomic request claim and cleanup. | §30.3-§30.5, §30.7-§30.9 |
| F4 sender id is a label (R-1) | A box-signed **disk-backup manifest** (generation, digest, `pCommit`); reopen-before-recoverable; archive restore binds archive, destination, key envelope and command; the install-time trust path. | §31.2, §31.4-§31.6 |
| F5 unlock-only browser | A **secret-by-permission matrix**; a `use:*` permission per sub-root; an unlock-only browser gets its own keys and its wraps only; how access ends after delivery; the recovery origin's ceiling and full challenge/response. | §28.4, §32.5, §34.4, §34.5 |
| F6 execute-once (R-10) | **Operation-level reservation** in one durable transaction: every op carries an `opId` with an intent time; payload binding; `op-conflict`, `op-expired`; unknown outcomes survive re-signing; at most once within scope and window. | §29.4, §29.5 |
| F7 rotation | **Staged, verified, crash-safe rotation** per server; old material held only for the migration; derive-and-compare before "recovery ready"; UMK delivery to existing admin phones; archive checkpoints and exposure tracked apart; resume after the initiating device is lost. | §33.1-§33.4 |
| F8 custody vs biometric (R-11) | **Owner decision (2026-12-05, supersedes the veto-passkey recommendation):** no guarantee rests on custody, user verification or a biometric anywhere. A cancel is proved by the recovery factors (§32.6), never by an admin device. The record's `uv` field is deleted; `custody` stays a disclosed enrolment attribute only. | §27.1, §28.4, §32.6 |
| R-3 | **32-byte credential ids** (and signer key ids) everywhere. | §26.2, §27.4, §28.1.1, §30.2, §34.4 |
| R-1, R-2, R-4..R-7 | Context from trusted expectations; recorded exceptions to §4.2/§5.1; XOR exposure classification; the reply binds the projected state; SAS retry and counter rules; KEM confirmation binds ciphertexts and distinct keys. | §26.3, §27.4, §28.1, §30.1, §30.5, §34.3 |
| Other changes | Deterministic historical validation; compare-and-set publication; share own-wrap reads and lease holders' wraps; O-2 wallet transfer in the claim; duplicate JSON members, caps, malformed-signature codes; deterministic record delivery; recovery Worker privilege boundary; deletion of the Ed25519 account derivation recorded as an approved departure. | §26.1, §26.2, §26.8, §27.2, §28.2, §28.9, §28.11, §29.5, §30.2, §32.5 |

### 26.1 Scope and the cutover rule

Every implementation agent works under the owner's rule, verbatim:

> "Treat this as a clean protocol cutover across the phone, browser, and server. Skip legacy readers, dual-signing
> modes, key backfills, and migration tests. Old clients, enrollments, and backups may be incompatible. Reject
> unsupported protocol versions explicitly. Existing test installations can be reprovisioned. Generate a fresh UMK at
> account creation. Only admin phones and the isolated recovery surface may hold it. Give each enrolled device its
> own hybrid signing credential. Keep revocation and future compromise recovery in scope. Dropping migration means
> there is no need to rotate a legacy UMK at launch."

Consequences that are normative here:

- Every structure in §26-§35 has exactly one version. A reader that receives any other version (a `v` field, a tag
  suffix, a purpose, a file format byte) refuses with **`unsupported-version`** and names what it received
  (`{ code: "unsupported-version", got: "<value>" }`). There is no fallback, no dual reading, no "compat" mode.
- **Existing production (0.4) accounts (owner decision O-2, 2026-12-04).** The account row, its name, rights and
  voucher wallet are kept. The owner makes a one-time **re-genesis claim** (§28.9): a fresh UMK and a fresh
  genesis for the same `.com` account, authorized by a signature of the account's old admin root. There is **no
  legacy backup reader**: server backups, disk-key copies and recovery records made before 0.5 become unreadable
  after the claim, and the apps say so before the owner confirms it.
- The §5 legacy list of the plan is deleted by the owning packages; nothing in §26-§35 reads a legacy form.
- **[R2] Approved departures from the original review** (decisions, not omissions): (1) no migration, and backups
  made before 0.5 are unreadable (above); (2) **the existing Ed25519 account derivation (the IRK, `deriveIRK`, and the
  derived account-key ML-DSA half of §25) is deleted, not preserved**, as the original review asked: every authority is
  a per-device credential or a key named in the state (the owner's cutover rule). (3) The O-2 claim is the one bounded
  exception to "every old version is refused": `.com` reads one pre-0.5 artifact, the old admin root's signature on a
  claim, once per account, and nothing else (§28.9). There is no legacy backup reader.

### 26.2 Encodings and identifiers

| Item | Bytes | Text form | Definition |
|---|---|---|---|
| `accountId` | 16 | 32 lowercase hex | random at account creation (OS RNG); never derived from the username; never changes (a rename keeps it) |
| `serverId` | 32 | 64 lowercase hex | `keyId(0x0002, stkEd ‖ stkMldsa)` (§2.3) of the server's STK hybrid key |
| `credId` **[R2]** | 32 | 64 lowercase hex | `SHA-256(ASCII("flagship/credential-id/v1") ‖ edPub(32) ‖ mldsaPub(1952))` (the full digest; R1 truncated to 16 bytes, R-3) |
| `signerKeyId` **[R2]** | 32 | 64 lowercase hex | the same function as `credId`, applied to the UMK proof key and the recovery authority (§28.1) |
| `opId` **[R2]** | 16 | 32 lowercase hex | `u64be(intentAt ms) ‖ 8 random bytes` (§29.4): the first 8 bytes are the time the operation was first intended |
| `kemKeyId` | 32 | 64 lowercase hex | `keyId(0x0001, xwingPub)` (§2.3) |
| `stateHash` | 32 | 64 lowercase hex | §28.2 |
| `recordHash` | 32 | 64 lowercase hex | §27.1 |
| `nonce` | 16 | 32 lowercase hex | OS RNG, per command |
| times | — | decimal integer, milliseconds since the Unix epoch, `0 ≤ t ≤ 2^53−1` | as §1 |
| public keys and signatures | — | lowercase hex, exact length | Ed25519 pub 32 B, ML-DSA-65 pub 1952 B, X-Wing pub 1216 B, Ed25519 sig 64 B, ML-DSA-65 sig 3309 B |

- **Canonical JSON** is `canonicalJson` in `packages/protocol/src/webEnvelope.ts` (RFC 8785 subset: keys sorted by
  UTF-16 code unit, no whitespace, safe integers only, no floats, no `-0`, lone surrogates refused). An absent
  optional field is **omitted**; `null` is never used to mean "absent". Arrays whose order carries no meaning are
  sorted ascending by the field named in each section and contain no duplicates (`bad-encoding` otherwise).
- **Pipe canonical bytes** follow §2.1 (`tag|field|…`, UTF-8, no `|` or control characters in a field).
- `lp8`, `u16be`, `u64be` are as §1.
- **`trustedNow`** is the box's trusted clock (`server-daemon/src/trustedClock.ts`: `max(system, floor, CA time)`).
  Clients use their own clock. Every freshness rule allows **`SKEW = 300000` ms** (5 minutes) into the future.
- **[R2] Two kinds of time.** A signed deadline (a `cancelBy`, an `expiresAt`) is compared with `trustedNow`. An
  elapsed-time hold that protects authority (the recovery wait, §32.3; receipt age, §26.7.3) is measured with a
  rollback-resistant elapsed clock where the platform has one (§26.7.4) and must also hold on `trustedNow`. The clock
  assumption is stated separately in §26.7.4: CA-signed time comes from the same `.com` whose receipts we already
  trust not to equivocate, so moving time forward is an attack by `.com` and is bounded by the elapsed clock.
- **[R2] Malformed versus failing signatures.** A signature field that is not lowercase hex is `bad-encoding`; lowercase
  hex of the wrong length is `bad-signature` (§27.2 step 3); the two are never swapped by a port.

### 26.3 The UMK and its derivations

The UMK is 32 random bytes made at account creation (or at a `umk-rotate`, §33.2) on an admin phone or on the
recovery surface. It exists only on admin phones (hardware-wrapped where the platform allows, behind the device's own unlock), inside the recovery escrow
(§32.1), in the recovery surface's memory for one operation, and **[P14b, orchestrator decision 2026-12-05]** at rest on
the key surface that made or holds an account's key-surface credential, wrapped exactly like that credential (under the
recovery passkey's PRF, §32.5), so a browser-only owner has the same standing as an admin phone.

All UMK derivations use one function:

```
umkDerive(info, L) = HKDF-Expand-SHA256(PRK, ASCII(info), L)
PRK                = HKDF-Extract-SHA256(salt = 32 zero bytes, IKM = UMK)
```

(An empty salt gives the identical PRK, RFC 5869 §2.2; ports pass 32 zero bytes explicitly so the code reads like
the review's text.)

**[R2] Recorded exceptions (R-2, accepted by the reviewer).** The UMK proof key's two seeds are derived from the UMK,
which departs from §4.2 ("PQ seeds are never derived") and §5.1 (random signing seeds). The exception is narrow: the
UMK is 32 random bytes, the labels are domain-separated, and the key signs only `recovery-replace` and `umk-rotate`
hops. Its signature proves access to a UMK-derived key; it cannot tell a recovered passphrase from a copied UMK or a
copied proof key. FIPS 204 defines the seed interface (Algorithm 6) separately from the requirements on a conforming
implementation; ports use the seed interface. No other derived signing key exists.

**[R2] Context comes from the opener's expectations (R-1, accepted).** Every `hybridSeal` context field in §30-§34 is
supplied by the opener from values it already trusts (the effective state, its own boot request, the command it is
executing), never copied from the wire object it is opening. A wrong context fails the open (`decrypt-failed`). The
account and server ids are not duplicated into the AAD: the length-delimited HKDF context already binds them to every
derived key (RFC 5869 §3.2). The sender key id remains a public label that anyone can choose (finding 4); where a
producer must be authenticated, R2 adds a signature (§31.2 manifest, §30.5 reply, §34.4 channel).

| Use | Info label | L | Who may derive | Section |
|---|---|---|---|---|
| Account backup recipient seed | `flagship/disk-backup/x-wing/v1` | 32 | admin phone, recovery surface | §31.1 |
| UMK proof key, Ed25519 seed | `flagship/umk-proof/ed25519/v1` | 32 | admin phone, recovery surface | §28.1 |
| UMK proof key, ML-DSA-65 ξ | `flagship/umk-proof/mldsa65/v1` | 32 | admin phone, recovery surface | §28.1 |
| Visitor root | `flagship/visitor-root/v1` | 32 | admin phone, recovery surface; delivered sealed to credentials (§34.4) | §26.3.1 |
| Directory key | `flagship/directory-key/v1` | 32 | same | §26.3.1 |
| Household key | `flagship/household-key/v2` | 32 | same | §26.3.1 |
| Thread-seed root (voi.ci) | `flagship/thread-seed-root/v1` | 32 | same | §26.3.1 |
| Vault sub-key | `flagship/vault-root/v1` | 32 | same | §26.3.1 |
| Wallet key | `flagship/voucher-wallet/v1` (HKDF salt empty, as built) | 32 | admin phone, recovery surface; delivered sealed only to credentials holding `wallet` (§28.4, §34.4) | O-9 |
| SWK | `flagship/swk/v2\|<serverId>` | 32 | admin phone, recovery surface only | unchanged use |
| CGK | `flagship/cgk/v2` | 32 | admin phone, recovery surface only | unchanged use |
| PBK (peer backup) | `HKDF(SWK, "flagship/peer-backup-key/v1")` | 32 | admin phone, recovery surface only | unchanged |

#### 26.3.1 Purpose sub-roots

**[R2, owner decision 2026-12-05] Sub-roots come from their own random root, not from the UMK.** The **sub-root key**
(SRK) is 32 bytes from the OS RNG, made with the account (on the device that makes the UMK) and kept exactly where the
UMK is kept: admin phones, the escrow (the `flagship/escrow-umk/v1` plaintext is `UMK ‖ SRK`, 64 bytes, §32.1), the
recovery surface's memory for one operation, and the admin-phone deliveries (`enrol-secret` name `srk`, `flagship/umk-delivery/v1`
carry the SRK beside the UMK), and **[P14b]** the key surface's at-rest wrap of `UMK ‖ SRK` (§32.5). Each sub-root is `HKDF-Expand-SHA256(HKDF-Extract-SHA256(32 zero bytes, SRK),
ASCII(info), 32)` with the info labels of the table above (visitor root, directory key, household key, thread-seed
root, Vault sub-key); the wallet key, SWK, CGK, the UMK proof key and the account backup recipient stay UMK
derivations. **Rotation rule:** a fresh SRK (and so fresh sub-roots, re-delivered per §34.5) is made whenever the UMK
or any holder of the SRK or of a sub-root may have leaked: every `umk-rotate` (§33.2), the revocation of any
credential that received a sub-root (`use:*`) when the owner chooses to rotate (§33.1 lists it per item), and any
suspected compromise of a device that held one. Re-deriving re-identifies members (visitor ids change, §33.2
"Consequences"); decoupling the SRK from the UMK keeps a revocation of a browser that held only `use:apps` from forcing
a UMK rotation. P15 owns the wire details and the vectors (`sub-roots`). This resolves the owner's open question
"sub-roots re-derived at every UMK rotation or decoupled": decoupled, rotated by the rule above.

A purpose sub-root replaces the UMK as IKM in every derivation that today runs on a member device or the webapp.
Each downstream derivation keeps its current formula, label and output with the sub-root in place of the UMK
(for example the per-app visitor key is `HKDF-SHA256(visitorRoot, "", "flagship/app-aid/v2|<zone>|<appRef>")`).
Under the cutover the outputs differ from pre-0.5 outputs for the same UMK; nothing needs them to match. (The
plan's P15 test "per-app ids identical to before for the same UMK" is read as "identical to the formula applied to
the visitor root".) **Owner decision O-14 (2026-12-04):** visitor ids use the same formula from the new visitor
root; every member of every app is re-identified once at the cutover (a member's per-app id changes once; invites
and grants made before 0.5 are not carried, §26.1).

**Mapping of every other current UMK derivation (confirmed by P15, as built 2026-12-05; P15 owned it and could move a row only by
amending this table):**

| Current derivation (`packages/protocol/src`) | Proposed IKM in 0.5 |
|---|---|
| `deriveAccountId` (AID, `flagship/account-id/v1`), `deriveContactAccountId` | visitor root |
| `deriveAppAccountId` (`flagship/app-aid/v2`), `app-secret`, `app-member` | visitor root |
| `accountMetadata.ts` profile key | directory key |
| `deriveHouseholdKey` | household key (sub-root itself) |
| `vault.ts` | Vault sub-key |
| voi.ci thread seed, `voiciCallSettings.ts` | thread-seed root |
| `voucherWallet.ts` | the wallet key itself (unchanged formula on the UMK); **owner decision O-9:** `wallet` is a grantable permission (§28.4) and each granted credential receives its own wrap of the wallet key (`flagship/enrol-secret/v1` name `wallet`, §34.4), like the D3 backup wraps; a credential without `wallet` never sees it |
| `orgKeyRing.ts` seat KEM seed, `orgAuthority.ts` seat member Ed25519 + ML-DSA seeds | **owner decision O-10:** deleted; org seat keys become per-device credentials scoped to the org (work package P45, plan-v2 Phase G) |
| `deriveIRK`, `deriveBAK`, `deriveServerArchiveKey`, `deriveAccountKemSeed`, `account-irk-mldsa` | deleted (plan §5) |

**[P15, as built (2026-12-05)]** `packages/protocol/src/subRoots.ts` (webapp `lib/subRoots.js`, Swift `SubRoots.swift`,
Kotlin `SubRoots.kt`; vectors `sub-roots`) is the one place a device turns what it was delivered into what it holds
(`heldSubRoots`: delivered sub-roots and wallet key, or, on an admin phone, the sub-roots from its SRK and the wallet key
from its UMK) and gives each purpose's keys with the sub-root in the UMK's place. Confirmed rows, with one amendment:
**every voi.ci derivation** (the messages secret, the owner's inbox and signing keys, drafts, messages state, call
settings; `voiciMessages.ts`, `voiciCallSettings.ts`) starts from the thread-seed root (`use:calls`), not only the thread
seed. The household key is the sub-root itself (the `flagship/household-key/v1` derivation from the UMK is gone). The
account profile key is `deriveAccountProfileKey(directory key)` and seals the display name written by
`com.profile-write`; device and person labels follow §28.1.1. A credential without the `use:*` permission is refused
with the needs-approval sentence before anything is derived. Members of every app are re-identified once (O-14). The
device-key (`flagship/account-device-key/v1`), share-member and org-seat derivations that still read a demo profile's
UMK leave with P22, P29-P33, P42 and P45. An SRK rotation (P27) re-delivers the sub-roots and bumps the profile's key
version (`PROFILE_KEY_VERSION`, 1 until then).

### 26.4 Tag registry (new in §26-§35)

| Tag | Kind | Section |
|---|---|---|
| `flagship/credential-id/v1` | hash prefix | §26.2 |
| `flagship/credential-record/v1` | hash prefix | §27.1 |
| `flagship/enrol-pop/v1` | hybrid-sig purpose | §27.4 |
| `flagship/enrol-kem-confirm/v1` | HKDF salt, HMAC prefix | §27.4 |
| `flagship/auth-state/v1` | hybrid-sig purpose, hash prefix | §28 |
| ~~`flagship/auth-checkpoint/v1`~~ | deleted in R2 | ~~§28.7~~ |
| `flagship/head-receipt/v1` **[R2]** | hybrid-sig purpose (receipt key) | §26.7 |
| `flagship/head-receipt-key/v1` **[R2]** | hybrid-sig purpose (cold CA key certifies the receipt key) | §26.7.1 |
| `flagship/recovery-decision/v1` **[R2]** | hybrid-sig purpose (receipt key) | §32.3 |
| `flagship/recovery-proposal/v1` **[R2]** | hash prefix (`proposalHash`) | §32.2 |
| `flagship/recovery-cancel/v1` **[R2]** | hybrid-sig purpose (an admin person's recovery authority + UMK proof key) | §32.6 |
| `flagship/escrow-umk/v1` **[R2]** | hybrid-seal purpose (the UMK sealed to a person's escrow KEM key) | §32.1 |
| `flagship/person-label/v1` **[R2]** | HKDF info (sealed person name) | §28.1 |
| `flagship/op-binding/v1` **[R2]** | hash prefix | §29.4 |
| `flagship/disk-backup-manifest/v1` **[R2]** | hybrid-sig purpose (STK) | §31.2 |
| `flagship/disk-backup-pcommit/v1` **[R2]** | hash prefix | §31.2 |
| `flagship/umk-delivery/v1` **[R2]** | hybrid-seal purpose | §33.2 |
| `flagship/recovery-confirm/v1` **[R2]** | WebAuthn challenge prefix on the recovery surface | §32.5 |
| `flagship/enrol-secret/v1` **[R2]** | hybrid-seal purpose (one per delivered secret, replaces the bundled sub-root seal) | §34.4 |
| `flagship/enrol-delivery/v1` **[P06R]** | hybrid-sig purpose (the approver's credential over the delivered seals, §34.4 step 5, §31.5) | §34.4 |
| `flagship/regenesis-claim/v1` | signed by the old admin root | §28.9 |
| `flagship/command/v1` | hybrid-sig purpose | §29 |
| `flagship/boot-share-id/v1` | hash prefix | §30.1 |
| `flagship/disk-unlock-wrap/v1` | hybrid-seal purpose | §30.2 |
| `flagship/unlock-wraps-deposit/v1` | hybrid-sig purpose (STK) | §30.2 |
| `flagship/unlock-authority/v1` | hybrid-sig purpose (STK) | §30.3 |
| `flagship/boot-reply/v3` | hybrid-seal purpose, hybrid-sig purpose | §30.5 |
| `flagship/auto-unlock-lease/v4` | hybrid-seal purpose, hybrid-sig purpose | §30.7 |
| `flagship/disk-backup/x-wing/v1` | HKDF info | §31.1 |
| `flagship/disk-backup/v3` | hybrid-seal purpose | §31.2 |
| `flagship/recipe-auth-pin/v1` | credential signature purpose | §31.6 [P48] |
| `flagship/server-join/v1` **[R2 server join]** | hybrid-sig purpose, message prefix | §28.12 |
| `flagship/server-join-key/ed25519/v1`, `…/mldsa65/v1` | HKDF info | §28.12 |
| `flagship/server-backup-wrap/v3` | hybrid-seal purpose | §31.3 |
| `flagship/server-backup-data/v3` | HKDF salt | §31.3 |
| `flagship/recovery-wrap/v4`, `flagship/recovery-record/v4`, `flagship/recovery-argon2/v4`, `flagship/recovery-salt/v4` | recovery escrow | §32.1 |
| `flagship/recovery-proof/v3` | `.com` MAC | §32.2 |
| `flagship/recovery-release/v1` | release signature of the recovery surface | §32.5 |
| `flagship/umk-migration/v1` | record | §33.3 |
| `flagship/qr-pipe/v3`, `flagship/qr-pipe/v3/commit` | QR channel | §34 |
| ~~`flagship/enrol-subroots/v1`, `flagship/enrol-umk/v1`, `flagship/enrol-wallet/v1`~~ | **[P06R] deleted**, replaced by `flagship/enrol-secret/v1` | §34.4 |
| `flagship/credential-label/v1` | HKDF info | §28.1 |

### 26.5 Refusal codes (all sections)

Codes are stable strings, identical in every port and in the vectors' `expect`. A refusal on public data may name
its cause; every failure after a KEM decapsulation is the single code `decrypt-failed` (§4.5).

| Code | Meaning | Where |
|---|---|---|
| `unsupported-version` | any version, tag, purpose or format other than the one specified | everywhere |
| `bad-encoding` | wrong type, length, hex case, unsorted or duplicate list, extra or missing field | everywhere |
| `bad-public-key` | as §4.2 / §5.3 | §27 |
| `signature-missing` | a signature object or one of its two halves absent or empty | §27.2 |
| `bad-signature` | neither half verifies, or a half has the wrong length | §27.2 |
| `mixed-credential` | exactly one half verifies (a half from another credential, or a tampered half) | §27.2 |
| `signer-unknown` | the signer is not a credential of the state used for the check (never enrolled, or revoked) | §27-§30 |
| `permission-denied` | the signer lacks the permission the operation needs | §28-§30 |
| `pop-bad-signature` | the proof-of-possession signature does not verify over the approver's challenge | §27.4 |
| `kem-confirm-failed` | the KEM confirmation does not match | §27.4 |
| `custody-below-policy` | the credential's custody is below the state's minimum for a requested permission | §27.3 |
| `auth-state-rollback` | a state version below the persisted floor | §28.5 |
| `auth-state-fork` | a different `stateHash` at an accepted version (also alerted) | §28.5, §29 |
| `auth-state-chain` | `prevHash`, `version`, `accountId` or `issuedAt` does not continue the previous state | §28.3 |
| `auth-state-signers` | the signature set does not match the transition's rule | §28.3 |
| `auth-state-scope` | the transition changes a field it may not change | §28.3 |
| `no-admin-left` | a state with no credential holding `admin` | §28.3 |
| `auth-state-stale` **[R2]** | a sensitive operation (§29.5 `F`) without a valid head receipt younger than 24 h naming the verifier's effective head (§26.7) | §26.7, §28.7, §29 |
| `receipt-bad` **[R2]** | a head receipt or decision that does not verify under a currently certified receipt key | §26.7 |
| `equivocation` **[R2]** | two receipt-key statements that cannot both be true (§26.7.2); alerted, sensitive work stops | §26.7.2 |
| `auth-state-conflict` **[R2]** | a published hop whose `prevHash` is not `.com`'s head (compare-and-set lost; rebase) | §28.11 |
| `authority-pending` **[R2]** | an operation that would consume a hop that is not yet effective (§28.10) | §28.10 |
| `recovery-retired` **[R2]** | a `recovery-replace` or restore by a recovery authority the effective head no longer names | §32.3 |
| `recovery-late` **[R2]** | a cancel `.com` received after `cancelBy` | §32.3 |
| `factors-required` **[R2]** | a recovery action without a valid factor proof: `.com`'s passkey (+ TOTP) grant missing, used or expired, or the recovery passkey already deleted (§32.6) | §32.2, §32.6 |
| `op-conflict` **[R2]** | an `opId` already reserved with another binding (§29.4) | §29.4 |
| `op-expired` **[R2]** | an `opId` whose intent time is older than the op's window (§29.4) | §29.4 |
| `projection-mismatch` **[R2]** | a boot reply or lease naming another projected version, state hash or share generation | §30.5 |
| `lease-exhausted` **[R2]** | a lease whose durable use count reached `maxUses` | §30.9 |
| `request-claimed` **[R2]** | another helper already claimed this boot request's reply key | §30.8 |
| `backup-generation` **[R2]** | a disk-backup manifest older than the generation the verifier expects | §31.2 |
| `auth-state-unknown` | a command names a newer state the verifier could not fetch | §29.3 |
| `recovery-pending` | another `recovery-replace` is already pending | §32.3 |
| `recovery-not-pending` | a cancel names no pending proposal | §32.3 |
| `recovery-effective` | a cancel signed at or after the proposal's `cancelBy` (§32.3) | §32.3 |
| ~~`recovery-not-cancellable`~~ | deleted in R2 with the retry rule | ~~§32.3~~ |
| `nonce-store-failed` | the execute-once store could not burn the nonce; nothing ran (fail closed, retry later) | §29.4 |
| `wrong-server` | the target `serverId` is not this server | §29, §30 |
| `signer-stale-state` | a command signed under a state version below the verifier's | §29.3 |
| `not-yet-valid` | `issuedAt` more than `SKEW` in the future | §29, §28.7 |
| `expired` | `expiresAt` passed on the verifier's clock; **[P06R]** a QR session past its 10 minutes | §29, §30.7, §34.3 |
| `bad-window` | `expiresAt ≤ issuedAt`, or the window exceeds the op's maximum | §29 |
| `replayed` | a nonce already burned with different bytes, or a consumed unlock challenge | §29.4, §30 |
| `in-progress` | the identical command is executing (concurrent submission) | §29.4 |
| `outcome-unknown` | the identical command's nonce was burned but no outcome was recorded (crash) | §29.4 |
| `unlock-below-floor` | an unlock projection or reply below the `/boot` floor or the TPM counter | §30.3 |
| `slot-unavailable` **[R2, server join]** | a `server-join` with no reserved slot to fill (already filled, revoked or never reserved) | §28.12 |
| `nonce-mismatch`, `reply-key-mismatch`, `share-gen-mismatch` | reply does not answer this boot request | §30.5 |
| `qr-commit-mismatch` | the revealed QR key does not match the QR's commitment | §34.2 |
| `session-closed` **[R2, P06R]** | the QR session ended (an `abort` from either side, a failed frame, a second key-agreement attempt, a second channel from one key set, a counter at 2^64 − 1); continuing needs a new QR | §34.3 |
| `recovery-mismatch` **[R2, P12R]** | a recovery record or UMK seal does not derive to what the effective head names (authority, escrow KEM key, `escrowDigest`, UMK proof key, account backup recipient), or does not anchor on the chain; nothing is reported ready | §32.1 |
| `enrol-mismatch` | the enrolment result's head does not hold the new credential with the confirmed permissions, or carries a secret the permissions do not allow | §34.4 |
| `decrypt-failed` | any post-decapsulation failure | everywhere |

### 26.6 Test-vector layout

Every set lives at `packages/protocol/test-vectors/<set>/vectors.json`, is generated by **one** TypeScript tool and
is checked byte for byte by every port listed. `scripts/q01-vectors.mjs` is the registry: `--list` prints the sets,
their owning package and status; `--check` validates every existing set against the common shape below and the
refusal codes of §26.5; `--write <set>` runs `scripts/q01-vectors/<set>.mjs` (each owning package adds its own
generator there). The registry, not the generator, puts every object's keys in canonical order (§26.2) before it
writes a set, so no generator sorts by hand. A set directory is created by its owning package together with its first consumer test, never
empty (the parity gate requires a reader in every port for every directory).

Common top level (canonical JSON pretty-printed with two spaces, keys in canonical order):

```
{
  "set":       "<set name>",
  "spec":      "pq-suites.md §NN",
  "generator": "scripts/q01-vectors/<set>.mjs",
  "about":     "<one paragraph>",
  "now":       1790000000000,
  "fixtures":  { ...named fixtures used by the cases (§26.6.1)... },
  "cases":     [ { "name": "<unique>", "kind": "<case kind>", "input": { ... }, "expect": "ok" | "<refusal code>",
                   "output": { ... present only when expect is "ok" } } ]
}
```

**[R2] Result schema.** `expect` is `"ok"`, a refusal code of §26.5, or one of the non-error statuses a set declares
in its own `statuses` array at the top level (for example `needs-fetch`, `already-done`, `pending`, `cancelled`,
`effective`, `stalled`); `--check` refuses any other value. `output` is present exactly when `expect` is not a refusal.

| Set | Spec | Owner | Ports that check it |
|---|---|---|---|
| `credential` | §27 | P01 (R2: P01R) | TS, Rust, Go, Swift, Kotlin, webapp |
| `auth-state` | §28 (incl. recovery transitions, effective head, historical validation) | P02 (R2: P02R) | TS, Rust, Go (projection only), Swift, Kotlin, webapp |
| `head-receipt` **[R2]** | §26.7, §32.3 decisions | P46 | TS, Rust, Go (boot time only), Swift, Kotlin, webapp |
| `command-v1` | §29 | P03 (R2: P03R) | TS, Rust, Swift, Kotlin, webapp |
| `disk-unlock-wrap` | §30.1-§30.2 | P17 | TS, Rust keyd, Swift, Kotlin, webapp |
| `disk-backup-manifest` **[R2]** | §31.2 | P23 | TS, recovery surface, Rust keyd, Swift, Kotlin |
| `boot-unlock-v3` | §30.3-§30.7 | P18 | TS, Go, Rust boot, Swift, Kotlin, webapp |
| `account-backup-v3` | §31.1-§31.2 | P23 | TS, recovery surface, Rust keyd, Swift, Kotlin |
| `server-backup-v3` | §31.3-§31.4 | P24 | TS, Swift, Kotlin, webapp |
| `recovery-record-v4` | §32 | P12/P25 | TS, recovery surface, Swift, Kotlin |
| `umk-migration` | §33.3 | P27 | TS, Swift, Kotlin |
| `qr-pipe-v3` | §34.1-§34.3 | P06 | TS, webapp, Swift, Kotlin, Studio (Swift, C#, Python) |
| `enrolment-v3` | §34.4 | P06 | TS, webapp, Swift, Kotlin |
| `sub-roots` | §26.3 | P15 | TS, webapp, Swift, Kotlin |
| `share-credential` | §27, §28 (`share` kind) | P22 | TS, Swift, Kotlin, webapp |

#### 26.6.1 Fixtures (deterministic; every generator uses exactly these)

```
fx(label)        = SHA-256(ASCII("flagship/q01-fixture/v1|" + label))        32 bytes
UMK              = 0x51 repeated 32 times                                     (public dummy, as disk-deposit)
UMK2             = 0x52 repeated 32 times                                     (after a umk-rotate)
accountId        = fx("account")[0..16]
credential <n>:  edSeed = fx(n + "/ed"), mldsaXi = fx(n + "/mldsa"),
                 kemUnlockSeed = fx(n + "/kem-unlock"), kemBackupSeed = fx(n + "/kem-backup"),
                 ~~ckptEdSeed, ckptMldsaXi~~ (deleted in R2 with the checkpoint key)
                 n ∈ { "admin-phone", "admin-phone-2", "member-phone", "browser", "key-surface", "watch",
                       "share", "stranger" }
recovery authority: edSeed = fx("ra/ed"), mldsaXi = fx("ra/mldsa"); second one "ra2/…"
receipt key [R2]:   edSeed = fx("receipt/ed"), mldsaXi = fx("receipt/mldsa"); its certificate signed by
                    fx("ca/ed"), fx("ca/mldsa") (a fixture CA, never the production pin)
server <s>:      stkEdSeed = fx(s + "/stk-ed"), stkMldsaXi = fx(s + "/stk-mldsa"),
                 bootEdSeed = fx(s + "/boot-ed"), bootMldsaXi = fx(s + "/boot-mldsa"),
                 boxKemSeed = fx(s + "/box-kem"), leaseKemSeed = fx(s + "/lease-kem"),
                 replyKemSeed = fx(s + "/reply-kem"), kBoot = fx(s + "/k-boot") ‖ fx(s + "/k-boot-2"),
                 P = fx(s + "/P") ‖ fx(s + "/P-2")             s ∈ { "home", "work" }
X-Wing eseed for case c = fx(c + "/eseed") ‖ fx(c + "/eseed-2")   (64 bytes)
nonces           = fx(c + "/nonce")[0..16];   challenges = fx(c + "/challenge")
times            = now = 1790000000000; issuedAt = now − 60000 unless the case says otherwise
ML-DSA signing   = deterministic (rnd = 32 zero bytes), as §5.2
```

#### 26.6.2 Required cases for the first three sets

Each set holds at least these cases (more are welcome); names are free, `kind` and `expect` are as listed.

**[R2] Additions and removals** (the R1 rows below stay unless struck here): `credential`: 32-byte ids; drop every
`popCheckpoint` case; add "unlock and backup KEM keys equal (`bad-public-key`)", "KEM confirmation over another
ciphertext (`kem-confirm-failed`)", "uppercase hex in a signature half (`bad-encoding`)", "duplicate JSON member
(`bad-encoding`)". `auth-state`: drop `freshness` checkpoint cases and `checkpoint-key`; add the `effective` kind
(§28.10: a consumer refuses a pending descendant, `authority-pending`; reaches an effective descendant after its own
wait), `historical` (a credential that expired after the hop that used it still validates the hop; one that had
expired before it does not), `recovery` rows rewritten for §32.3 R2 (no retry rows; `recovery-late`; atomic retire;
per-person delta applied onto a head that moved meanwhile; a hop touching the recovered person while pending →
`recovery-pending`; `change` touching **another** person's `recovery` → `auth-state-scope`; a member-level person with
factors → `auth-state-scope`; a cancel by a non-admin person's factors or without both signatures →
`auth-state-signers`; a recovery after a cancel deleted the initiating passkey → `factors-required` at `.com` intake),
and the deterministic record rule (§28.2). **[P02R, as built]** the set's kinds are `hop`, `proposal` (a delta
against its base), `effective` (hops and effect entries; decisions as fields through the `decisionFields` stub until
P46's signed set exists), `cancel` (§32.6), `recovery` (expect = the record's resulting state: the set's `statuses`
are `pending`, `cancelled`, `effective`, `fresh`, `needs-fetch`), `touches`, `freshness` (`receiptFreshness` over
pre-verified receipt fields), `holder` and `projection` (with `activeAtBootNow`). `head-receipt`: valid (`ok`); 25 h old (`auth-state-stale`); naming a newer
version (`needs-fetch`); expired key certificate (`receipt-bad`); two receipts same version, different hash
(`equivocation`); a later-issued receipt naming a lower version (`equivocation`); a receipt accepted before a reboot
(`auth-state-stale` after it). `command-v1`: every op carries `opId`; add `op-conflict`, `op-expired`, re-signed retry
after a crash (`outcome-unknown`), freshness classes per op (`F` op without a receipt → `auth-state-stale`; non-`F` op
runs), share own-wrap read (`ok`); drop "admin-signed command as its own checkpoint" and every `recovery.cancel` case (no longer a
command, §32.6). **[P03R, as built]** the set declares `statuses: ["already-done"]` (the registry's R1 fallback for
`needs-fetch`/`already-done` is gone); `verify` cases carry `input.receipts` (pre-verified receipt fields, judged with
`receiptFreshness`) in place of checkpoints and their `ok` output adds `fresh` (`F`, `-` or `com`) and `opBinding`;
`canonical` outputs add `opBinding` and the opId's `intentAt`; `replay` cases carry `runs` (effects begun) and steps
`run`, `run-fail`, `start`, `crash-before-dispatch`, `restart`, `fail-next-write`, `submit`, with `already-done` outputs
`{ state, reason? }`.

| Set | kind | Cases (expect) |
|---|---|---|
| `credential` | `credential-id` | id and recordHash of every fixture credential (`ok`) |
| | `record` | each kind valid (`ok`); watch without `kemBackupPub` (`ok`); phone without it (`bad-encoding`); unknown kind (`unsupported-version`); `v: 2` (`unsupported-version`); uppercase hex (`bad-encoding`); identity Ed25519 key, small-order X-Wing key (`bad-public-key`) |
| | `signature` | valid (`ok`); `ed` missing, `mldsa` empty (`signature-missing`); unknown `cred` (`signer-unknown`); Ed half from another credential (`mixed-credential`); ML-DSA half from another credential (`mixed-credential`); both halves from another credential under this `cred` (`bad-signature`); half one byte short (`bad-signature`) |
| | `pop` | valid PoP + KEM confirmation (`ok`); PoP over another challenge (`pop-bad-signature`); over another transcript (`pop-bad-signature`); KEM confirmation with `ssB` swapped (`kem-confirm-failed`); watch confirmation with `ssU` only (`ok`) |
| `auth-state` | `hop` | genesis (`ok`); change adding a member phone (`ok`); change by a non-admin (`auth-state-signers`); genesis without the recovery authority (`auth-state-signers`); hop by an admin the previous state revoked (`signer-unknown`); version skip (`auth-state-chain`); wrong `prevHash` (`auth-state-chain`); `issuedAt` not increasing (`auth-state-chain`); change touching `umkProofKey` (`auth-state-scope`); browser granted `admin` (`auth-state-scope`); last admin removed (`no-admin-left`); `v: 2` (`unsupported-version`); unknown transition (`unsupported-version`); record missing or hash mismatch (`bad-encoding`); `umk-rotate` valid (`ok`) and without `umk-proof-new` (`auth-state-signers`); `recovery-replace` valid (`ok`) and touching `servers` (`auth-state-scope`) |
| | `holder` (stateful, §28.5) | rollback below floor (`auth-state-rollback`); different hash at an accepted version (`auth-state-fork`) |
| | `freshness` (§28.7) | checkpoint 23 h old naming the head (`ok`); 25 h old (`auth-state-stale`); naming a newer version (`needs-fetch`); signed by a browser credential (`permission-denied`); admin-signed command as its own checkpoint (`ok`); `issuedAt` 10 min ahead (`not-yet-valid`) |
| | `recovery` (§32.3) | pending then effective after the delay (`ok`); tick before the delay (state stays pending: `ok` with output `pending`); cancel (`ok`, output `cancelled`); competing proposal (`recovery-pending`); cancel with nothing pending (`recovery-not-pending`); qualified admin change voids it (`ok`, output `void`); unqualified admin change while pending (`recovery-pending`); restart mid-delay keeps `effectAt` (`ok`); cancel by an unqualified signer (`permission-denied`); cancel signed at `cancelBy` (`recovery-effective`); retry within 30 days (`ok`, 7-day `effectAt`, output `retry`); cancel of a retry (`recovery-not-cancellable`); any change during a retry (`recovery-pending`); box tick past `effectAt` without `.com`'s head (`ok`, output `pending`); `.com` intake of a backdated proposal (`expired`) |
| | `checkpoint-key` (§28.7) | checkpoint by the checkpoint key (`ok`); by the signing pair (`bad-signature`); credential without a checkpoint key holding `checkpoint` refused at the hop (`auth-state-scope`) |
| `command-v1` | `canonical` | canonical bytes and payloadHash for one op of each target (`ok`) |
| | `verify` | valid (`ok`); `recovery.cancel` by a hardware-wrapped `per-use` admin (`ok`), by a software admin or a `uv: none` admin (`permission-denied`); share sending `server.power` on a covered server (`ok`), `server.decommission` or `server.migrate` (`permission-denied`), an op on an uncovered server (`permission-denied`); unknown op (`unsupported-version`); extra payload field (`bad-encoding`); `sig.cred ≠ signer` (`bad-encoding`); missing half (`signature-missing`); mixed halves (`mixed-credential`); revoked signer (`signer-unknown`); member phone sending `server.update` (`permission-denied`); `members.rank` by an `order:members` holder (`permission-denied`); wrong server (`wrong-server`); `authVersion` below head (`signer-stale-state`); same version, other hash (`auth-state-fork`); sensitive op with stale checkpoint (`auth-state-stale`); expired (`expired`); window too long (`bad-window`); future `issuedAt` (`not-yet-valid`) |
| | `replay` (stateful, §29.4) | a failed burn (`nonce-store-failed`); second identical submission after done (`already-done`); same nonce, other bytes (`replayed`); concurrent identical (`in-progress`); crash between burn and execute (`outcome-unknown`); new nonce, same `opId` after done (`already-done`) |

#### 26.6.3 Module boundaries (so P01, P02 and P03 can be built in parallel)

| Module (TS, `packages/protocol/src`) | Exports | Depends on |
|---|---|---|
| `credential.ts` (P01) | `credentialId(edPub, mldsaPub)`, `recordHash(record)`, `parseCredentialRecord(json)`, `verifyCredentialSignature(keys: {edPub, mldsaPub}, purpose, payload, sig) → "ok" \| code`, `signCredential(…)`, `popStatement(…)`, `kemConfirm(…)`, `CUSTODY_ORDER` | `pqHybrid.ts` (§4-§5), `webEnvelope.ts` `canonicalJson` |
| `authState.ts` (P02, **R2: P02R**) | `stateHash(body)`, `parseHop(json)`, `verifyHop(prev \| null, hop, records, now) → { ok, state } \| { code }` (full-state hops only), `parseProposal`, `verifyProposal(base, delta, now)`, `proposalHash(hop)`, `applyRecoveryDelta(head, base, delta)`, `effectiveHead(entries, { now, holder, verifyDecision?, waitPassed?, receiptVersion?, onState? })`, `requireEffective(effective, used)`, `verifyRecoveryCancel(base, proposal, cancel, head?)`, `recoveryStep(record, effectiveHead, event, now, holder)`, `hopTouchesPerson(prev, body, person)`, `receiptFreshness(effective, verifiedReceipts)`, `decisionFields(decision)`, `PERMISSIONS`, `isSensitive(op \| permission)` | `credential.ts` (only `credentialId`, `recordHash`, `verifyCredentialSignature`) |
| `headReceipt.ts` **[R2]** (P46) | `verifyReceiptKeyCert(cert, caPin, now)`, `verifyHeadReceipt(r, keys)`, `verifyRecoveryDecision(d, keys)` (returns the fields `decisionFields` returns, after the receipt-key signature; this is what P46 passes as `effectiveHead`'s `verifyDecision`), `freshness(effectiveHead, receipts, clock) → fresh \| needs-fetch \| auth-state-stale` (verifies each receipt, adds the holder's `firstVerifiedAt` on `trustedNow` and `elapsedSinceVerifyMs` on the elapsed clock, then calls `receiptFreshness`), `crossCheck(a, b) → ok \| equivocation-proof` | `pqHybrid.ts`, `webEnvelope.ts`, `authState.ts` (`receiptFreshness`, `decisionFields`) |
| `command.ts` (P03) | `commandCanonical(cmd)`, `payloadHash(payload)`, `OPS` (the §29.5 table as data), `verifyCommand(cmd, ctx: { head, records, serverId, now, freshness }) → "ok" \| code` | `credential.ts`, `authState.ts` (`isSensitive`, `freshness`) |

If P02 or P03 starts before P01 lands, it implements against these signatures with a local stand-in of the three
`credential.ts` functions written from §26.2 and §27.2, and deletes the stand-in when P01 lands; the vectors decide
any disagreement.

### 26.7 Head receipts: the hard freshness bound **[R2]**

**Owner decision (2026-12-05, finding 1): a hard bound via `.com`.** `.com` signs short-lived head receipts ("the
latest head of account A is version V with hash H, at time T"). Boxes and devices stop sensitive actions unless they
hold a receipt younger than 24 h for their effective head. Withholding receipts stalls sensitive work safely; it never
leaves stale authority usable. Phones and boxes cross-check the receipts they see, so `.com` equivocation is detected.

**Stated assumption.** The bound holds if `.com` does not equivocate (sign receipts for two different views of one
account) or, if it does, once the holders that saw the two views exchange receipts; an equivocation is then detected,
provable to anyone (two receipt-key signatures), alerted, and stops sensitive work everywhere it is seen. Withholding
alone (no receipts at all) is never a safety failure: it is a stall. Revocation visibility: a revocation `.com` has
accepted is reflected in every receipt `.com` signs afterwards; so a revoked credential's sensitive commands stop at
every holder within 24 h of `.com` accepting the revocation (plus `SKEW`), unless `.com` equivocates, which is
detectable as above. Routine operations (§29.5 without `F`) still run on the last effective head; that is the
documented best-effort part.

#### 26.7.1 The receipt key

- A dedicated hybrid key pair (Ed25519 + ML-DSA-65) held by the `.com` Worker as a secret (`HEAD_RECEIPT_KEY`), used
  for nothing but `flagship/head-receipt/v1` and `flagship/recovery-decision/v1`. It cannot sign a hop, a command, a
  wrap or a lease, and no verifier accepts it in any other role.
- Certified by the **cold CA key** (YubiKey, the key behind the CA endorsement lease) with
  `flagship/head-receipt-key/v1|<keyId>|<edPub hex>|<mldsaPub hex>|<notBefore>|<notAfter>`, `notAfter − notBefore ≤
  90 days`; a hybrid signature once `CA_LEASE_PQ_PIN` names the PQ half (until then, the release PQ key signs the PQ
  half, as for recovery releases, §32.5). Boxes read certificates from their checkout (like CA leases) and from
  `.com`'s `GET /api/receipt-keys`; clients bake the CA pin. Overlapping certificates allow rotation; a receipt is
  valid only under a key whose certificate covers the receipt's `issuedAt`.
- The receipt key does not make `.com` an authority over the state: it cannot add, revoke or replace anything (hops
  still need the credentials, §28.3). Its only power is to say what the head is, and lying is detectable.

#### 26.7.2 Receipts, decisions and cross-checks

```
flagship/head-receipt/v1|<accountId>|<version>|<stateHash>|<pending>|<issuedAt>
  pending = "none" | "<proposalHash hex>:<cancelBy>"     (a delayed transition waiting, §32.3)
wire: { "v": 1, "accountId", "version", "stateHash", "pending", "issuedAt",
        "sig": { "role": "head-receipt", "key": receipt keyId, "ed", "mldsa" } }
```

- `.com` returns a fresh receipt with every head read (`GET …/auth-state/head`, the chain read, each accepted hop, the
  daemon-status reply and the doorbell) and on `GET …/head-receipt` (cheap: one signature per account per minute at
  most; receipts are cached and reissued at most once a minute).
- `version`/`stateHash` name `.com`'s **effective** head (§28.10); a delayed transition still waiting is named only in
  `pending`.
- **Cross-check (equivocation detection).** Every holder keeps the newest receipt it has verified per account and
  passes it on: a device attaches it to every command (`"receipt"` beside the command, not signed by the device); a box
  attaches its own to its heartbeat, to the gossip hello with its siblings and to its replies to paired devices; the
  apps compare the receipts their devices hold. Two receipt-key statements for one account **conflict** when:
  (a) same `version`, different `stateHash`; or (b) `r1.issuedAt < r2.issuedAt − SKEW` and `r1.version > r2.version`
  (a later receipt shows an older head: someone was shown a rollback); or (c) two decisions for one `proposalHash`
  with different outcomes (§32.3); or (d) a receipt naming `pending = "none"` issued between a proposal's intake and
  its decision when another receipt or decision shows it pending. A holder that sees a conflict keeps both as an
  **equivocation proof**, alerts every admin (push, Activity, the server page), sends the proof to `.com`'s public
  transparency inbox, and refuses every sensitive action for that account (`equivocation`) until an admin
  acknowledges it on a device that re-verified the chain from genesis.

#### 26.7.3 The freshness rule

`freshness(effectiveHead, receipts, clock)` → `fresh | needs-fetch | auth-state-stale`:

1. A receipt is **valid** when it verifies under a certified receipt key (`receipt-bad` otherwise), names this
   account, `issuedAt ≤ now + SKEW`, and its **age** is at most `RECEIPT_MAX_AGE = 86400000` (24 h). Age is measured
   on the holder's elapsed clock from the moment the holder first verified it, plus `max(0, firstVerifiedAt −
   issuedAt)` on `trustedNow` (§26.7.4).
2. A valid receipt naming a version above the effective head: `needs-fetch` (fetch, verify, re-evaluate).
3. `fresh` if a valid receipt names exactly the effective head's `(version, stateHash)`.
4. Otherwise `auth-state-stale`. **A credential's own signature never makes a state fresh**: R1's rule 3 (an
   admin-signed command is its own checkpoint) is deleted.

`.com` never runs this rule on itself: a `com` command is checked against `.com`'s own current head (§29.3 step 4).

#### 26.7.4 Clocks, reboot and unavailable time

- **Elapsed clock.** A box measures elapsed time with the TPM 2.0 `clock` (TPM2_ReadClock; advances only while powered,
  never goes back, `safe` flag checked) where a TPM is present, else `CLOCK_BOOTTIME` within one boot plus a persisted
  accumulator (`<dataDir>/elapsed.json`, written through `durableFile` every 60 s). Phones use the platform's
  monotonic boot clock within a process lifetime. Browsers use `performance.now()` within one page.
- **Reboot (conservative).** A receipt verified before the holder's last restart does not count after it: a box
  needs a receipt verified since this boot for any `F` action (it fetches one at start; offline boxes keep serving
  routine work). Phones and browsers fetch a new receipt when the app process starts.
- **No trustworthy time.** If the box's `trustedNow` cannot be established (no CA time since boot, the RTC below the
  floor), every `F` action is refused (`auth-state-stale`) and the server page says the box's clock is uncertain;
  routine work continues. Time uncertainty is shown, never hidden.
- **Moving time forward** (by a lying CA time or RTC) cannot shorten a hold: holds that protect authority (§32.3) need
  the elapsed clock as well as `trustedNow`.

#### 26.7.5 Device-side rule

A device or the recovery surface performs these only with a fresh receipt for its effective head: approving an
enrolment (§34.4), delivering a secret to a credential (UMK, sub-roots, wallet key, §34.5), signing a restore reply
(§30.6), signing any hop, and starting a rotation (§33.2). Answering a routine unlock (§30.5) does not need one (an
offline-from-`.com` box must still start), but uses the effective head.

#### 26.7.6 As built (P46)

- **Library** `packages/protocol/src/headReceipt.ts`; ports `flagship_crypto::head_receipt` (Rust), `internal/headreceipt`
  (Go, `cert` and `receipt` only), `FlagshipCore/HeadReceipt.swift`, `core/pq/HeadReceipt.kt`, webapp
  `lib/headReceipt.js`; vectors `test-vectors/head-receipt` (74 cases; statuses `fresh`, `needs-fetch`).
- **Certificate wire** `{v:1, keyId, edPub, mldsaPub, notBefore, notAfter, ca:{edPub, mldsaPub, ed, mldsa}}`: the CA's
  hybrid public key travels with it and its `keyId(0x0002, ed ‖ mldsa)` must be in the pin. Production pin =
  `CA_LEASE_PQ_PIN.keyIds` (the ca-track key: YubiKey slot 9c ‖ the release ML-DSA seed). A certificate still counts
  until `notAfter + 24 h` so receipts it covered stay verifiable; each receipt and decision must fall inside
  `[notBefore, notAfter]`. `release/head-receipt-keys.json` holds the committed certificates (boxes read it from
  their checkout); `scripts/head-receipt-key.mjs` (`make`, `statement`, `certify`) is the owner's ceremony tool.
- **Freshness** `freshness(head, held[], {trustedNow, elapsedMs, keys})`, each held receipt carrying
  `firstVerifiedAt` (trustedNow) and `firstVerifiedElapsedMs`; `trustedNow = null` ⇒ `auth-state-stale`.
- **Cross-check, pairwise.** `crossCheck(a, b, keys)` returns a proof `{v:1, accountId, reason, a, b}` (statements in
  canonical-JSON order), `reason ∈ same-version | rollback | decisions | hidden-pending`. Rule (d) as built, since a
  pair of statements carries no intake time: every decision moves the head (cancel → retire hop, effect → S'), so
  (d1) two receipts at the same `(version, stateHash)` where a named proposal later vanishes or changes, more than
  SKEW apart, and (d2) a receipt still naming a proposal more than SKEW after its decision. Proof id =
  SHA-256("flagship/equivocation-proof/v1|" ‖ canonicalJson(proof)).
- `pending`'s `cancelBy` is at most 15 digits (a JavaScript safe integer in every port).
- **`.com`** (`headReceiptService.ts`): secret `HEAD_RECEIPT_KEY` (128 hex); a receipt rides on `GET …/auth-state/head`,
  the chain read, every accepted POST and the cancel reply, and on `GET /api/accounts/:id/head-receipt` (503
  `receipt-unavailable` without the key); cached per account, reissued after 60 s or when head or pending changes.
  The effect entry's decision and the cancel's `cancelled` decision (cancelDigest over the cancel as kept, rp3
  stripped; stored in `recovery_pending.decision_json`) are signed. `GET /api/receipt-keys`; the public inbox
  `POST /api/transparency/equivocation` (rate budget `equivocation-post`) and `GET …?account=<id>`; D1 **0189**.
- **Left to P04R/P05R:** receipts on the daemon-status reply and the doorbell, the box's elapsed clock and receipt
  store, devices attaching their newest receipt to commands, holders comparing and alerting, `equivocation` refusals.
- **[P05R, as built (2026-12-05)] The box.** `server-daemon/src/authState/`:
  - **Receipt keys** (`receiptKeys.ts`): the checkout's `release/head-receipt-keys.json` plus `.com`'s
    `GET /api/receipt-keys`, each certificate kept only under `CA_LEASE_PQ_PIN` (so `.com` cannot add a key); refreshed
    every 6 h and before each sync, re-verified against the trusted clock every minute.
  - **Elapsed clock** (`elapsedClock.ts`, `<dataDir>/elapsed.json` `{v:1, bootId, accumulatedMs, uptimeMs,
    tpmAnchor?}`): same boot continues exactly, a new boot continues from the last write (power-off time does not
    count), persisted every 60 s, monotone in memory. With a TPM (`tpm2_readclock`) an accumulator moved forward on disk
    is clamped to the TPM clock's progress + 120 s; an unsafe or reset TPM reading re-anchors.
  - **Receipt store** (holder): every receipt from the doorbell (`doorbell.receipt` on the heartbeat reply), the head
    read, the chain read and a sibling box's gossip frame (`headReceipt`) is verified, checked for the account, dated
    by `firstVerifiedAt` (signed `trustedNow` only, `signedTrustedNow()`) and `firstVerifiedElapsedMs`; the newest 16
    are kept in memory, so receipts from before a reboot do not count toward freshness (§26.7.4). A receipt dated after
    `trustedNow` + SKEW is refused.
  - **Cross-check**: each new receipt and decision against every held one (`crossCheck`); a proof is kept in
    `<dataDir>/equivocation-proofs.json` (unreadable ⇒ fail closed), posted to `POST /api/transparency/equivocation`,
    raised as Activity `auth-state.equivocation`, and turns `freshness()` into `equivocation` until cleared. The box
    also relays its newest receipt on the heartbeat (`headReceipt`) and on gossip.
  - **Command gate**: `holder.commandGateHooks()` gives P03R's gate `{state, refresh, acceptReceipt}`; a device's
    attached receipt goes through `offerReceipt`.
  - **[P25] Acknowledgement**: `server.equivocation-ack` (§29.5: `admin`, sensitive, column `-`, because a held proof
    refuses every `F` op) names one held proof (`proofId`) and the head the admin's device re-verified from genesis
    (`headVersion`, `headHash`). The gate hands it to the holder (`acknowledgeEquivocation`), never to the caller's
    executor; the holder clears the proof only while its own head is that head, writes the file before memory and
    raises Activity `auth-state.equivocation-ack`. The all-zero `proofId` clears the marker an unreadable proof file
    left. `.com` holds no equivocation state of its own, so there is no `com` twin.
  - **[P25] `.com` reads the heartbeat's `headReceipt`** (`consumeBoxHeadReceipt`): verified under the certified
    receipt keys and for the box's own account, it is cross-checked against the receipt `.com` would issue now; a
    conflict is kept in the transparency inbox as a proof (and logged), a receipt for a version `.com` holds with
    another stateHash is logged. Relaying the box's receipt on `/pods` stays open.

### 26.8 Parsing rules and caps **[R2]**

- **Duplicate JSON members** are refused (`bad-encoding`) before a language-native parser can collapse them: every port
  parses wire JSON with a duplicate-detecting reader (or pre-scans object keys) for every structure in §26-§35.
- **Caps** (`bad-encoding` above them): credentials per state 128; people per state 64 **[P02R]**; servers per state 64; permissions per entry 64;
  records per hop 16; signatures per hop 3; a hop's canonical body 256 KiB; a chain response is streamed hop by hop and
  a verifier keeps only the previous body and the record store; an `enrol-result` carries at most 256 hops, and a
  longer chain is fetched by the new device over the authenticated chain route (§34.4 step 5) and verified to the same
  head; QR pipe frames 512 KiB.
- **Record delivery (deterministic).** A hop's `records` are exactly the records whose `recordHash` appears in its body
  and in no credential entry of `S_prev` (for genesis: every record), sorted by `credId`. A verifier with a record
  already cached still requires it in the hop; the rule depends only on the chain, never on the reader (R1's "not yet
  in the verifier's store" is deleted).

## 27. Credentials

### 27.1 The credential record

```
record = {
  "v": 1,
  "kind": "phone" | "watch" | "browser" | "key-surface" | "share",
  "edPub":        hex 32 B,
  "mldsaPub":     hex 1952 B,
  "kemUnlockPub": hex 1216 B,
  "kemBackupPub": hex 1216 B            (optional: absent for "watch"; required for every other kind),
  "custody":      "hardware" | "hardware-wrapped" | "software",
  ~~"uv"~~                               [R2] deleted (owner decision, finding 8: nothing rests on user verification)
  ~~"checkpointKey"~~                    [R2] deleted (no checkpoints, §28.7)
  "createdAt":    ms
}
credId     = §26.2 over (edPub, mldsaPub)
recordHash = SHA-256(lp8("flagship/credential-record/v1") ‖ canonicalJson(record))
```

- `edPub` is a fresh random Ed25519 key generated on the device; it is never derived from the UMK or any account
  secret. `mldsaPub` is a fresh ML-DSA-65 key (§27.3 for where it lives). The two KEM keys are fresh X-Wing keys.
  All four are independent. **[R2]** `kemUnlockPub ≠ kemBackupPub` (`bad-public-key` when equal, R-7).
- Validation (`bad-public-key`): §5.3 step 1 for the signing pair, §4.2 for each X-Wing key.
- The record is immutable. A device that rotates any key makes a new credential (new `credId`) and is enrolled
  again; the old one is revoked in the same state change.
- `studio` is not a kind: Studio holds no account authority (plan P10) and pairs over §34 without a credential.
- ~~**`uv`** (owner decision O-12)~~ **[R2] deleted** (owner decision 2026-12-05). R1 used the device's own claim of
  per-use user verification to decide who may cancel a recovery; the reviewer showed it cannot be verified and that
  hardware can gate an unwrap while software keeps the seed (finding 8). Recovery cancels are now proved by the
  recovery factors (§32.6), so nothing reads a `uv` claim and the field is gone. Nothing in the spec, the packet or the
  apps promises a live biometric at each signature. **`custody`** stays: a disclosed enrolment attribute from the
  runtime probe, shown on the approval screen and in Trusted devices, usable by the owner's own `policy.minCustody`;
  no remote guarantee rests on it.
- ~~**`checkpointKey`** (owner decision O-13)~~ **[R2] deleted.** The checkpoint key existed only to sign checkpoints;
  with freshness from `.com` receipts (§26.7) a device signature on a head is not evidence of freshness, and a copied
  no-prompt key could extend a stale signer's authority (R-13). O-13 is superseded.

### 27.2 Signing and verification

A credential signs with suite `flagship/hybrid-sig/ed25519-mldsa65/v1` (§5) with `pk = edPub ‖ mldsaPub`, the
statement's own tag as `purpose`, and the statement bytes as `payload`. Each half may be produced by a separate
platform handle (Secure Enclave ML-DSA, Keystore, software) as long as both sign the same `M'` (§5.2).

Wire (inside every signed object):

```
"sig": { "cred": credId hex, "ed": hex 64 B, "mldsa": hex 3309 B }
```

For a signer that is not a credential (the UMK proof key, the recovery authority, an STK), `"cred"` is replaced by
`"role"` (§28.2) and the keys come from the state.

Verification, in order:

1. `sig` absent, or `ed` or `mldsa` absent or empty: `signature-missing`. **[R2]** A half that is not lowercase hex, or
   a `cred` that is not 64 lowercase hex: `bad-encoding`.
2. `cred` not a credential of the state used for the check (§28, §29): `signer-unknown`.
3. Wrong hex length of either half (lowercase hex): `bad-signature`.
4. Build `M'` from that credential's `edPub ‖ mldsaPub`; verify the Ed25519 half (strict profile, §5.3) and the
   ML-DSA-65 half (context string as §5.2).
5. Both verify: accept. Exactly one verifies: `mixed-credential`. Neither: `bad-signature`.

Because `M'` binds both public keys of one credential, a half produced by another credential never verifies here:
a signature pair from two devices is refused by construction, and step 5 names it.

### 27.3 Custody labels and the runtime probe

The label is set by a **runtime probe on the device at generation time**, never from the OS version, and is
carried in the record (and copied into the state's credential entry).

| Probe result | Label |
|---|---|
| Both halves non-exportable inside one hardware module (no platform offers this today: there is no Secure Enclave Ed25519 and no Keystore ML-DSA) | `hardware` |
| iOS 26+: `SecureEnclave.MLDSA65` key creation succeeds, Ed25519 seed wrapped by an SE key (the weaker half sets the label); iOS without it: both seeds wrapped by an SE key; Android: seeds wrapped by a hardware-backed Keystore key (`KeyInfo.securityLevel` TEE or StrongBox) | `hardware-wrapped` |
| Android whose Keystore reports software security level; every browser credential (with or without a passkey PRF wrap); the key-surface credential | `software` |
| watchOS: as iOS; Wear OS: as Android | per its probe |

The Ed25519 half follows the same probe where the platform has hardware Ed25519; otherwise it is wrapped like the
ML-DSA seed. The label describes the **weaker** of the two halves (owner answer, 2026-12-04), so iOS 26's SE ML-DSA
is `hardware-wrapped` until a platform keeps both halves in hardware.

The state may carry `policy.minCustody: { "<permission>": "<label>" }` (§28.1); order `software < hardware-wrapped <
hardware`. An enrolment that grants a permission to a credential below its minimum is refused
(`custody-below-policy`). The default state sets no minimum.

### 27.4 Proof of possession and KEM confirmation

At enrolment (§34.4, and the recovery surface's §32.5) the approver checks that the new device holds every private
key in the record.

1. The approver sends a fresh 32-byte `challenge` and, for each KEM key in the record, an X-Wing encapsulation:
   `(ssU, ctU) = X-Wing.Encapsulate(kemUnlockPub)` and, when present, `(ssB, ctB) = X-Wing.Encapsulate(kemBackupPub)`.
2. The new device returns:
   - `pop`: a credential signature (§27.2) with purpose `flagship/enrol-pop/v1` over
     `flagship/enrol-pop/v1|<accountId>|<credId>|<recordHash>|<challenge hex>|<transcript hex | "none">`,
     where `transcript` is the QR pipe transcript hash `T` (§34.3) or `none` on the recovery surface's postMessage
     path;
   - ~~`popCheckpoint`~~ **[R2]** deleted with the checkpoint key;
   - **[R2]** `kemConfirm` = `HMAC-SHA256(confKey, ASCII("flagship/enrol-kem-confirm/v1|") ‖ recordHash(32 raw) ‖
     SHA-256(ctU) ‖ SHA-256(ctB) (omitted when absent))`, with `confKey = HKDF-SHA256(IKM = ssU ‖ ssB (ssB omitted when
     absent), salt = ASCII("flagship/enrol-kem-confirm/v1"), info = accountId(16) ‖ credId(32) ‖ challenge(32), 32)`.
     The ciphertext digests and their order (unlock, then backup) bind the roles, so a proof stays meaningful if it
     leaves the live channel (the recovery surface's `transcript = none` path, R-7).
3. The approver refuses `pop-bad-signature` (a signature over another challenge, transcript or record lands here)
   or `kem-confirm-failed` (constant-time compare).
4. **[R2] Single use (R-7).** A challenge is fresh per enrolment, used once, and the approver keeps it only for the
   session (QR: until the session ends; recovery surface: 10 min); a second proof for the same challenge is refused
   (`replayed`). What this proves: the enrolling party could run both decapsulations and both signing halves when
   challenged. It does not prove where the keys live, that they cannot be exported, or that nobody else holds them
   (the reviewer's R-7 qualification); the watch case with one KEM key is kept.

## 28. Authorization state (`flagship/auth-state/v1`)

### 28.1 Body

```
body = {
  "v": 1,
  "accountId":  hex 16 B,
  "version":    integer ≥ 1,
  "prevHash":   hex 32 B   (genesis: 64 zeros),
  "transition": "genesis" | "change" | "recovery-replace" | "umk-rotate"
              | "recovery-retire",                                         [R2] one new transition, §28.3
  "issuedAt":   ms,
  "umkEpoch":   integer ≥ 1 (genesis: 1),
  "umkProofKey":            { "id": signerKeyId, "edPub": hex 32 B, "mldsaPub": hex 1952 B },
  "accountBackupRecipient": { "keyId": kemKeyId, "xwingPub": hex 1216 B },
  ~~"recoveryAuthority"~~             [R2] moved into each person's factor set (people[].recovery)
  "people": [ {                                    [R2] sorted by id; owner refinement 2026-12-05: recovery factors
      "id":       personId hex 16 B (random),            are per individual and carry that individual's level
      "level":    "admin" | "member",
      "label":    hex (optional): sealed name, as §28.1.1 with info "flagship/person-label/v1",
      "recovery": {                                      (optional) this person's recovery factor set, §32.1
          "id":            signerKeyId of the person's recovery authority,
          "edPub":         hex 32 B, "mldsaPub": hex 1952 B,
          "escrowKemPub":  hex 1216 B (X-Wing; the UMK is sealed to it, §32.1), "escrowKemKeyId": kemKeyId,
          "escrowDigest":  hex 32 B (SHA-256 of this person's active record blob)
      }
  } ],
  "recoveryDelaySec":       259200,
  "servers": [ {                                   sorted by serverId
      "serverId":    hex 32 B,
      "domain":      "<server>.<user>.flagship.services" (lowercase DNS name),
      "stkEd":       hex 32 B, "stkMldsa": hex 1952 B,
      "bootKeyId":   keyId(0x0002, boot Ed ‖ boot ML-DSA) hex 32 B,
      "boxKemId":    kemKeyId of the box receive key (§23),
      "custody":     "tpm" | "software",
      "unlockMode":  "approve" | "lease"
  } ],
  "slots": [ … ]                                   (optional) reserved server slots, §28.12 [R2 server join]
  "credentials": [ {                               sorted by id
      "id":          credId,
      "kind":        as §27.1,
      "recordHash":  hex 32 B,
      "custody":     as §27.1 (must equal the record's),
      "permissions": [ "<permission>", … ]          sorted, unique, non-empty
      "label":       hex (optional): AES-256-GCM sealed device name, §28.1.1,
      "expiresAt":   ms (optional),
      "servers":     [ serverId, … ]                 (required for kind "share", absent otherwise; sorted, unique,
                                                      non-empty, each in this body's servers)
      "person":      personId                        [R2] (required for every kind except "share"; must be in people)
  } ],
  "policy": { "minCustody": { "<permission>": "<label>" } }     (optional; absent = no minimum)
}
```

- The UMK proof key: Ed25519 seed `umkDerive("flagship/umk-proof/ed25519/v1", 32)`, ML-DSA-65 ξ
  `umkDerive("flagship/umk-proof/mldsa65/v1", 32)`. It signs only `recovery-replace` and `umk-rotate` hops
  (§28.3) and nothing else; every verifier refuses it in any other role (`auth-state-signers`). The derivation is the
  recorded exception of §26.3 (R-2).
- ~~The recovery authority~~ **[R2] A person's recovery authority**: an Ed25519 seed and an ML-DSA-65 ξ from the OS
  RNG, made at each setup of that person's factors; the seeds exist only inside that person's escrow record (§32.1).
- **[R2] People.** A person is one individual of the account (the owner; in a business, each admin). Each credential
  except a share belongs to exactly one person; a credential holding `admin` must belong to a person of level `admin`
  (`auth-state-scope`). At least one admin person with an unexpired admin credential must remain (`no-admin-left`). In
  0.5 only admin-level people may carry a `recovery` set (a member-level set: `auth-state-scope`); a member's factors
  could never start or cancel a recovery anyway. Person ids are random and say nothing about who the person is.
- The account backup recipient: §31.1.
- `recoveryDelaySec` is exactly `259200` (72 h). Only a gym build (`FLAGSHIP_GYM=1` in the verifier's build) accepts
  another value; production verifiers refuse any other value (`bad-encoding`).
- ~~A credential past `expiresAt` (on the verifier's clock) is treated as absent for every check.~~ **[R2]** Expiry is
  judged at a defined time (§28.11): a credential past `expiresAt` at a hop's `issuedAt` is absent when that hop is
  verified (historical validation); a credential past `expiresAt` at `trustedNow` is absent for anything done now
  (commands, replies, wraps, enrolment approval).

#### 28.1.1 Labels

`label = nonce(12) ‖ AES-256-GCM(key, nonce, aad = accountId(16) ‖ credId(32), utf8(name))` **[R2: 32-byte credId]**,
`key = HKDF-SHA256(IKM = directory key (§26.3), salt = 32 zero bytes, info = "flagship/credential-label/v1", 32)`.
`.com` never sees device names. A verifier never needs the label.

### 28.2 Hash, signatures, wire

```
stateHash = SHA-256(lp8("flagship/auth-state/v1") ‖ canonicalJson(body))
```

Every signature on a hop is a §5 hybrid signature with purpose `flagship/auth-state/v1` and payload
`canonicalJson(body)`. The hash covers the body only, so the same body can never become two states.

```
hop = {
  "body":    body,
  "sigs":    [ sigObject, … ]          sorted by (role, cred)
  "records": [ record, … ]             [R2] exactly the records whose recordHash is in this body and in no entry of
                                        S_prev (§26.8), sorted by credId; a verifier keeps a record store keyed by
                                        recordHash
  "rp3":     "<string>"                (recovery-replace, recovery-retire [R2]: the factor grant, checked by .com
                                        alone, §32.2; excluded from proposalHash)
}
sigObject = { "role": "credential", "cred": credId, "ed": …, "mldsa": … }
          | { "role": "join-slot" | "server", "ed": …, "mldsa": … }     (server-join only, §28.12)
          | { "role": "recovery-authority" | "recovery-authority-new" [R2], "person": personId [R2, P02R], "ed": …, "mldsa": … }
          | { "role": "umk-proof" | "umk-proof-new", "ed": …, "mldsa": … }
```

**[R2, P02R]** A recovery-authority signature names the person whose authority signs (several admin people each have
one), and the verifier takes the key from that person's factor set: `recovery-authority` from the state the
transition's table names (§28.3), `recovery-authority-new` from this body. Signatures sort by `(role, cred or
person)`. A §32.6 cancel's `sigs` use the same objects.

### 28.3 Transitions: who signs and what may change

Common checks on every hop `S` after `S_prev` (in this order; the first failure is the code):

1. `v` and `transition` known (`unsupported-version`); encoding (`bad-encoding`); every record present, its hash
   equal to `recordHash` and its `credId` equal to `id` (`bad-encoding`); keys valid (`bad-public-key`).
2. `accountId` equal, `version = S_prev.version + 1`, `prevHash = stateHash(S_prev)`,
   `issuedAt > S_prev.issuedAt` (`auth-state-chain`).
3. `issuedAt ≤ now + SKEW` (`not-yet-valid`). **[R2] Anti-backdating on intake:** `.com` accepts a new hop of any
   transition only when `|issuedAt − .com now| ≤ SKEW` (`not-yet-valid` ahead, `expired` behind), and every later
   reader trusts `issuedAt` because a receipt (§26.7) covers the hop; a hop no receipt has ever covered is not
   effective (§28.10).
4. The signature set is exactly the transition's set below, no more, no fewer (`auth-state-signers`); each verifies
   (§27.2 codes). **[R2]** A `credential` signer must be unexpired **at `issuedAt`** (historical validation, §28.11).
5. Scope rules (`auth-state-scope`); at least one credential with `admin` unexpired at `issuedAt` (`no-admin-left`);
   `policy.minCustody` respected (`custody-below-policy`).

| Transition | Signatures (keys taken from) | May change | Must not change | Effect **[R2]** |
|---|---|---|---|---|
| `genesis` (version 1, `prevHash` zero) | one `credential` holding `admin` **in this body** + `recovery-authority` of that credential's person (this body) **only when that person carries a factor set [P48]** | — | **[P02R]** a factor set on any person but the founder's (nobody sets another person's factors) | immediate |
| `change` | exactly one `credential` holding `admin` in `S_prev` | `servers`, `credentials`, `policy`, `people` (add, relabel, change level, remove a person with all its credentials and its factor set); **[R2]** the **signer's own person's** `recovery` (set, replace or remove; setting needs `recovery-authority-new` too) | `umkEpoch`, `umkProofKey`, `accountBackupRecipient`, `recoveryDelaySec`, any **other** person's `recovery` | immediate; `.com` pushes every admin when a person's factors change |
| `recovery-replace` **[R2: a delta for one person]** | `recovery-authority` of person P (from the base state) + `umk-proof` (base) + `rp3` of P (§32.6) | only person P: adds credentials for P, removes credentials of P, replaces P's `recovery` (optional) | every other person, their credentials and factors; `umkEpoch`, `umkProofKey`, `accountBackupRecipient`, `servers`, `policy`, `recoveryDelaySec` | **delayed** 72 h, cancellable by any admin person's factors (§32.3); applied as a delta (below) |
| `change` **self-removal** **[P28 follow-up, orchestrator 2026-12-05]** | exactly one `credential` in `S_prev`, with or without `admin` | `credentials`: only the signer's own entry removed | everything else | immediate; the last admin still cannot leave (`no-admin-left`); `isSelfRemoval` in every port |
| ~~`recovery-authority-replace`~~ | **[R2] deleted** (owner refinement: an admin device sets its own person's factors at once, by `change`) | — | — | — |
| `server-join` **[R2 server join]** | `join-slot` (the slot's one-time key) + `server` (the new STK) | `servers`, `slots`, the permissions §28.12 names | everything else | immediate (§28.12) |
| `recovery-retire` **[R2]** | `recovery-authority` of an admin person Q + `umk-proof`, with Q's `rp3` | removes **one** person's `recovery`: Q's own (standalone), or the initiator's when it is part of a cancel (§32.3) | everything else | immediate; `.com` deletes that person's passkey and record in the same transaction |
| `umk-rotate` | one `credential` holding `admin` in `S_prev` + `umk-proof` (from `S_prev`) + `umk-proof-new` (from this body) | `umkEpoch` (= `S_prev.umkEpoch + 1`), `umkProofKey`, `accountBackupRecipient` (each must differ), `credentials` | `servers`, `policy`, `recoveryDelaySec`, **[R2]** `people` (factor sets keep their escrow KEM keys; only the UMK seals change, §32.1) | immediate, committed only after staging (§33.2) |

**[P48] A genesis may carry no factor set.** A phone creates an account without a recovery passkey ("backup is
offered on Home", owner 2026-11-21), so the founder's person starts like any person without factors (the state a
`change` or `recovery-retire` can already reach): one signature, the founding credential's. Factors are added later by
that person's own `change` (`recovery-authority-new`). Nothing is lost against a set: no factors means no recovery can
start. When the founder does carry a set, its `recovery-authority` signature is still required. The recovery surface's
signup still requires the set (`signupShapeOk`).

**[R2] The `recovery-replace` delta.** Its body is not a full state:

```
delta = { "v": 1, "accountId", "transition": "recovery-replace", "issuedAt", "baseVersion", "baseHash", "person",
          "add": [ credential entries, each with person = P ], "remove": [ credId of P, … ], "recovery"?: factor set }
hop   = { "body": delta, "records", "sigs": [ recovery-authority (P, base), umk-proof (base) ], "rp3" }
```

At effect (§32.3) every holder computes the new state deterministically: `S' = apply(H, delta)` where `H` is the
effective head at that moment, `S'.version = H.version + 1`, `S'.prevHash = stateHash(H)`, `S'.issuedAt = cancelBy`,
P's removed credentials gone, the added ones present, P's `recovery` replaced when given. The chain records
`{ "effect": stateHash(S'), "delta": hop, "decision": … }`; a verifier checks the delta's signatures under the base
state, that P's factor set is the same in `H` as in the base (changes touching P are refused while it is pending), and
recomputes `S'`. So a recovery in a business account restores one admin's access without touching any other admin, and
the other admins may keep working during the 72 h.

**[R2] Why an admin device may change its own person's factors at once (owner refinement, 2026-12-05).** A delay there
serves no security purpose the 72 h recovery wait does not already give: the wait that lets a real owner stop a thief
is on **starting** a recovery. Setting or replacing one's own factors from an admin device is immediate, with a notice
to every admin. Accepted consequence: a thief holding an unlocked admin device can change that individual's factors at
once, as they could already revoke that person's other devices. Factors are never changed for another person.

~~A **stateless chain verifier** (clients, the recovery surface, `.com` intake) accepts a `recovery-replace` hop that
passes these checks.~~ **[R2]** A stateless chain verifier reports a pending `recovery-replace` as **signature-valid**,
never as usable authority, and never applies it before its decision. Usable authority is the **effective head** (§28.10); the 72 h delay is
enforced by the stateful holders (each box and `.com`, §32.3) and evidenced to stateless verifiers by `.com`'s signed
decisions and receipts.

### 28.4 Permissions

| Permission | Grants | Sensitive |
|---|---|---|
| `admin` | sign `change` and `umk-rotate` hops; every command marked "admin" in §29.5 | yes |
| `order:lifecycle` | update, decommission, migrate, self-delete, server order, power, backup policy, rescue | yes |
| `order:apps` | install, uninstall, env, copy, egress and access lists, API keys, database writes, chat and GPU approvals | no |
| `order:members` | create and withdraw invites at Member | no |
| `order:debug` | debug-access grants and revocations | yes |
| `unlock:<serverId>` / `unlock:*` | answer boot unlock requests (§30) for that server / every server in the state | no |
| `lease:<serverId>` | deposit unattended-unlock leases (§30.7) | no |
| `backup-open:<serverId>` / `backup-open:*` | receive server-backup content-key wraps (§31.3) | no |
| `restore-to:<serverId>` / `restore-to:*` | order a restore onto that server (§31.4) | yes |
| `restore-unlock` | sign `restore` boot replies (§30.5) | no (it needs the UMK anyway) |
| ~~`checkpoint`~~ | **[R2] deleted** with checkpoints (§28.7) | — |
| `wallet` | receive a wrap of the voucher wallet key (O-9, §34.4) and spend from the wallet | no |
| `use:apps` **[R2]** | receive the visitor root (sign in to apps as the owner, invites' visitor keys) | no |
| `use:directory` **[R2]** | receive the directory key (device labels, profile) | no |
| `use:household` **[R2]** | receive the household key | no |
| `use:calls` **[R2]** | receive the thread-seed root (voi.ci calls and threads) | no |
| `use:vault` **[R2]** | receive the Vault sub-key | no |

- Grammar **[R2]**: `^(admin|order:(lifecycle|apps|members|debug)|restore-unlock|wallet|use:(apps|directory|household|calls|vault))$` or
  `^(unlock|backup-open|restore-to):([0-9a-f]{64}|\*)$` or `^lease:[0-9a-f]{64}$`. Anything else: `bad-encoding`.
- **[R2] The Sensitive column** above now names the permissions whose ops are `F` by default; the op table (§29.5) is
  the one source per op, including the ops in non-sensitive permissions that R2 makes `F` (install, env, database
  writes, API-key creation, …, finding 1).
- A `<serverId>` in a permission must be in `servers` of the same body (`auth-state-scope`).
- **Standing owner rule (AGENTS.md "Three ranks, and only admins change them"):** changing an app rank (demotion
  and refusal included), an app's access mode, or removing a member needs `admin`, not `order:members`. Invites
  above Member also need `admin`.
- **Kind limits** (`auth-state-scope`) **[R2]**: `browser` never holds `admin` or `restore-unlock` (the **browser
  ceiling**: every other permission, granted one by one); `watch` holds only `unlock:*`/`unlock:<id>`; `share` holds
  only `unlock:<id>` (never `*`) for an id in its own `servers`, and the co-manage classes `order:apps`,
  `order:members`, `order:lifecycle` for a "Can manage" share; `admin` is held only by kinds `phone` and `key-surface`;
  `wallet` and `use:*` are never held by `watch` or `share`.
- **Share coverage** (owned by P22, fixed here): a share's entry names the servers it covers in `servers`. Its
  commands apply only to those servers (§29.3 step 6), and owner rule "co-manage, never destroy" holds by op: a share
  credential never sends `server.decommission`, `server.migrate`, `server.self-delete`, `server.order`,
  `server.rescue` or `server.restore`, whatever its classes (§29.5 "Share credentials"); `server.power`, `server.update`,
  `share.update`, backups and the apps and members ops are allowed on covered servers.
- **Admin implies nothing else**: each permission is listed explicitly; an admin phone is enrolled with every
  permission it needs.
- **Who may cancel a recovery** ~~(owner decision O-12): `canCancelRecovery(entry, record)` = admin + hardware custody +
  `uv: per-use`.~~ **[R2] Owner decision (2026-12-05): an admin person's recovery factors, not a credential.** No
  permission and no credential cancels a recovery; admin devices keep every ordinary admin power but cannot cancel.
  Any admin-level person's full factor set may cancel any pending recovery (§32.6); a member's factors can neither
  start nor cancel one. `canCancelRecovery` is deleted from every port.
- **Sensitive operation** **[R2]** = a command whose op is marked `F` in §29.5 (it needs a fresh head receipt, §26.7).

### 28.5 Persistence on the box and rollback

- The box verifies every hop from the genesis hash its recipe pinned (recipe fields `accountId`, `genesisHash`,
  `headVersion`, `headHash`; the recipe's head must be reached by the chain, else the box refuses to register).
- It persists the newest accepted `(version, stateHash, acceptedAt)` in `<dataDir>/auth-state.json` and the same
  in `<dataDir>/auth-state.floor`, both through `durableFile` inside the encrypted root, plus the head body, its
  hop and the record store.
- Load: the higher of the two files wins; both unreadable or disagreeing at the same version: fail closed
  (no command executes, `auth-state-unknown`, Activity `server.state.corrupt`) until a chain from genesis is
  fetched and replayed to at least the floor.
- **[R2] What survives losing both files.** The two files sit on one disk and can roll back together. The authoritative
  floor that survives is: on a TPM box, the NV counter (§35.2) for the version; on every box, the newest receipt it can
  fetch (§26.7), which names the hash. A box that lost both files accepts nothing below the TPM counter and adopts the
  head only from a receipt-covered chain; a software-only box can be rolled back by whoever can write its disk to any
  receipt-covered older head **only while it has no fresh receipt**, and every `F` action needs one, so the rollback
  gives back routine authority only (documented limit, §28.8). A TPM counter alone cannot tell two hashes at one
  version apart; the receipt does.
- **[R2] Adoption only through receipts.** A box adopts hops from `.com`'s chain response covered by a receipt naming a
  version at or above them on the same chain. A hop delivered any other way (over LAN from a phone) is kept as
  "seen, unconfirmed" and applied only once a receipt covers it. So two boxes cannot hold different siblings unless
  `.com` equivocated, which the cross-check exposes (§26.7.2).
- A hop with a version ≤ the floor and a different hash: `auth-state-fork` (refused, Activity alert, push to every
  admin). A version below the floor offered as a head: `auth-state-rollback`.

### 28.6 `/boot` projection

See §30.3; keyd writes it from the accepted head.

### 28.7 ~~Checkpoints and the 24-hour rule~~ Freshness **[R2]**

R1's checkpoints (`flagship/auth-checkpoint/v1`, signed by a device's no-prompt checkpoint key) and its pure rule
`freshness(head, checkpoints, now, command?)` are **deleted**. Freshness is the `.com` head receipt and the rule of
§26.7.3. Consequences:

- `.com` stores and serves no checkpoints; `GET/POST …/checkpoint` and their `/api/recovery/accounts/<id>/checkpoint`
  alias are removed. Phones sign nothing hourly. O-7 (the 24 h checkpoint prompt for browser-only owners) is moot:
  browser-only owners need to do nothing, receipts come from `.com`.
- An admin-signed command is no longer its own checkpoint.
- Routine operations never call the rule; operations marked `F` (§29.5) require `fresh`. An offline box keeps serving,
  unlocking and running routine orders on its last effective head.
- **Done (P02R, 2026-12-05).** The interim checkpoint code P01R left (a checkpoint signed by an admin credential's own
  pair) and the R1 `canCancelRecovery` rule are deleted from `authState.ts` and every port; `.com`'s checkpoint routes
  are gone (the D1 table goes with P04R's migration). `receiptFreshness(effectiveHead, verifiedReceipts)` is the pure
  rule of §26.7.3 over receipts P46 has verified (§26.6.3); the command op `recovery.cancel` and its signer rule are
  P03R's to delete.

- **[P04R, as built (2026-12-05)]** D1 **0191** drops `auth_checkpoints`. Receipts ride every head read, every
  accepted write (`POST …/auth-state`, the cancel, signup's reply), `GET …/head-receipt` and the box's heartbeat reply
  (`doorbell.receipt`, `boxDoorbell.ts`; absent without `HEAD_RECEIPT_KEY` or on a failed read, which costs the box a
  poll, nothing else). The box's use of the doorbell receipt (verify, then `offerReceipt`) is P05R's.

- **[P05R, as built (2026-12-05)]** The holder keeps the chain as served (hops and effect entries) in
  `<dataDir>/auth-chain.json` and adopts through one walk: `effectiveHead` (decisions verified under the receipt keys;
  a decision already in the box's own chain is checked by its fields only, so an expired receipt-key certificate does
  not break it), then the cover (the recipe's pin, the genesis, held receipts and a trusted head, each naming the same
  hash on this chain), the fork and floor rules, and the stop at a hop touching a person whose recovery is pending.
  It commits `min(effective, covered)`; anything above waits as "seen, unconfirmed" (also hops pushed over the LAN,
  `offerHops`). Until the receipt-key ceremony fills `release/head-receipt-keys.json`, the recipe's pin is the only
  cover past genesis. A lost chain file is refetched from version 1 and replayed to the floor. Compare-and-set and
  siblings: a hop at a held version with another hash is `auth-state-fork`, and a late proposal's base must equal the
  box's own state at `baseVersion` (an ancestor of its head), else `auth-state-fork`.

### 28.8 What the state cannot do (documented limits)

- ~~`.com` can withhold a newer state. For sensitive operations the box learns of it within 24 h (no fresh checkpoint
  without it)~~ **[R2]** `.com` can withhold a newer state. If it withholds receipts too, `F` operations stop within
  24 h (a stall); if it keeps signing receipts for the old head while showing others the new one, that is
  equivocation, detected when the views meet (§26.7.2). For routine operations a withheld state stays invisible until
  the box sees a newer state or a receipt naming one. A version counter alone cannot reveal a withheld revocation
  (review §5).
- **[R2]** A box's disk writer can roll a software-only box back to an older receipt-covered head; that restores
  routine authority of credentials revoked since, never `F` authority (§28.5).
- Without measured boot, whoever can write the disk can replace the premount; `/boot` integrity protects only
  against parties who cannot (§30.3).

### 28.9 Re-genesis claim for 0.4 accounts (owner decision O-2)

For an account that existed before 0.5 and has an admin root pinned on `.com`:

```
flagship/regenesis-claim/v1|<username>|<accountId>|<genesisStateHash>|<issuedAt>
```

signed by the account's **old admin root** (Ed25519, and its ML-DSA companion when one is bound under
`pq-key-binding` role `admin-root`), sent with the new genesis hop to `POST /api/accounts/claim-genesis`.
`.com` accepts it once per account (`regenesis-done`), only within `issuedAt ± SKEW`, verifies the genesis hop by
§28.3, assigns the new `accountId` to the existing account row (name, rights, voucher wallet and paid-through dates
kept), and from then on refuses every pre-0.5 authority for that account. **[R2] Wallet transfer, once and
atomically (other changes, O-2):** the 0.4 wallet key derives from the old UMK, so the claim request also carries the
wallet re-sealed by the claiming device (it opens the 0.4 blob with the old UMK and seals the same plaintext under the
new UMK's wallet key, `version = stored + 1`). `.com` applies, in **one D1 transaction**: the genesis, the accountId,
the wallet compare-and-set and `regenesis-done` (which retires every old authority). Either all happen or none; a retry
of the same body completes an interrupted claim and a second claim is refused. Spending authority moves with the key:
from then on only credentials holding `wallet` in the new state receive it. Old servers, enrolments, disk copies,
recovery records and backups are not carried: the apps say before the claim that old backups will not open after
it (no legacy reader). Demo accounts and `playstore-test-0725` are recreated, not claimed (P42). An account whose
old admin root is lost has no claim; the owner makes a new account.

### 28.10 The effective head **[R2]**

Results for a hop, from weakest to strongest: **signature-valid** (it passes §28.3), **pending** (a delayed transition
inside its wait), **cancelled** (`.com` decided a qualified cancel, or a qualified admin's retire, §32.3),
**effective** (usable authority).

`effectiveHead(chain, pending, decisions, holder)`: a pending `recovery-replace` is never in the chain; it waits beside
it (§32.3) and is signature-valid only. The chain gains an **effect entry** (`{ effect, delta, decision }`, §28.3) when
`.com` decides it effective. Walk the verified chain from genesis: every ordinary hop is effective when its predecessor
is; an effect entry is effective when:

1. its `flagship/recovery-decision/v1` verifies and says `effective` (§32.3), and the recomputed `S'` matches, and
2. for a stateful holder (box), its own wait has also passed (§32.3 "Boxes"), and `.com`'s receipts name a head at or
   after it.

The effective head is the last effective entry. **No consumer uses anything after it**: entries after an effect entry
a box is still waiting on are signature-valid descendants only, refused for use with `authority-pending`; and nothing
anywhere uses a pending proposal's new credentials or factors before its effect. Every authority-consuming path
reads the effective head: command verification (§29.3), restore unlock and the server bindings a restore client uses
before releasing `P` (§30.6), enrolment approval and result acceptance (§34.4), every secret delivery (unlock wraps,
backup wraps, sub-roots, wallet, UMK), the `/boot` projection (§30.3), lease deposits (§30.9) and the recovery
surface's own pin. A box that comes back online after a delayed hop and several descendants reaches them in order: it
verifies the decision for the delayed hop, waits its own wait, then verifies each descendant hop as an ordinary hop
under the then-effective state.

### 28.11 Historical validation and publication **[R2]**

- **Deterministic historical validation.** Hop `n` is judged at its own `issuedAt`: credential expiry, the signer set
  and permissions come from `S_{n−1}` at that time. Judging every historical hop on the verifier's clock (R1) could make
  a once-valid genesis unreadable on a clean device; that is deleted. "Permission to act now" is a separate check on
  the effective head at `trustedNow`. Anti-backdating comes from `.com`'s intake rule (§28.3 step 3) plus receipts:
  a delayed intake (a hop signed earlier but published later) is refused by `.com` outside `SKEW`, so its `issuedAt` is
  never far from the time it entered the chain.
- **Escrow anchor.** A verifier that starts from an escrowed `head` (§32.1) requires the chain to contain exactly the
  escrowed `stateHash` at the escrowed version (`auth-state-fork` otherwise; below it: `auth-state-rollback`).
- **Compare-and-set publication.** `POST …/auth-state` names `prevHash`; `.com` appends only when `prevHash` is its
  current head hash, in one D1 transaction (`409 auth-state-conflict` otherwise). A client that loses re-fetches the
  head, re-applies its **intent** (add this credential, revoke that one) to the new head, re-checks it still makes
  sense (a revoked approver cannot rebase), signs a new hop and retries; it never re-sends a hop built on another
  head. Two concurrent admins therefore never produce two accepted siblings at `.com`; boxes adopt only receipt-covered
  hops (§28.5), so siblings at different boxes mean `.com` equivocated (detected, §26.7.2).

- **[P04R, as built (2026-12-05)]** `.com` (`authStateService.ts`): an offered hop at or below the head is idempotent
  when its hash matches and `409 auth-state-conflict` (body `{ code, head }`) otherwise; a `prevHash` that is not the
  head is the same 409; a version gap is `auth-state-chain`. `.com` no longer reports `auth-state-fork` or
  `-rollback` and emits no fork event. Every intake checks ±`SKEW` (`expired` behind, `not-yet-valid` ahead) before
  any signature. The append is `AuthStateStorage.commit`: one D1 batch whose first statement inserts into
  `auth_commit_guard (ok NOT NULL CHECK ok = 1)` a `CASE` over the preconditions (head version and hash, the pending
  row, staged escrow rows), so a lost race rolls back the whole batch.

### 28.12 The reserved server slot **[R2 amendment, server join, 2026-12-05; for the reviewer]**

Owner decision (RESUME §7): the admin's create-time signature reserves the server; the box fills the reservation with
its own keys; one recipe enrols at most one server. Nothing else puts a server into the history, and a box runs an owner
command only once the history it adopted names its own STK, both halves.

**State.** `body.slots` (optional, absent when empty, at most 16, sorted by `domain`, one per domain):

```
{ "domain": "<server>.<user>.flagship.services",
  "enrolKey": { "id": signerKeyId, "edPub": hex 32 B, "mldsaPub": hex 1952 B },
  "expiresAt": ms, "unlockMode": "approve" | "lease", "by": credId, "replaces": serverId? }
```

- `enrolKey` is derived from the recipe's one-time 32-byte enrolment secret (`enrollmentKeyHex`, §31.5, the same secret
  as the first-contact proof): Ed25519 seed `HKDF-SHA256(secret, salt = 32 zero bytes, info =
  "flagship/server-join-key/ed25519/v1")`, ML-DSA-65 ξ with `.../mldsa65/v1`.
- A `change` may add or alter a slot only with `by` = its signer, `expiresAt` in `(issuedAt, issuedAt + 24 h + SKEW]`
  (a recipe lives at most 24 h) and `replaces` = the `serverId` the new body holds for `domain`, absent when it holds
  none (`auth-state-scope`). Removing a slot is a `change` by any admin (revocation). A genesis carries none;
  `umk-rotate` keeps them; a recovery delta keeps them.

**Transition `server-join`.** `S = apply(H, entry)` for the one slot of `H` absent from `S` (none, or more than one:
`slot-unavailable`): `entry` takes the domain, the slot goes, the replaced server and every grant naming it go (a
credential left with no permission, or a share left with no server, goes), and on a `lease` slot the reserving admin
gains `lease:<serverId>`; `version`, `prevHash`, `issuedAt` as usual. Records: none. Checks, in order: slot unexpired at
`S.issuedAt` (`expired`); `by` still holds `admin` in `H` at that time (`permission-denied`: revoking the creating device
voids its slots); exactly the two signatures `join-slot` (the slot's `enrolKey`) and `server` (`entry.stkEd ‖
entry.stkMldsa`) (`auth-state-signers`, §27.2 codes), each hybrid with purpose `flagship/server-join/v1` over
`flagship/server-join/v1|<slot|server>|<accountId>|<stateHash(S)>`; `unlockMode` = the slot's, `held serverId` =
`replaces`, and `S` = `apply(H, entry)` exactly (`auth-state-scope`). keyd signs only the `server` form, hybrid only.

**Exactly one enrolment.** The slot is part of the state and the join removes it, so a second join of the same recipe
cannot verify on any later head (`slot-unavailable`), and two joins built on the same head are siblings, of which the
compare-and-set (§28.11) keeps one and receipts expose any other (§26.7.2). `.com` additionally requires that the box
registered the name under the account with `entry.stkEd` (registration spends the recipe's single-use auth code).

**The box.** At install the box makes its STK, ML-DSA, boot and receive keys, registers, then (before the install-time
disk key is removed) verifies the chain from the recipe's genesis and the `authPin`, which names the slot key
(`joinKeyId`), builds and posts the join, and continues only once the history read back lists its keys. Its daemon
adopts that head only under a receipt (§28.5); until then it takes no command. `bootKeyId` on a box without disk
encryption names a key nobody holds. `custody` is `software` at install.

**The creating device** (phones now; the recovery window for browser-only owners later, P34 — the slot is an ordinary
`change`) reserves in the create's one unlock, then signs the pin over the head holding the slot. Cancelling a pending
server removes it.

**What a stolen unused recipe can do:** what it can today. Whoever holds it and installs first takes the one
enrolment (their keys join the account under that name) and the owner's own install then fails for good, saying so.
The six-digit server code (docs/first-contact.md) is still how the owner tells their machine from another, and an admin
removes the entry (or cancels the order) to take it back. **What it cannot:** enrol twice, enrol after the admin revokes the slot, after it expires or after the creating
credential is removed; enrol under another name or account, or with another unlock mode; replace a server the owner did
not name; or give itself any permission.

### 28.13 What a `change` may do to the server list; the unattended-start switch **[P29c amendment, 2026-12-06; for the reviewer]**

§28.3 left the server list free in a `change`. A server enters the state only by a `server-join` (§28.12), so a
`change` must not add one or touch the keys of one (a hostile admin credential could otherwise name a machine of its
own as the account's server). **Rule (`auth-state-scope`):** in a `change`, every entry of `servers` is an entry of the
previous state with every field equal except `unlockMode`; entries may be dropped (a removed server's grants go with it,
as before). A change of `unlockMode` is allowed only as follows:

- **to `approve`** (the owner's kill switch, "Require my phone each boot"): no credential of the new state holds
  `lease:<serverId>` (a credential left with no permission is dropped, as a join does);
- **to `lease`** (an admin's signed consent to unattended starts, §30.7): no credential other than the signer's own
  gains `lease:<serverId>`.

`unlockModeEdit` (TS, webapp, recovery window; vectors `unlock-mode`, plus the `server-mode-*` cases of `auth-state`) builds
the next `servers` and `credentials`; `verifyHop` enforces the rule in TS, Rust (`check_servers_change`), the webapp and the
recovery window. **Swift and Kotlin hold the old, laxer `change` check until their next port** (they accept more; `.com`
and the box refuse it first).

**Effects after an accepted switch to `approve`.** `.com` drops every stored lease of that server (`dropLeases`); the box and
`.com` refuse a lease while the effective head says `approve` (§30.9), and the next projection carries `approve`, so a
lease that was already deposited can no longer open the disk. A lease holder that holds nothing else loses its unlock
wrap by the existing rule (§30.1: the holder set shrank, `K_boot` rotates). A credential that also holds `unlock:<id>`
keeps its wrap, as its right to approve a start is unchanged. The switch is an `F`-class change in the sense of §28.7
(a state change, signed by an admin credential, judged on `.com`'s head); it needs no command and no receipt.

## 29. Commands (`flagship/command/v1`)

### 29.1 Canonical bytes

```
flagship/command/v1|<op>|<accountId>|<serverId or *>|<signer credId>|<authVersion>|<stateHash>|<payloadHash>|<nonce>|<issuedAt>|<expiresAt>
```

- `op`: `^[a-z][a-z0-9-]{0,31}\.[a-z][a-z0-9.-]{0,47}$`; the part before the first `.` is the **family**.
- `payloadHash = SHA-256(canonicalJson(payload))` lowercase hex; `payload` is a JSON object (possibly `{}`) whose
  fields are exactly those of the op's row in §29.5 (`bad-encoding` for missing or extra fields).
- Signed with §27.2: purpose `flagship/command/v1`, payload = the UTF-8 bytes above.

Wire:

```
{ "v": 1, "op", "accountId", "serverId", "signer", "authVersion", "stateHash", "payload": { … },
  "nonce", "issuedAt", "expiresAt", "sig": { "cred": <must equal signer>, "ed", "mldsa" } }
```

### 29.2 Who verifies

The box (`packages/server-daemon/src/commandGate.ts`) for ops with target `server` or `account`, and `.com`
(`packages/control-plane/src/commandGate.ts`) for ops with target `com`. Both use the same refusal order.

### 29.3 Refusal order

1. `v` ≠ 1, or `op` not in §29.5: `unsupported-version`.
2. Encoding, payload fields, `sig.cred ≠ signer`: `bad-encoding`.
3. `accountId` not this account: `wrong-server` (box) / `bad-encoding` (`.com`).
4. `authVersion` vs the verifier's **effective** head (§28.10) **[R2]**: below it: `signer-stale-state`; above it: fetch
   and accept the newer state, else `auth-state-unknown` (and `authority-pending` when the newer state is a
   signature-valid descendant of a pending delayed hop); equal with another `stateHash`: `auth-state-fork`. At `.com`
   the effective head is `.com`'s own current head, so a `com` command is always judged on the latest state.
5. Signature: §27.2 (`signature-missing`, `signer-unknown`, `bad-signature`, `mixed-credential`).
6. Permission per §29.5, matched against the signer's entry; a `<serverId>` permission matches the exact id or `*`;
   a `share` credential: the op must be allowed to shares (§29.5 "Share credentials") and its server (the command's
   `serverId` for target `server`, the payload's `server` for `com` ops that name one) must be in the entry's
   `servers`; an `account` op, or a `com` op naming no server, is refused to a share: `permission-denied`. An op with
   ~~a signer rule (`recovery.cancel`: `canCancelRecovery`, §28.4)~~ (R2: no op has a signer rule; `recovery.cancel` is
   not a command any more, §32.6).
   **[R2]** `app.copy` also needs the signer's permission on the **source** server (`order:apps` there; for a share,
   the source in its `servers`), checked by the destination against the effective head: `permission-denied`.
   **[R2, P06R]** Every server an op's payload names besides its target (`app.copy.source`,
   `server.decommission.successor`, `server.migrate.target`, each of `server.order.order`, the `server` of
   `members.invite`, `com.lease-deposit` and `com.unlock-wraps-read`) must be in the effective head's `servers`, so no
   signer (share or not, `*` permissions included) can point an account's server at a foreign one:
   `permission-denied`. `com.rck-register` is exempt: it names the server being registered, which joins the state
   afterwards. The verifier's head view therefore carries the state's server list.
7. Target: an op with target `server` needs `serverId` equal to this box's (`wrong-server`); target `account` needs
   `*` (`bad-encoding` otherwise); target `com` needs `*`.
8. **[R2]** Ops marked `F` (§29.5, including the payload-conditional rows): `freshness(effectiveHead, receipts,
   clock)` (§26.7.3) must be `fresh`: `auth-state-stale` (or `equivocation` while an equivocation proof is held). The
   receipt rides beside the command (`"receipt"`); the box may also use one it fetched itself. Not checked at `.com`.
9. Time: `issuedAt > now + SKEW`: `not-yet-valid`; `expiresAt ≤ issuedAt` or `expiresAt − issuedAt` above the op's
   window: `bad-window`; `now > expiresAt`: `expired`.
10. Replay and operation reservation (§29.4) **[R2]**: `replayed`, `op-expired`, `op-conflict`, `in-progress`,
    `outcome-unknown`, `already-done` (status), `nonce-store-failed`.

### 29.4 Replay and execute-once **[R2: operation-level reservation, finding 6]**

R1 burned the nonce before execution and kept an `opId → outcome` map only for some ops. Two submissions of one
operation under two fresh nonces could both run (before any outcome existed, or after a crash left it unknown). R2
makes the **operation**, not the envelope, the unit of execution.

- **Every op carries `opId`** (§26.2: `u64be(intentAt) ‖ 8 random bytes`), chosen once when the user (or the app) first
  intends the operation and reused by every re-signed retry of that intent. A new intent gets a new `opId`.
- **Binding.** `opBinding = SHA-256(lp8("flagship/op-binding/v1") ‖ accountId(16) ‖ utf8(target serverId or "*") ‖
  utf8(op) ‖ payloadHash(32))`. `payloadHash` covers the whole payload (the `opId` included), so a retry must repeat the
  payload exactly.
- **One durable transaction.** The box keeps one store per family (`<dataDir>/command-ops/<family>.json`, one
  `durableFile` write under `withFileLock`, holding both the nonce table and the op table); `.com` keeps one D1 table
  keyed `(accountId, family, opId)` plus the nonce table, written in one D1 batch. Before dispatch, under the lock, the
  verifier:
  1. refuses an `opId` whose `intentAt < now − window(op)` or `intentAt > now + SKEW`: `op-expired`;
  2. nonce known with another `commandHash`: `replayed`;
  3. `opId` known with another `opBinding`: `op-conflict`;
  4. `opId` known with the same binding: `reserved`/`running` → `in-progress`; `done`/`failed` → the recorded outcome
     (`already-done`); `unknown` → `outcome-unknown` (also under a fresh nonce: an unknown outcome survives re-signing);
  5. otherwise writes **both** the nonce and `{ opId, opBinding, state: "reserved", nonce, createdAt }` in the one
     write; if that write fails: `nonce-store-failed` (nothing ran; HTTP 503; the client may resend).
- **States.** `reserved → running` (just before the side effect) `→ done | failed`, persisted at each step. At start-up a
  `reserved` entry becomes `failed` with reason `not-started` (no effect began; a retry with the same `opId` is answered
  with that outcome, and the app must start a new intent), and a `running` entry becomes `unknown`.
- **Reconciliation.** Where the effect's owner can answer "did operation X happen" (the `opId` is passed to it: app
  install and copy tag the installed revision, the update marker records it, `.com` effects run in the same D1 batch),
  the verifier reconciles `unknown` to `done` or `failed` at start-up and on the next retry. Where it cannot (for
  example `server.power`), the answer stays `outcome-unknown` until an admin acknowledges it; it never re-executes.
  **[R2, P06R]** The acknowledgement is itself a signed command: `server.op-ack` at the box (`admin`, `F`) and
  `com.op-ack` at `.com` (`admin`, judged on `.com`'s head, sensitive), with payload `{ family, ackOpId, ackBinding,
  opId }`. Its effect is the verifier's own: the named operation, if it is still `unknown` with exactly that
  `opBinding`, becomes `failed` with reason `acknowledged` (outcome `{ acknowledged: true }`); otherwise nothing changes
  (outcome `{ acknowledged: false, reason: "not-unknown" }`). It is reserved and recorded like every other operation,
  so each acknowledgement is signed, audited and executed at most once; the gate's settle method is internal.
- **Retention and age together.** Nonces are kept until `expiresAt + SKEW`. Op entries are kept until
  `intentAt + window(op) + 2·SKEW`; because rule 1 refuses an `opId` older than `window(op)`, no command can name an
  `opId` after its entry is dropped, so a fresh nonce after expiry cannot run an operation twice.
- **Claim.** Within one verifier (one box, or `.com`) and one `opId` lifetime, an operation is executed **at most
  once**. Some crashes leave **zero** executions (`not-started`, or an `unknown` that reconciles to `failed`); the app
  then asks the user before starting a new intent. Effects that span two verifiers (a cross-server `app.copy`) are
  at-most-once per verifier; the destination is the one that executes.

### 29.5 Op table (normative)

Windows: `R` = 600000 ms (10 min), `D` = 1209600000 ms (14 days, deposited orders delivered through `.com`).
Types: `sid` = serverId hex, `ref` = service ref (`^[a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?$`), `h32` = 64-hex
digest, `id16` = 32-hex id, `commit` = 40-hex git commit. **[R2]** Every op carries `opId: id16` (§29.4), listed as
`opId` below.

**[R2] Column F (freshness, finding 1, each op reviewed on its own).** `F` = the op needs a fresh head receipt for the
verifier's effective head (§26.7.3); `—` = it runs on the last effective head, with the reason given; `com` = verified
at `.com` against its own current head (always the latest state, so no receipt is needed). The rule for choosing: an
op that grants or widens access, runs or changes code, exposes or moves data, destroys, or delivers a secret is `F`; an
op that only withdraws access or is harmless to repeat on a stale state is `—`.

| Op | Target | Permission | F | Window | Payload |
|---|---|---|---|---|---|
| `server.update` | server | `order:lifecycle` | F | D | `{ release: commit, from: commit, endorsementDigest: h32, opId }` |
| `server.decommission` | server | `order:lifecycle` | F | D | `{ mode: "wipe-now" \| "after-migrate", successor?: sid, opId }` |
| `server.migrate` | server | `order:lifecycle` | F | D | `{ target: sid, opId }` |
| `server.self-delete` | account | `order:lifecycle` | F | D | `{ reason: "account-delete", opId }` |
| `server.order` | account | `order:lifecycle` | F | D | `{ order: [sid, …] (no duplicates, order significant), opId }` |
| `server.power` | server | `order:lifecycle` | F | R | `{ action: "restart" \| "power-off" \| "shut-down", opId }` (R2: two restarts are observable) |
| `server.backup-policy` | server | `order:lifecycle` | F | R | `{ policy: "phone" \| "peer" \| "cluster" \| "none", limitBytes: int, vault: bool, opId }` (P29b: `limitBytes` is the space a phone reserves, nonzero exactly for `phone`; `vault` is the off-site copy switch) |
| `server.backup-now` | server | `order:lifecycle` | — (a backup of the box's own data; credential wraps are added only under a fresh receipt, §31.3) | R | `{ opId }` |
| `server.restore` | server | `restore-to:<this sid>` | F | R | `{ archiveId: id16, archiveDigest: h32, bytes: uint, keyEnvelopeDigest: h32, into: "new-server" \| "running-server", opId }` (R2: §31.4 binding; **[P29c]** `bytes` and `into`, §31.8) |
| `server.rescue` **[P29c]** | server | `admin` | `-` (sensitive; owner decision 2026-12-05: rescue exists for when `.com` is gone, so it runs on the box's last confirmed head with no fresh receipt, only over the local network, only from an admin credential) | R | `{ helloDigest: h32, opId }` (`rescueKeyId` was defined nowhere and is gone: `helloDigest` = SHA-256 of the box's hello canonical bytes, below) |
| `server.offline-control` **[P29c]** | server | `admin` | `-` (sensitive; same reason) | R | `{ helloDigest: h32, action: "app-start" \| "app-stop" \| "app-restart" \| "server-restart" \| "server-shutdown", target: string ≤ 253, opId }` |
| `server.disk-backup-verified` **[R2]** | server | `admin` or `restore-unlock` | F | R | `{ keyslotGen: int, manifestDigest: h32, opId }` (§31.2) |
| `server.front-page` **[P30]** | server | `order:apps` | F | R | `{ label: string ≤ 63 (a service's URL label, or "" to clear), opId }` |
| `server.journal-read` **[P30]** | server | `admin` | F | R | `{ unit: string ≤ 64, lines: uint, opId }` |
| `debug.grant` | server | `order:debug` | F | R | `{ sshPublicKey: string ≤ 1024, endsAt: ms (≤ issuedAt + 7 d), opId }` |
| `debug.revoke` | server | `order:debug` | — (withdraws access) | R | `{ grantId: id16, opId }` |
| `app.install` | server | `order:apps` | F (runs code with the app's data) | R | `{ ref, manifestDigest: h32, opId }` |
| `app.uninstall` | server | `order:apps` | F (destroys the app's access state) | R | `{ ref, opId }` |
| `app.env` | server | `order:apps` | F (changes what the app runs with) | R | `{ ref, name: ^[A-Za-z_][A-Za-z0-9_]{0,127}$, change: "set" \| "unset", valueHash?: h32 (set only), opId }` |
| `app.copy` | server | `order:apps` (on the destination and the source, §29.3 step 6) | F (moves data) | R | `{ ref, source: sid, opId }` (sent to the destination) **[P30b]** the destination runs it and starts the copy; the source judges the same command on its own head (`verifyCopyAsSource`: this box is `source`, the caller is the target the command is addressed to) once, when it opens the export; its later parts show the same command and are not judged again; the fetch envelope names the command's nonce |
| `app.egress` | server | `order:apps` | F (internet access) | R | `{ ref, allow: [host], deny: [host] (sorted), opId }` |
| `app.access-list` | server | `order:apps` | F (internet access) | R | `{ ref, allow: [host], deny: [host] (sorted), listDigest?: h32, opId }` **[P30b]** `allow`/`deny` are every host the list names; with `listDigest` the whole list (first match wins, so order matters) rides as the attachment and must hash to it and name exactly those hosts; without it the list is the denies, then the allows, then the default list |
| `app.api-key-create` | server | `order:apps` | F (grants access) | R | `{ ref, keyId: id16, scope: "read" \| "write", label?: string ≤ 256, expiresAt?: ms (0 or absent: none), opId }` **[P30b]** the secret is the reply of that one run (never recorded: the gate keeps only the key id) |
| `app.api-key-revoke` | server | `order:apps` | — (withdraws access) | R | `{ ref, keyId: id16, opId }` |
| `app.db-write` | server | `order:apps` | F (changes data) | R | `{ ref, statementDigest: h32, store: string ≤ 64, opId }` **[P30b]** the statement is the attachment; a share credential never writes an app's data; the rows are the reply of that one run |
| `app.chat-approval` | server | `order:apps` | F, except `—` for `deny` and `revoke` | R | `{ ref, sender: h32, decision: "allow" \| "always" \| "deny" \| "revoke", opId }` **[P30b]** `ref` is the receiving app (the sending app for an outgoing request); `sender` is SHA-256 of the held request's id, or, for `revoke`, of `<author>/<slug>` of the claimed sender (64 zeros: every sender) |
| `app.gpu-approval` | server | `order:apps` | F, except `—` for `withdraw` | R | `{ ref, device: string ≤ 64, decision: "allow" \| "withdraw", opId }` |
| `members.invite` | com | `order:members` (rank `member`) / `admin` (higher) | com | R | `{ ref, server: sid, inviteId: id16, rank: "member" \| "manager" \| "master", bundleDigest: h32, opId }` |
| `members.invite-withdraw` | server | `admin` | F | R | `{ ref, inviteId: h32, opId }`. **[0.5, owner 2026-12-16]** box-targeted: the box prunes, keyd issues the execution receipt, the journal carries it, and the box relays the revoke to `.com` under its STK. A non-admin's own invites are withdrawn by the creator-signed route until `members.invite` is a command. |
| `members.rank` | server | `admin` | F | R | `{ ref, target: string ≤ 200 (**[P30]** `device:<pub>`, `share:<id>`, `aid:<hex>`, `invite:<id>` or `grant:<invite>/<aid>`, as the access page names them), rank: "member" \| "manager" \| "master" \| "refused", opId }` |
| `members.access-mode` | server | `admin` | F | R | `{ ref, mode: "open" \| "members", opId }` |
| `members.remove` | server | `admin` | F | R | `{ ref, target: h32, opId }` |
| `keys.swk-deliver` | server | `admin` | F | D | `{ sealedDigest: h32, epoch: int, opId }` |
| `keys.cgk-deliver` | account | `admin` | F | D | `{ sealedDigest: h32, epoch: int, opId }` |
| `share.update` | server | `order:lifecycle` (share credential, "Can manage") | F | R | `{ release: commit, from: commit, endorsementDigest: h32, opId }` |
| `server.op-ack` **[R2, P06R]** | server | `admin` | F (settles an operation's record) | R | `{ family: "app" \| "debug" \| "keys" \| "members" \| "server" \| "share", ackOpId: id16, ackBinding: h32, opId }` (§29.4 "Reconciliation") |
| `server.equivocation-ack` **[R2, P25]** | server | `admin` | `-`, but sensitive (a held proof refuses every `F` op) | R | `{ proofId: h32, headVersion: uint, headHash: h32, opId }` (§26.7.2 "Acknowledgement") |
| ~~`recovery.cancel`~~ | — | **[R2] removed:** a cancel is a factor-proved recovery action at `.com`, not a credential command (§32.6) | — | — | — |
| `com.migration-control` **[P29c]** | com | `order:lifecycle` (never a share) | com (sensitive) | R | `{ server: sid, action: "confirm-ready" \| "abort", opId }` (the migration session's two admin controls, below) |
| `com.read-token` | com | any unexpired credential | com | R | `{ scope: "account", opId }` |
| `com.server-create` | com | `admin` | com | R | `{ name: DNS label, authCodeDigest: h32, opId }` |
| `com.rck-register` | com | `admin` | com | R | `{ server: sid, rckPub: hex 32 B, opId }` |
| `com.lock-clear` | com | `admin` | com | R | `{ reason: string ≤ 64, opId }` |
| `com.voici-name` | com | `order:apps` | com | R | `{ name: string ≤ 63, change: "claim" \| "release", ref, opId }` |
| `com.recovery-totp` | com | `admin` | com | R | `{ enabled: bool, secretDigest?: h32 (on only), opId }` |
| `com.assurance-connector` | com | `admin` | com | R | `{ scope: object (P33 fixes its schema), opId }` |
| `com.lease-deposit` | com | `lease:<server>` | com | R | `{ server: sid, leaseId: id16, sealedDigest: h32, expiresAt: ms, maxUses: int (1..16), opId }` (R2: only under effective unattended consent, §30.9) |
| `com.unlock-wraps-read` | com | `unlock:<server>` or `lease:<server>` **[R2]** | com | R | `{ server: sid, opId }` (R2: shares on covered servers too, §30.2) |
| `com.account-rename` | com | `order:lifecycle` | com (sensitive: judged on `.com`'s current head) | R | `{ from: string ≤ 63, to: string ≤ 63, opId }` (the paid rename; payment rides beside the command; added by P14 for the chosen name at sign-up) |
| `com.profile-write` **[P15]** | com | `order:lifecycle` | com (sensitive) | R | `{ revision: uint, keyVersion: uint, profileDigest: h32, opId }`; the body carries `{ nonceHex, ciphertextHex }`, the account display name sealed as `encryptAccountProfile` under `directoryProfileKey(directory key)` (`subRoots.ts`), `profileDigest = SHA-256(nonce ‖ ciphertext)`; `.com` keeps the newest revision per accountId and serves it behind the read token (`GET /api/accounts/:id/profile`) |
| `com.device-label` **[P15]** | com | `use:directory` | com | R | `{ labelDigest: h32, opId }`; the body carries the signer's own sealed label (§28.1.1, `labelDigest = SHA-256(label)`); `.com` keeps one label per credential and serves the set behind the read token (`GET /api/accounts/:id/device-labels`); an entry's own `label` (written by an admin in a `change`) wins over it |
| `com.push-token` **[P15]** | com | any unexpired credential (not a share) | com | R | `{ change: register \| revoke, platform: apns \| fcm \| webpush \| unifiedpush, tokenDigest: h32, pushKey?: hex 32 B, opId }`; the body carries `providerToken` (`tokenDigest = SHA-256(utf8(providerToken))`); a register needs `pushKey` (the X25519 push key); `.com` keeps it for the signer's own credential only (device id = credId); dropping a revoked credential's tokens is P28 |
| `wallet.reissue` **[R2]** | com | `wallet` | com | R | `{ nullifierSetDigest: h32, blindedDigest: h32, opId }` (§34.5: spend-and-reissue after a wallet holder is removed) |
| `com.op-ack` **[R2, P06R]** | com | `admin` | com (sensitive) | R | `{ family: "com" \| "members" \| "wallet", ackOpId: id16, ackBinding: h32, opId }` (§29.4 "Reconciliation") |

~~\* `server.backup-now` is listed under `order:lifecycle` but is not sensitive.~~ (R2: column F above.)

**Share credentials** (§28.4 "Share coverage"): refused `server.decommission`, `server.migrate`, `server.self-delete`,
`server.order`, `server.rescue`, `server.offline-control`, `server.restore`, every `admin` op and every op needing `order:debug`, `restore-to` or
`lease`; **[R2]** a share holding `unlock:<id>` may send `com.unlock-wraps-read` for that covered server (its own wrap,
§30.2); every other op is allowed to a share holding its permission, on a covered server.

**[P29c, migrate as built (2026-12-06; for the reviewer)]** The migration start is `server.migrate {target}` addressed to the
**migrating server** (`serverId` = the old box), and `target` is a server the effective head already lists, so the flow is
now **add the new server first** (the ordinary add-a-server flow: its join, §28.12, puts its keys in the history), then
migrate to it. The product keeps its steps (start, the new server attaches and takes the data, hand off, the old server
retires); only their order at the start changed, as the owner decided on 2026-12-05 (RESUME §7, P29b (a)).
- **`.com`** judges the command on its own head (`POST /api/server/<old>/migration {command}`: signer holds
  `order:lifecycle`, `serverId` is the registered old server, `target` another running server of the account that is
  registered under the account's name), keeps it in the box command lane for the old box, and opens its session with the
  target already named (so no other box can claim the assignment). Disposition is always `wipe-after-handoff`; a
  migration never authorizes `wipe-now`.
- **The old box** runs the command through its gate (an `F` op: a fresh receipt): it pauses its apps and makes the move's
  backup (what `POST .../backups/run {purpose: "migrate"}` did, which is deleted). The resume of an aborted move stays the
  session-gated `.../backups/resume` until P30 replaces the paired session.
- **The new box** checks the same command as a **witness** (`BoxCommandGate.witness`): §29.3 steps 1-9 judged **as the
  named server** (the command's own `serverId`), run once, without reserving anything; then `target` must be itself. It
  does this once, when it attaches, and records the SHA-256 of the session's order in its marker: later polls compare the
  digest (the head moves on, so `signer-stale-state` would refuse a re-judgement). `.com` is never the trust anchor.
- **The two controls** (`confirm-ready`, `abort`) are `com.migration-control`: `.com`'s own session state, judged on its
  head and run once. `abort` is refused after take-over (the point of no return), as before. The freeze is the owner's
  `server.decommission {mode: "after-migrate"}` command (P29).
- **Left (P30/P24):** the new box's SWK for the migrating name (peer-backup shards, `keys.swk-deliver`); the data move
  through `server.restore` needs the restore envelope sealed to the new box, which only the phones can make (the webapp
  says so and stops before pausing anything).

**[P29c, rescue as built (2026-12-06; for the reviewer)]** The rescue session of docs/data-sovereignty.md is a `server.rescue`
command. `flagship/rescue-hello/v1` (signed by the box's STK, bound to the TLS leaf it is presented on, carrying a nonce
the box issued: unchanged) stays the box's half; the owner's `flagship/rescue-session/v1` order and the
`flagship/offline-control/v1` orders are gone. `helloDigest = SHA-256(rescue-hello canonical bytes)` of the hello being
answered (so a command names one connection, one certificate, one box nonce, one phone nonce, one time); the box checks
that it issued the nonce (its own MAC), that the hello is under two minutes old and unspent, that the certificate is its
current leaf, and that the digest matches, then submits the command to its gate. The gate judges it on the **last effective
head** with no receipt (`-`): `.com` may be down and no receipt can be had. The credential must hold `admin` (not a
share, not a member phone, not a browser, which never holds `admin`); a credential the box's head does not list is
`signer-unknown`. The command must be signed against the box's head version (`signer-stale-state` otherwise): a phone
whose copy of the account is older than the box's cannot rescue until it has caught up. Rescue is refused off the local
network before the gate (`refuseRescueOffLan`). Every open session is an Activity entry (`server.rescue.opened`, naming the
signing credential's id prefix) and an alert to the admin devices, so the owner sees it at reconnect; so is every
offline control, and refusals (throttled to one a ten seconds). `server.offline-control` binds to the open session by the
same `helloDigest` and is run once by the gate; `target` is the app's service id for an app action and the server's own
domain for a server action (`offline-order-refused` otherwise). **What is gone and not replaced:** the offline delivery of device revocations and admin-root rotations over `/api/rescue/revoke` and
`/api/rescue/admin-root-rotation` (a box adopts account-history hops only under a head receipt, §28.5, so a phone cannot
hand one over without `.com`). Both are listed for the reviewer in the P29c report.

**[P30, apps, members, front page and journal as built (2026-12-06; for the reviewer)]** The box registers an executor for
`app.install`, `app.uninstall`, `app.env`, `members.rank`, `members.access-mode`, `members.remove`, `server.front-page` and
`server.journal-read`; each runs only after the gate's verdict (§29.3) and its reservation (§29.4). **Deleted:** the IRK /
admin-root signed `POST /api/services` (install), `PUT` (update), `DELETE` (uninstall) and `.../env`, the screens `env/set` and
`env/unset`, `POST /api/service-access` (mode), `/allow-remove`, `.../members/rank`, `POST /api/front-page` and the signed
`POST /api/journal`; `ServicePlatform` no longer accepts the account key (`verifyHostAuthority` takes a verified command or
the box's own identity for a box-originated deploy: an AI build, a copy, a restore); the env nonce file; keyd's rank-order
notes (a demotion no longer reaches keyd, see below).
- **Attachments.** `app.install` carries the manifest (UTF-8 hex, at most 32 KB) beside the command and signs
  `manifestDigest = SHA-256(manifest text)`; `app.env set` carries the value and signs `valueHash`. The executor refuses a
  mismatch (`attachment-mismatch`) or a missing attachment (`attachment-missing`) before anything changes. An `app.install`
  for an app already installed is an update in place (the retired `PUT`). A value is never in an outcome, an error or a log.
- **One list across servers.** `members.rank`, `members.access-mode` and `members.remove` go to the server the app
  runs on (its lead). After the executor runs, the command itself is the journal entry (`{kind: "rank" | "mode" | "remove",
  command}`) handed to the app's other servers. A receiving box does not trust the sender: `AccountStateHolder.verifyRelayedBoxCommand`
  checks signer, permission and signature **against the account state the command names (`authVersion`), judged as the
  server the command is addressed to and at its own `issuedAt`** (§28.11 historical validation, the same rule as a relayed
  `com` command), without a freshness receipt (the executing box judged that) and without the replay window (a box catching
  up may be days late). Latest command wins per target (`issuedAt`), as before. An entry whose command fails that check, names
  another app, or has another op is refused.
- **Journal read.** Decided here (the spec was silent): `server.journal-read` is a command, not a read-token read, because
  the logs are content the account's holders must prove they may see on a fresh state. The lines are the reply of the single
  run: the gate records only `{unit, lines: count}`, and a repeat of the same command answers `already-read` so the owner signs a
  new one. **Front page:** `server.front-page`, `order:apps`.
- **Mode name.** The command says `members` where the box's store says `restricted`.
- **Left for the reviewer / later jobs.** `app.copy`, `app.access-list`, `app.egress`, `app.api-key-*`, `app.db-write`,
  `app.chat-approval`, `app.gpu-approval`, `members.invite`, `members.invite-withdraw`, `keys.swk-deliver`, `keys.cgk-deliver`
  still run through their old signed routes; so do share grants, restored-permissions approval and list scopes. Master rank
  evidence for keyd (`masterEvidence`) is gone with the admin-root order: a `master` rank is recorded and shown, but keyd asserts
  no more than manager for that person until keyd can verify a command (a later keyd op). The Rust `flagship-access` crate
  still verifies the old rank/mode/remove entries; its journal and entry vectors no longer hold those cases.

**[P36 step 1, rescue follow-ups as built (2026-12-06)]** *Cooling.* The 24-hour cooling of a newly enrolled admin is back,
counted on the box and from nothing a signer or `.com` says: `CredentialFirstSeen` (`rescue/firstSeen.ts`,
`<dataDir>/rescue-first-seen.json`) stamps each credential the first time the box's accepted head lists it (every head
the holder adopts, the head held at start, and a lookup at rescue time as a backstop) and forgets one the head drops (a
credential re-enrolled cools again). `executeRescue` refuses a signer first seen less than 24 h ago, or never seen, with
`admin-cooling` (403), after the gate verified the command, so the refusal is recorded like any executor refusal. A box with no
record (new, upgraded, or a damaged file set aside) counts every credential as first seen now: rescue waits one cooling
period, which fails safe; the first 24 h after an update cannot rescue. The stamp uses `trustedNow()`. *History.* A phone
whose copy of the account lags the box head met `signer-stale-state` and had no way to catch up offline.
`POST /api/rescue/history {exchange, after, sig}` (no session yet) returns up to 64 entries of the box's accepted chain
above `after`, with `headVersion` and `more`. It answers only a credential of the head (any kind, unexpired): `sig` is that
credential's hybrid signature, purpose `flagship/rescue-history/v1`, over `flagship/rescue-history/v1|<helloDigest>|<after>`,
bound to a hello the box issued, unexpired, on its current certificate, and spending nothing (the same hello then opens the
session). A stranger on the network learns nothing about the account. The phone replays the entries it lacks through its own
chain verification, signs the command against the new head, and opens the session. Android calls it before signing
`server.rescue` (`after` = the entries it holds); iOS does not yet.

**Sensitivity has one source.** The F column lives only in the op table data (`commandOps.ts`, a leaf module with no
imports from `authState.ts` or `command.ts`), including the payload-conditional rows; `authState.ts`
`isSensitive(op, payload)` and `command.ts` both read it.

A recovery cancel goes to `.com` only (§32.6): `.com` alone decides whether it was received in time and publishes its
signed decision (§32.3).

**[P03R, as built (2026-12-05)]** `commandOps.ts` holds column F as data (`fresh`, `sensitive`, `routineWhen` for the
payload rows of chat and GPU approvals and of `members.invite`); `commandFreshClass(op, payload)` decides step 8 and
`commandIsSensitive(op, payload)` (read by `authState.ts` `isSensitive`) is `F`, or a `com` row marked sensitive
(`members.invite` above Member, `com.server-create`, `com.rck-register`, `com.lock-clear`, `com.recovery-totp`,
`com.assurance-connector`, `com.account-rename`, `com.profile-write`). Step 8 is never run at `.com`; `needs-fetch` answers
`auth-state-unknown` so the holder fetches once, and the freshness hook may answer `equivocation`. `recovery.cancel`,
`canCancelRecovery` and the R1 freshness stand-in are deleted in every port. Execute-once (`commandReplay.ts`): the
store interface is `reserve` (§29.4 rules 2-5 in one write), `markRunning` (refuses, and nothing runs, when the
reservation is no longer this nonce's, e.g. after a restart or past `.com`'s lease), `finish`, `settleUnknown` (a
reconciliation, or an admin's acknowledgement: `failed` with reason `acknowledged`), `listUnknown`. A store that lost
its history refuses commands issued at or before its floor (`replayed`) and operations intended at or before it
(`outcome-unknown`). Box: `<dataDir>/command-ops/<family>.json` (table v2; an R1 v1 table is unreadable and floors);
`BoxCommandGate.submit(input, execute, { receipt })` hands a receipt beside the command to the `acceptReceipt` hook (P46)
before the verdict; `reconcile` hook, `reconcileUnknown(families)` at start-up; ~~`acknowledgeUnknown(family, opId)` (the caller
authorizes the admin; no route yet)~~ **[P06R]** an acknowledgement arrives only as a verified `server.op-ack` /
`com.op-ack` (`acknowledgeUnknownOp`, `commandReplay.ts`), whose effect the gate supplies itself. `.com`: D1 **0187** replaces 0184's table with `command_nonces` +
`command_ops`, reserved and read back in one batch; a `reserved` row past the 60 s lease reads `failed`/`not-started`,
a `running` one `unknown`. The `com.read-token` route refuses any other op before the gate, so it reserves nothing.
Signers (TS, webapp, Swift, Kotlin, recovery surface) add an `opId` (`commandOpId(intentAt)`) when the caller passes
none; a retry passes the intent's own. Rust verifies steps 1-9 and exposes `op_binding`, `op_id_intent_at`,
`op_id_expired`.

**[P29, as built (2026-12-05)]** The box builds one gate per process (`server-daemon/src/commandRoute.ts`) from the
holder's hooks; its serverId is the head's `servers` entry for the box's domain. Commands arrive by `POST /api/commands`
`{ command, receipt?, attachment? }` and from `.com`'s box command lane (D1 0197: `POST /api/accounts/:accountId/box-commands`
checks the deposit on `.com`'s head, steps 1-7 and 9; public `GET /api/box-commands/:accountId/:serverId`; rows live until
`expiresAt`, past the account's deletion). An op without an executor on the box is refused before it is reserved
(`unsupported-version`, naming it); an executor's refusal is the operation's failed outcome; effects that restart, power
off or close out run after "done" is recorded (so `server.power` and `server.update` record "the step started").
`server.update.endorsementDigest` / `share.update.endorsementDigest` = SHA-256 of the per-architecture signed release
manifest the box lists for `release` (the swapper refuses another). `server.decommission` maps `wipe-now` → wipe and power
off, `after-migrate` → the hand-off closeout; `.com` records the eviction when it keeps the command. `debug.revoke` ends
the open grant (its `grantId` is audit only). A box trusts a sibling's PQ key only as the head's `servers` entry lists it.

**[P33 custom link names]** The existing username and service URL resolves the account and binds the app to
`com.voici-name.payload.ref`. A credential with `order:apps` may claim or release a name. The command gate
reserves the operation before applying the existing limits and returns the stored response on a retry.

Org seat operations that today accept the IRK (`orgAuthority.ts`) are **not** in this table; owner decision O-10
moves org seats to per-device credentials (plan P45), which adds their ops here. P29-P33 add ops only by amending this table,
and **[R2]** every op they add states its F class and its reason.

## 30. Unlock v3

### 30.1 The disk passphrase and the boot share

- `P`: the 64-byte LUKS passphrase made at install (as built). keyd holds `P` in its state on the encrypted root
  from first boot on; it is never written to `/boot`.
- `K_boot`: 64 random bytes, generation counter `shareGen` (u64, starts at 1). Stored in `/boot` through the custody
  backend (§35): TPM-sealed under PolicyPCR where a TPM is present, else `/boot/flagship-boot-share.key` (0600).
- `S = P XOR K_boot` (bytewise, 64 bytes). A wrap or reply carries `S`, never `P` (except a `restore` reply, §30.5).
- `shareId = SHA-256(ASCII("flagship/boot-share-id/v1") ‖ u64be(shareGen) ‖ K_boot)[0..16]` (lets the premount
  detect a wrap for another generation without trying it).
- keyd rotates `K_boot` (new random value, `shareGen + 1`), re-deposits every wrap, and only then deletes the old
  `K_boot`, at every accepted state that removes or narrows an unlock-capable credential. No LUKS operation is
  needed.
- **[R2] What XOR does and does not protect (R-4, accepted).** `S` and `K_boot` are equal-length independent random
  masks, so either alone says nothing about `P`. A retained old share `S_old` together with a retained matching old
  `K_boot,old` (an old `/boot` image, a TPM object sealed before a policy change) reconstructs `P` for as long as `P`
  is a valid keyslot: classify that as **potential disk-secret exposure** and apply §33.4 (keyslot change, optional
  re-encryption). With the old mask unavailable, an interactive approval returning only a share cannot unlock the disk.
  **TPM policy change:** when the PCR policy changes (firmware or kernel update approved through the boot path), keyd
  reseals the current `K_boot` under the new policy and erases the old sealed object; the old object still opens under
  the old PCR values on a disk image taken earlier, so an image taken before a revocation plus the revoked holder's
  share is the exposure case above, and the revocation path rotates `K_boot` (it never only reseals).
- **[R2] Amendment (P17, accepted).** keyd's sandbox has no `/boot` and no TPM, so keyd returns `K_boot` (never `P`) to the daemon,
  which stores it through the custody backend. keyd records, per generation, every `credId:recordHash` that received
  `S`; a rotation is due when one of them is no longer an unlock holder (`unlock:<serverId>`, `unlock:*` or
  `lease:<serverId>` in the effective head, not expired, a share credential only for its servers). A rotation is pending until committed: keyd makes the new
  generation's wraps, the daemon stores the new `K_boot` **beside** the current one, deposits, calls
  `boot.share.commit`, rewrites the projection (which then names the new `shareGen`), and only after that projection
  is on `/boot` removes the old `K_boot`. A revocation during an open rotation restarts it with a fresh key under the
  same generation number (that key was never in a projection). The projection is rewritten at every head even when
  the deposit fails (it is what keeps a revoked credential off the unlock list).
- `/boot` custody files: software `/boot/flagship-boot-share.key` (0600) = `{"v":1,"shares":[{"gen","key"}]}`
  sorted by `gen`, `key` 128 hex characters, at most two entries (during a rotation); TPM
  `/boot/flagship-boot-share.tpm/<gen>/` (one PolicyPCR-sealed object per generation). The premount uses the share
  whose `gen` and `shareId` the projection names. A TPM box reads the install's software file until a rotation retires its
  generation (the installer seals nothing: its PCRs are not the booted ones).
- `P` reaches keyd at install with the boot ceremony's token (`disk.provision`); a box whose keyd is not running
  during the bootstrap leaves `P` hex in `/var/flagship/disk-passphrase.provision` (0600, encrypted root) for the
  daemon's first start, which deletes it once keyd holds `P`.

### 30.2 `flagship/disk-unlock-wrap/v1`

```
sealed  = hybridSeal(credential.kemUnlockPub, purpose "flagship/disk-unlock-wrap/v1",
                     sender key id = serverId (32),
                     context [accountId(16), serverId(32), u64be(shareGen), credId(32) [R2], u64be(authVersion)],
                     header issuedAt = now, plaintext = S (64))
wire    = { "v": 1, "accountId", "serverId", "credId", "shareGen", "shareId", "authVersion", "sealed": hex }
```

keyd makes one for each credential holding `unlock:<serverId>`, `unlock:*` **or [R2] `lease:<serverId>`** (a
lease-only device needs `S` to seal its lease) in its **effective** head and deposits them
(`POST /api/server/:serverId/unlock-wraps`, STK-authenticated); `.com` serves a credential its own wrap only for
`com.unlock-wraps-read` (§29.5), **[R2] including a share credential for a covered server** (the co-manager's own wrap;
no other delivery path exists).

**[R2] Deposit (P17, accepted).** `{ "body": { "v": 1, "accountId", "serverId", "shareGen", "shareId", "authVersion",
"issuedAt", "wraps": [wire, ...] sorted by credId }, "sig": hex }`, `sig` = STK hybrid signature, purpose
`flagship/unlock-wraps-deposit/v1`, over `canonicalJson(body)`. `.com` verifies it under the `stkEd ‖ stkMldsa` its
head names for `serverId`, refuses an `authVersion` other than its head's (`auth-state-unknown` above,
`auth-state-stale` below), a wrap set other than exactly the head's holders for that server (`permission-denied`), and
a deposit below the stored `(authVersion, shareGen)` (`auth-state-rollback`); a stored deposit replaces every wrap held
for that server. A credential reads its own wrap at `POST /api/accounts/:id/unlock-wrap` with a
`com.unlock-wraps-read` command. A wrap whose `authVersion` is below the box's head is stale; keyd replaces them all
at each new head. A substituted wrap can only make the unlock fail (the reply is sealed to a box-authenticated key,
§30.4).

**[R2] One generation at a time, crash-safe.** A deposit is the whole set for one `(authVersion, shareGen)`; `.com`
replaces the server's rows in one D1 transaction and never serves a mix of generations. During a rotation the box
keeps the new `K_boot` beside the current one on `/boot` (each with its `shareGen` and `shareId`); the projection names
exactly one `shareGen`/`shareId`, and the premount uses the share whose `shareId` matches the projection. Order:
make the new share and wraps, deposit, `.com` acknowledges, write the projection naming the new generation, raise the
floor, and only then erase the old share. After a crash at any step the box resumes from the persisted rotation record
and the premount still finds the share the current projection names.

### 30.3 The `/boot` projection

```
body = { "v": 1, "accountId", "serverId", "version", "stateHash", "shareGen", "shareId", "issuedAt",
         "unlockMode": "approve" | "lease",                                         [R2] from the effective head
         "unlockers": [ { "id": credId, "edPub", "mldsaPub", "perm": "unlock" | "restore-unlock" | "lease",
                          "expiresAt"?: ms [R2] } ],  sorted by (id, perm)
         "recoveryAuthorities": [ { "person", "id", "edPub", "mldsaPub" } ] }   [R2] every admin person's authority
                                                                            (may be empty), sorted by person
file /boot/flagship-unlock-authority = { "body": body, "sig": STK hybrid signature, purpose
                                         "flagship/unlock-authority/v1", payload canonicalJson(body) }
file /boot/flagship-unlock-authority.floor = decimal version
```

- `unlockers` lists every credential of the head with `unlock:<this>`/`unlock:*` (perm `unlock`),
  `restore-unlock`, or `lease:<this>` (perm `lease`); a credential with several gets several rows.
- The premount verifies the projection under the STK hybrid key it reads from `/boot/flagship-stk-hybrid.pub`
  (written at install, never changed), refuses `version` below the floor file, and on a TPM box below the NV
  counter (§35.2): `unlock-below-floor`. keyd raises the floor and the counter after writing a newer projection.
- **[R2] Written from the effective head** (§28.10); never from a pending descendant.
- **[R2] Expiry at boot.** Each row carries the credential's `expiresAt`. The premount treats a row as absent when
  `expiresAt ≤ bootNow`, where **`bootNow` = max(RTC, the time floor on `/boot`, CA-signed time fetched in the
  initramfs when reachable)**. A machine powered off while a credential expired therefore refuses it at the next boot
  without keyd rewriting anything. Assumption, stated: with no network, `bootNow` is the RTC raised to the floor, so
  someone who can set the RTC back (physical access) can use a credential that expired after the floor was written;
  that party can already replace the premount (§28.8 "no measured boot").
  **CA-signed time, as built (Q01 P18).** The initramfs posts a fresh 32-byte nonce to the boot host's
  `POST /api/time` (anonymous, through the private relay when one is set) and the boot client (Go helper
  `internal/catime`, Rust `flagship_crypto::ca_time`) checks the answer as the daemon does (`verifySignedTime`): the
  nonce, the ca-track mandate chain from the baked `MAINTAINER_PINNED_MANDATE_HASH`, the CA leases with their PQ
  companions gated at the answer's own time under the baked `CA_LEASE_PQ_PIN`, the CA key's `ca-key-pq` statement, and
  both halves of the signature under the strict profile. The chain comes from `/boot/flagship-ca-trust.json`, the
  daemon's copy of `.maintainers/` (`{v:1, mandates, endorsements, pqBindings, pqEndorsements}`); a copy someone
  edited can only remove the CA term, never move it, since every entry is checked under the baked pins. The verified
  time advances on the uptime since it arrived (CLOCK_BOOTTIME; the premount refetches it with each new request).
  Any failure (no network, a refusal, a missing or damaged copy) drops only the CA term. Shared vectors:
  `test-vectors/boot-ca-time` (TS, Go, Rust).

### 30.4 The request

Unchanged from §19.2 (`flagship/secret-request/v2`, boot hybrid key, fresh 32-byte nonce, fresh X-Wing reply key)
minus the v1 signature and the `Flagship-Boot-v1` header. `.com` verifies the hybrid signature under the stored v3
boot-key binding before storing. **[R2]** The signed request also names the projection it will check the reply
against and its own lifetime: `projVersion`, `projHash` (= the projection's `stateHash`), `shareGen`, and
`expiresAt = issuedAt + 6 h` (§30.8). The client authenticates the box under the `stkEd`/`stkMldsa` of the state's
server entry for the request's domain: the `box-stk` binding, the v3 boot-key binding (its `bootKeyId` must equal
the state's), then the request. It shows the verified server name before answering.

### 30.5 `flagship/boot-reply/v3`

```
kind     = "unlock" (secret = S) | "restore" (secret = P)
sealed   = hybridSeal(replyKemPub, purpose "flagship/boot-reply/v3", sender key id = 32 zero bytes,
                      context [accountId(16), serverId(32), utf8(kind), nonce(32), u64be(shareGen)],
                      header session nonce = nonce, issuedAt, plaintext = secret (64))
statement = flagship/boot-reply/v3|<kind>|<accountId>|<serverId>|<bootKeyId>|<nonce hex>|<replyKemKeyId>|<signer>|<authVersion>|<projHash> [R2]|<shareGen>|<sha256(sealed) hex>|<issuedAt>
signer   = credId hex, or "recovery-authority:<personId hex>" [R2] (restore only)
wire     = { "v": 3, "kind", "accountId", "serverId", "signer", "authVersion", "shareGen", "issuedAt",
             "sealed": hex, "sig": sigObject }      purpose "flagship/boot-reply/v3", payload = statement bytes
```

The signature covers the whole sealed blob (encrypt-then-sign), binding the approval to the exact ciphertext.
**[R2] (R-5, accepted)** the statement also binds the exact projected state (`authVersion`, `projHash`), the challenge
(`nonce`), the recipient (`replyKemKeyId`) and the generation; the visible signer id and its linkability across boots
are accepted metadata. Kind `unlock` (a share, `S`) and kind `restore` (the full `P`) stay distinct kinds with distinct
permissions.

**[R2] A newer client answering an older box.** The request names the box's projection `(projVersion, projHash)`; the
client's effective head may be newer. The client answers **deliberately for the box's projection** only when: the
projection's `(version, stateHash)` is on its verified chain; it was an unlock-capable credential there and still is,
unexpired, in its own effective head (a credential revoked since never answers, even though the old projection lists
it); and the server's entry (`stkEd`, `stkMldsa`, `bootKeyId`) is unchanged between the two. Otherwise it refuses and
shows "This server needs to catch up first". After the unlock the box fetches and adopts the newer chain. A client
never signs a reply naming a state it has not verified.

Premount and helpers (Go `OpenBootReplyV3`, Rust `flagship-boot`), in order:

1. `v` ≠ 3 or unknown `kind`: `unsupported-version`; encoding: `bad-encoding`.
2. `accountId`/`serverId` not this box's: `wrong-server`.
3. Projection valid and not below floor (§30.3).
4. `signer` in `unlockers` with perm `unlock` (kind `unlock`) or `restore-unlock` (kind `restore`), or **[R2]** one of
   the projection's `recoveryAuthorities` (kind `restore` only; `signer` = `"recovery-authority:<personId>"`); else
   `signer-unknown` / `permission-denied`.
5. ~~`authVersion` below the projection's `version`: `unlock-below-floor`.~~ **[R2] Exact agreement.** `authVersion`
   must equal the projection's `version` and `projHash` its `stateHash`, and (kind `unlock`) `shareGen` its
   `shareGen`: `projection-mismatch` otherwise. A later version or a same-version sibling no longer passes. The row
   used in step 4 must be unexpired at `bootNow` (§30.3).
6. Signature (§27.2 codes).
7. Kind `unlock`: `shareGen` ≠ the projection's: `share-gen-mismatch`.
8. Header session nonce ≠ the request nonce: `nonce-mismatch`; recipient key id ≠ this request's reply key:
   `reply-key-mismatch`.
9. Open: `decrypt-failed`. `unlock`: `P = S XOR K_boot`. `restore`: `P = secret`.
10. Erase and unlink the reply key **before** `luksOpen`; a second reply to the same nonce finds no key
    (`replayed`). `.com`'s `consumeResponse` stays single-use.

### 30.6 Restore unlock

Run by the recovery surface (§32.5) or an admin phone. It verifies the chain to the head (§28.3), the server in the
state, the request (§30.4), shows the verified server and asks for confirmation, opens the disk-key backup (§31.2)
with the UMK, and sends a `restore` reply signed by the key-surface admin credential (or a phone credential holding
`restore-unlock`), or by the recovery authority after total loss. It needs no 72 h wait (the wait guards authority,
§32.3; whoever holds the UMK can already read `P`).

**[R2]** Every input comes from the **effective head** (§28.10): the server entry, its STK and boot key, and the
signer's own standing. A pending `recovery-replace` and its descendants are never read here, so a descendant signed by
a proposed admin cannot change the server bindings before `P` is released (finding 2). The restore needs a fresh
receipt (§26.7.5) and the authenticated disk-backup manifest (§31.2). After total loss the recovering admin person's
recovery authority named in the effective head signs; a retired one cannot (`recovery-retired`).

**[R2] Restore UI rules (browser-only owners, owner decision).** A browser's admin signing key (the key-surface
credential, §32.5) is **device-local**: it lives only in that browser profile's IndexedDB on `recovery.<apex>`, wrapped
under the recovery passkey's PRF, and is never in the escrow or on `.com`. **Escrow never restores an admin signing
key.** On a clean browser the recovery surface offers exactly two separate actions, never merged into one "restore my
account" step: (1) **"Unlock a server's disk now"**: this section, immediate, by the recovery authority; (2) **"Get
admin control back"**: a `recovery-replace` with its 72 h notice-and-cancel (§32.3), which enrols a new key-surface
credential only when it takes effect. While (2) is pending the surface says so and offers (1).

### 30.7 Lease v4 (unattended mode, labelled)

```
sealed    = hybridSeal(leaseKemPub, purpose "flagship/auto-unlock-lease/v4", sender key id = 32 zero bytes,
                       context [accountId(16), serverId(32), leaseId(16), u64be(shareGen)],
                       header issuedAt, expiresAt, plaintext = S (64))
statement = flagship/auto-unlock-lease/v4|<accountId>|<serverId>|<leaseKemKeyId>|<leaseId>|<shareGen>|<credId>|<authVersion>|<sha256(sealed) hex>|<issuedAt>|<expiresAt>|<maxUses>
```

Signed by a credential with `lease:<serverId>` (perm `lease` in the projection), deposited with `com.lease-deposit`.
~~The premount applies §30.5 steps 1-7 and 9 (no nonce; expiry on the clock raised to the time floor: `expired`).~~
**[R2]** The statement also binds `projHash` after `authVersion`; the premount checks a lease with its own verifier
(§30.9), not with the interactive reply checks.
A `K_boot` rotation (§30.1) invalidates every lease (`share-gen-mismatch`). **Owner decision O-11:** after every
accepted state that rotates `K_boot`, each app holding `lease:<serverId>` re-deposits that server's unattended lease
automatically **[R2] only while unattended mode is effectively consented: the effective head's server entry has
`unlockMode: "lease"` (an admin's signed choice) and the depositing credential holds `lease:<serverId>` there, with a
fresh receipt (§26.7.5); otherwise it deposits nothing and the box shows "needs one approval"** (no prompt beyond what signing the lease already needs), so an unattended box does not wait for an
approval at its next reboot; the apps show the box as "needs one approval" only while no fresh lease exists. With
software custody, a copy of `/boot` plus a captured lease opens the disk; the apps label the mode so.

### 30.8 The live request: claim, expiry and cleanup **[R2]**

- **Atomic claim.** The premount writes the reply key to `/run/flagship-boot/<nonce>.key` (tmpfs, 0600). A helper that
  receives a reply first claims the request by `rename(<nonce>.key, <nonce>.claimed.<pid>)`; only the process whose
  rename succeeds may open the key; every other helper stops (`request-claimed`). The claimed file is opened, read,
  zeroized and unlinked before `luksOpen`.
- **Logical single use versus erasure.** The nonce is consumed logically by the claim (a `<nonce>.used` marker stays in
  `/run` for the boot) and at `.com` by `consumeResponse`. Physical erasure (zeroize, unlink, tmpfs) is best effort and
  is not what single use rests on.
- **Expiry.** A request lives 6 h (`expiresAt`, §30.4). At expiry the premount erases its reply key and, if still
  locked, makes a fresh request with a fresh nonce and reply key (the "fresh request every 6 h" of the boot
  hardening). `.com` refuses a reply to an expired request and deletes request rows and replies 24 h after
  `expiresAt`. An abandoned request (the box powered off) leaves nothing usable: its key was only in tmpfs.

### 30.9 The lease verifier **[R2]**

The premount opens a lease only if every check passes, in order (first failure is the code):

1. Encoding and version (`unsupported-version`, `bad-encoding`); `accountId`/`serverId` this box's (`wrong-server`).
2. Projection valid, not below floor (§30.3); `unlockMode` is `"lease"` (unattended consent): `permission-denied`.
3. Recipient: `leaseKemKeyId` is this box's lease key (`wrong-server`).
4. Issuer: a row with perm `lease` for `credId`, unexpired at `bootNow` (`signer-unknown` / `permission-denied`).
5. Exact agreement: `authVersion`, `projHash`, `shareGen` equal the projection's (`projection-mismatch`).
6. Signature (§27.2 codes).
7. Validity: `issuedAt ≤ bootNow + SKEW`, `bootNow < expiresAt` (`not-yet-valid`, `expired`); `1 ≤ maxUses ≤ 16`.
8. **Durable consume before release.** Read the lease's use count from the custody backend's monotonic store (TPM: an
   NV counter per lease slot, §35.2; software: `/boot/flagship-lease-uses/<leaseId>`, written and fsynced). If
   `count ≥ maxUses`: `lease-exhausted`. Otherwise increment it and make the increment durable, **then** open the seal
   (`decrypt-failed`) and combine `P = S XOR K_boot`. A crash after the increment wastes one use; it never gives one
   back.
9. Rollback model, stated: on a TPM box the cap holds against anyone without the TPM's owner authorization; on a
   software box whoever can write `/boot` can reset the count (the mode is labelled so, as in §30.7).

### 30.10 As built (Q01 P18)

- **Wire and codes.** `packages/protocol/src/bootUnlockV3.ts` (`SecretRequestV3Wire`, tag `flagship/secret-request/v2`; `BootReplyV3Wire`;
  `LeaseV4Wire`), vectors `test-vectors/boot-unlock-v3` (TS, Go, Rust, JS; Swift and Kotlin in P19/P20). The premount (generated, `unlockPremount.ts`),
  the Go helper and Rust `flagship-boot` run §30.5 and §30.9 and speak only these routes.
- **`.com` is a mailbox, not an authority** (D1 0192: `boot_unlock_requests`, `boot_leases_v4`). Before it stores a reply it checks the signer's permission
  on its effective head (the same `MailboxProjection` the box gets), the signature against the parked request, the sealed header nonce and recipient,
  `authVersion == request.projVersion` and `shareGen`. A lease is stored only while the effective head's server entry says `unlockMode: "lease"` (O-11),
  at most 4 live per server (the TPM slots, §35.2), and is refused (423) while the server is suspended. The box re-checks everything (§30.5, §30.9); nothing
  here is trusted by it. Rows are deleted 24 h after `expiresAt` (cron `prune-boot-unlock`) and with the account.
- **Routes on the boot host (`/api/boot/unlock/*`).** `POST request` (self-authenticating: the hybrid signature under the stored v3 boot-key binding; no
  `Flagship-Boot-v1` header; also the heartbeat of a live request), `POST reply` (self-authenticating), `PUT lease/<domain>` (self-authenticating);
  `GET reply/<domain>/<nonce>` and `GET lease/<domain>` (the box, gated, boot key allowed; the lease GET returns the newest live lease); `DELETE lease/<domain>`
  (owner, gated). `.com` lists the account's pending requests at `GET /api/users/<u>/boot-requests` (account read token). The OHTTP gateway allowlist and the
  premount use these paths.
- **Clients.** The webapp (`lib/bootUnlockV3.js`, `lib/bootUnlockV3Flow.js`): verifies a listed request under the boot key the chain's STK vouches for,
  reads its own unlock wrap (`com.unlock-wraps-read`, §30.2) with its credential's `kemUnlockSeed`, signs the reply with that credential and refuses
  without `unlock:<server>` or on a stale `shareGen`; it keeps an O-11 lease deposited while `unlockMode` is `lease` and it holds `lease:<server>`
  (again when the head or `shareGen` moves, or under a day is left). iOS and Android follow in P19/P20.
- **Not removed yet.** The v1/v2 unlock-key routes and the lease-v2 IRK routes stay until iOS and Android post v3 replies; the live-e2e approver waits for
  credential-world gym accounts.

## 31. Backups

### 31.1 Account backup recipient (review §2, exact)

```
PRK  = HKDF-Extract-SHA256(salt = 32 zero bytes, IKM = UMK)
seed = HKDF-Expand-SHA256(PRK, ASCII("flagship/disk-backup/x-wing/v1"), 32)
(sk, pk) = X-Wing.KeyGen(seed)                        draft-connolly-cfrg-xwing-kem-11, §4.1 implementations
keyId    = keyId(0x0001, pk)
```

`pk` and `keyId` sit in the state's `accountBackupRecipient`; every party that seals to it (the installer, keyd,
the box's archive code) takes it from a verified state, never from a relay response.

### 31.2 Disk-key backup (`flagship/disk-backup/v3`)

```
sealed = hybridSeal(accountBackupRecipient.pk, purpose "flagship/disk-backup/v3", sender key id = serverId,
                    context [accountId(16), serverId(32), u16be(3), recipientKeyId(32)],
                    header issuedAt, plaintext = P (64))
wire   = { "v": 3, "accountId", "serverId", "recipientKeyId", "umkEpoch", "issuedAt", "sealed": hex }
```

- What is authenticated where: the format version (purpose) and the recipient key id are in the envelope header,
  so they are in both the KDF info and the AEAD's AAD (§4.3); the account id and the server id are context fields,
  so they are in the KDF info (and therefore every AEAD key) but not in the AAD. **[R2] R-1 answered:** that binding is
  enough for context (§26.3, the opener supplies the context from the effective state); it does **not** authenticate
  the producer: anyone can seal a wrong `P` to the public recipient and pick the sender id. The manifest below adds
  producer authentication, generation and freshness.
- Made by `install-helper` at install and by keyd at every keyslot change and every `umk-rotate` (§33.2).
  ~~`.com` keeps one per server (newest `umkEpoch`).~~ **[R2]** `.com` keeps every manifest-backed copy per server
  for the current and the previous `keyslotGen` (the newest by `keyslotGen`, never by `umkEpoch`: two keyslot changes in
  one epoch are ordered by the generation). Routine unlocks never use it.

- **As built (Q01 P23, R1 base; the R2 manifest is in the note after "Reopen before recoverable").** `packages/protocol/src/accountBackupRecipient.ts` (TS), `lib/accountBackupRecipient.js`
  (webapp), `AccountBackupRecipient.swift`, `core/pq/AccountBackupRecipient.kt`, Rust
  `flagship_crypto::account_backup`; vectors `test-vectors/account-backup-v3` from the public dummy UMK (0x51 × 32),
  generator `scripts/q01-vectors/account-backup-v3.mjs`. `.com`: `POST /api/server/:host/sealed-luks-key` takes
  `{request: {serverId: host, backup, issuedAt}, signature}`, the STK signing
  `canonicalPutSealedLuksKey({serverId, sealedKey: envelope bytes, issuedAt})`; a wire that fails the shape check is
  400 with its code, an older `umkEpoch` 409; D1 `disk_backups` (migration 0190). The installer
  (`install-helper seal-disk-backup`, `server-daemon/src/installDiskBackup.ts`) mints its read token, verifies the
  chain from the recipe's genesis up to at least the recipe's head, and seals to that head's recipient with its own
  server id (the new box's STK is in no state yet). The box's keyslot change seals to the recipient of its held head
  (`diskBackupTarget`, which also requires the head to list the box).

**[R2] The disk-backup manifest (finding 4).** The box signs, with its STK hybrid key, every copy it deposits:

```
pCommit  = SHA-256(lp8("flagship/disk-backup-pcommit/v1") ‖ serverId(32) ‖ u64be(keyslotGen) ‖ P(64))
manifest = flagship/disk-backup-manifest/v1|<accountId>|<serverId>|<recipientKeyId>|<umkEpoch>|<keyslotGen>|<pCommit hex>|<sha256(sealed) hex>|<issuedAt>
wire     = { "v": 1, "accountId", "serverId", "recipientKeyId", "umkEpoch", "keyslotGen", "pCommit", "sealedDigest",
             "issuedAt", "sig": STK hybrid, purpose "flagship/disk-backup-manifest/v1" }
```

- `keyslotGen` is a per-server counter, 1 at install, +1 at every keyslot change (keyd persists it beside `P`; it never
  decreases). `pCommit` lets a UMK holder check that the opened plaintext is the passphrase the box committed to,
  without the box revealing it (`P` is 64 random bytes, so the hash reveals nothing).
- keyd checks `P` against the actual LUKS keyslot (`cryptsetup luksOpen --test-passphrase`) before it seals and signs.
- **Verifying a copy** (restore, §30.6; reopen check, below): the manifest verifies under the server's STK from the
  **effective head** (an independently anchored key: the chain from the pinned genesis, never a key the relay
  supplied); `accountId`, `serverId`, `recipientKeyId` (= the effective head's `accountBackupRecipient.keyId`) and
  `umkEpoch` match; `sha256(sealed)` equals `sealedDigest`; after opening, `pCommit` recomputed from the plaintext
  matches. Any mismatch: `decrypt-failed` (after opening) or `bad-signature`/`bad-encoding` (before).
- **Expected generation.** The verifier expects the newest `keyslotGen` it has evidence of: the box reports its current
  `keyslotGen` in its STK-signed heartbeat, `.com` includes `{serverId, keyslotGen, manifestDigest}` in the server's
  status (signed by the receipt key, cross-checked like receipts, §26.7.2), and a device remembers the newest it has
  seen. An older one is `backup-generation`.
- **When the only freshness evidence is withheld.** If `.com` serves an older manifest and withholds the newer one,
  the restore uses the newest verified copy it has; if the box's `luksOpen` then fails (the box's reply says
  `wrong-passphrase`, signed by its boot key), the apps say "This server's disk key backup is out of date" and try any
  newer copy another device or `.com` can supply. Trying an old `P` is safe: it is sealed only to the box's own boot
  reply key. A restore never declares success before the box reports the disk open.
- **Reopen before recoverable.** A server is shown as "disk recoverable" only after a UMK holder (an admin phone or the
  recovery surface, automatically at its next session) has fetched the newest copy, verified the manifest, opened it
  and matched `pCommit`, and sent `server.disk-backup-verified` (§29.5); the box records the verified `keyslotGen`.
  Until then the apps show "Disk key backup not yet checked".

**[P23, as built (R2)]**
- Library: `packages/protocol/src/diskBackupManifest.ts` (TS), `lib/diskBackupManifest.js` (webapp, verify and open),
  Rust `flagship_crypto::disk_backup_manifest`, `DiskBackupManifest.swift`, `core/pq/DiskBackupManifest.kt`; vectors
  `test-vectors/disk-backup-manifest` (generator `scripts/q01-vectors/disk-backup-manifest.mjs`, heads `g1`/`ur` of
  the auth-state fixture chain, deterministic ML-DSA). The Swift and Kotlin ports were not compiled in the cloud
  container (no toolchains there).
- keyd (TS `packages/keyd`, Rust `flagship-keyd`, the same bytes): `boot-share.json` gains `keyslotGen` right after `P`
  (1 at install). `disk.backup.sign {backup, next?}` signs the manifest at keyd's generation, or at generation + 1 when
  `next` ≠ `P` (the copy of a keyslot change, signed before the old slot is killed); it refuses a copy for another
  server (`wrong-server`) or another account than the pinned one (`wrong-account`). `disk.keyslot.stage {current,
  next}` (P18, after the new copy is stored and while both keyslots open the disk) records `nextP` right after
  `keyslotGen`; every later `unlock.wraps` wraps S = nextP ⊕ K_boot, and the daemon kills the old keyslot only once
  those wraps are stored at `.com` (so no boot finds a wrap that opens nothing). `disk.keyslot.advance {current, next}`
  then makes `P = nextP`, generation + 1, and keeps the wrapped lists (`already` when `P` is already `next`,
  `keyslot-mismatch` when `current` is not `P`, `keyslot-not-staged` when `next` was not staged). `disk.keyslot.report` signs
  `flagship/disk-keyslot/v1|<serverId>|<keyslotGen>|<issuedAt>` with the STK hybrid key; `boot.share.status` carries
  `keyslotGen`.
- Box: the re-key (`diskRekey.ts`) seals the new `P` and has keyd sign it with `next` at the `added` step (the add
  already proved the new key opens the volume), deposits `{backup, manifest}`, and advances keyd after the old slot is
  killed. The heartbeat carries keyd's keyslot report as a sibling, `diskKeyslot`.
- Install: `luksTestPassphrase` (findmnt → `cryptsetup status` → `cryptsetup open --test-passphrase --key-file -`) runs
  before anything is sealed (error code `luks`); then seal, then the manifest at generation 1. keyd checks `P` at
  install only, through the installer; a later keyslot change needs no extra test (the `luksAddKey` with the old key
  is the test).
- `.com`: D1 `disk_backups` keyed `(server_domain, keyslot_gen)` with the manifest (migration 0190, reshaped), and
  `disk_keyslots` (keyd's newest verified report). A PUT is checked against the account's effective (stored) head:
  the account is the server's (`wrong-account`), the head exists (`no-auth-state`), the copy is sealed to the head's
  recipient at the head's epoch (`backup-recipient`), and, once the head lists the server, the manifest verifies under
  that STK (`bad-signature`, `wrong-server`). At install no head lists the new server yet, so `.com` checks only that
  the manifest describes the copy; the apps verify the signature before opening. An older generation is
  `backup-generation`, an older epoch within one generation 409; the two newest generations are kept. The GET answers
  `{backup, manifest, keyslotGen, storedAt, copies, keyslotReport, status}`. The receipt-signed
  `{serverId, keyslotGen, manifestDigest}` status above is not built: `keyslotReport` is keyd's own signed report.
- Not built: `status` is always `"unchecked"`. The box has no consumer for `server.disk-backup-verified` yet (the op
  exists, P03R), so no app can mark a disk recoverable.

### 31.3 Server backups v3

- Each backup has a random 32-byte content key `CK` and a 16-byte `archiveId`. The data frames are keyed
  `dataKey = HKDF-SHA256(IKM = CK, salt = "flagship/server-backup-data/v3", info = archiveId, 32)`; the frame
  layout is the v2 one (P24 restates it).
- Wraps: `hybridSeal(recipientPub, purpose "flagship/server-backup-wrap/v3", sender key id = serverId,
  context [accountId(16), serverId(32), archiveId(16), utf8(role), recipientId], plaintext = CK)`, with
  `role = "account"` (recipient = `accountBackupRecipient`, `recipientId` = its `keyId`) or `"credential"`
  (recipient = `kemBackupPub` of each credential holding `backup-open:<serverId>`/`backup-open:*` in the box's
  head, `recipientId` = credId). **[R2]** Credential wraps are made only under the box's **effective** head with a
  **fresh receipt** (§26.7.5: a secret delivery); without one the box writes the `account` wrap and adds the
  credential wraps when a receipt arrives, so a revoked credential never receives a new backup's key from a stale
  head.
- The passcode slot (Argon2id, as built) wraps `CK`.
- The `.flagship` file's format byte is `3`; every other value: `unsupported-version`.

### 31.4 Restore permission

A restore is the `server.restore` command (§29.5) checked on the **destination**. A member device opens the content
key with its own `kemBackup` and hands it to the destination box sealed to the box receive key (§23,
purpose `flagship/server-backup-wrap/v3`, role `"restore"`, `recipientId` = destination `boxKemId`); the box opens
it only together with a valid `server.restore` command for the same `archiveId`.

**[R2] One binding for archive, destination, key envelope and command (finding 4).** The restore envelope's context
is `[accountId(16), destination serverId(32), archiveId(16), utf8("restore"), archiveDigest(32)]` and the command's
payload carries `keyEnvelopeDigest = SHA-256(envelope)`. The destination box opens the envelope only when: the command
verifies (§29.3, an `F` op), names this server, `archiveId` and `archiveDigest` match the archive it received (the
digest over the whole `.flagship` file), and `SHA-256(envelope)` equals `keyEnvelopeDigest`. A swapped archive,
envelope or destination fails before any data is decrypted.

### 31.8 Restoring onto a server that has not joined yet **[P29c amendment, 2026-12-06; for the reviewer]**

The create-time restore order (`flagship/server-restore/v1`, signed by the admin root or the IRK, riding beside the pairing
order) is gone. A command lives ten minutes and is judged on the box's head, and a box that is only being created is in
neither the history nor the command's reach, so no command can be signed for it at create time. What replaces it, using
only what the join already provides (§28.12, §31.6):

1. **Create.** The phone makes the server as for any other: the reserved slot and the recipe `authPin`. The recipe and the
   pairing order carry **no restore field**; a stolen recipe says nothing about a backup. The phone keeps its own record
   that this pending server is for a restore (it knows the archive and its data file).
2. **Join.** The box registers, joins (§28.12), and adopts the head that lists its keys. Until then it takes no command.
3. **The command.** The phone, now holding the box's `serverId` from the head, sends `server.restore` with `into:
   "new-server"` and `{ archiveId, archiveDigest = SHA-256 of the data file, bytes = its size, keyEnvelopeDigest }` (§31.4:
   the envelope sealed to the box's `boxKemId`, made after the join). The box's gate checks it as any `F` command
   (`restore-to:<this serverId>`, a fresh receipt). Its executor puts the box in the **waiting state** (`restore-wait.json`):
   one archive, its size and digest, the signing credential; refused if the box already runs apps
   (`has-apps`), if it already waits for another archive, or if it already restored this one. Home reads the heartbeat's
   `awaitingBackup`. The state replaces what the order bound; nothing about it is trusted from the recipe.
4. **The data.** The upload, the box-to-box pull and the peer fetch are unchanged: each takes exactly `bytes` bytes of the
   waiting archive, and the commit checks the SHA-256 against `archiveDigest` before anything is opened.
5. **The commit.** The key envelope arrives with the commit; the box opens it only for the authorization the command
   noted (`RestoreAuthorizations.take`: the archive, the data digest and `SHA-256(envelope)` must equal the command's, the
   envelope's sender must be the signing credential). **The authorization outlives the command's ten minutes** (24 hours;
   the upload comes after the command and a backup takes longer than ten minutes to send), is single use, and is
   **re-checked against the box's head when taken**: the signing credential must still hold `restore-to:<this server>` (a
   credential revoked or narrowed since signing authorizes nothing). A restart loses the authorization (it is memory
   only), not the wait: the phone sends the command again and the same wait continues.
6. **A restore into a running server** (`into: "running-server"`, a restore-merge, §31.4) is the same command with no wait:
   the box keeps only the authorization for the envelope; the merge plan is its own signed message (P30).

What this loses against the old order: nothing a recipe carried was authority that a command does not carry better (it was
signed under the IRK or admin root, which are gone); what it adds is one phone step after the join (the phone is present
for the whole create anyway). Browser-only owners create servers through the recovery window (P34); the same command is
signed there once the join is done.

### 31.7 Server backups v3, as built **[P24, as built (2026-12-06)]**

- **Protocol.** `packages/protocol/src/serverBackupV3.ts` and webapp `lib/serverBackupV3.js` (vectors `server-backup-v3`, 49 cases).
  Deleted: `deriveServerArchiveKey` (and the webapp's `deriveServerArchiveKeyFromSeed`), `archiveKeys.ts` and its vectors
  `server-archive-keys`, the v2 slot, file and frame code in `serverBackup.ts` (what stays: the body type, the passcode helpers and
  vectors `server-backup`, the restore order, the bundle header).
- **Box.** keyd (TS and Rust) holds the content key and does `create`, `passcodeSlot`, `import`, `restoreOpen`, `sealFrame`, `openFrame`,
  `sealBody`, `openBody`, `close`; the daemon's `serverArchive/` builds and restores v3 only. A restore takes a content-key envelope sealed to
  the destination's receive key and needs a `server.restore` command (`restore-to:<destination>`) that named its digest
  (`RestoreAuthorizations`, taken once); `restore-mismatch` otherwise. Tests (`tests/serverArchive/`): with the admin phone offline an
  enrolled member restores a granted backup; a backup it was not granted, a destination it may not restore onto and a revoked signer are refused.
- **Exposure (P27, §33.2-§33.4).** `POST .../backups/<id>/rewrap {migrationId, wrap}` swaps in a new account wrap (the new recipient's key
  id and the wrap's digest are signed with the STK as `flagship/archive-rewrap/v1`, a box purpose in keyd's policy, TS and Rust);
  `UmkMigrationDriver` lists the saved backups as pending and records each rewrap; a compromise rotation marks every older backup
  `contentKeyExposed`, and a rewrap never clears it.
- **Webapp.** Back up now sends `{archiveId, passcode}`; the saved-backups page no longer approves keys; files open through the v3 library;
  the permission editor reads "Can open this server's backups" and "Can restore onto this server" (scoped) and offers `restore-to:*`.
- **Open.** iOS (`ScheduledBackups.swift`, `ServerBackupFormat.swift`) and Android (`BackupOrders.kt`) still carry the v2 format and the
  pre-mint, which could not be compiled here; a restore from a browser needs the destination's receive key (the webapp says "use the app");
  the gym and live-e2e backup suites (`gym-archive`, `gym-backups`, `gym-restoremerge`, `groups/backups|archive|migrate`) still build v2 files.

### 31.5 Enrolment secrets outside the channel **[R2]**

The secrets of §34.4 travel only inside the authenticated QR or recovery-surface channel. If any of them is stored or
forwarded outside it (a phone keeping a sealed copy for later use, a gym fixture), the stored object must carry the
enrolment result it came from (`T` or the recovery transaction id, the head `stateHash` and the hop hash that added the
credential) and the reader re-verifies that binding before use.

**[P06R, as built]** The stored object is `{ v: 1, accountId, credId, version, stateHash, channel, approver, secrets,
delivery }` (`StoredEnrolSecrets`, returned by `acceptEnrolResult`): the result's seals with D's delivery signature
(§34.4 step 5), which binds the account, the credential, the state that added it, the channel and every seal's digest.
`openStoredEnrolSecrets` takes what the reader trusts from its own verified chain (the state at `version`: hash and
epoch, and the keys of the credential that signed the adding hop), re-verifies the signature and the digests, and only
then opens the seals; any other state, approver or seal is `enrol-mismatch`.

### 31.6 The install-time trust path **[R2]**

The installer never trusts a genesis because it verifies under its own keys (a self-signed genesis verifies under
anything). The chain of trust, end to end:

1. The owner's admin device holds the account chain it verified from its own enrolment (the genesis it created, or the
   chain it received in an authenticated `enrol-result`, §34.4) and a fresh receipt.
2. That device makes the recipe and signs it as an admin credential: `flagship/recipe/v3` carries `accountId`,
   `genesisHash`, `headVersion`, `headHash`, the head receipt and the hop chain (or its digest, fetched later).
3. The recipe reaches the installer over an authenticated channel: Studio pairing v3 (QR pipe v3, SAS compared,
   P10) or the phone's own USB burn. The installer verifies: the chain from `genesisHash` to the head, the recipe's
   admin signature under the head, and the receipt.
4. The installer pins `genesisHash` and the head; the box registers only if `.com`'s chain reaches that head; the
   first `/boot` projection and the account backup recipient come from that verified head.

**[P48, as built]** The pin travels as the recipe's `authPin` object `{ v: 1, accountId, genesisHash, headVersion,
headHash, serverDomain, serial, issuedAt, sig }`, signed by the creating phone's admin credential (purpose
`flagship/recipe-auth-pin/v1` over `canonicalJson` of every member but `sig`, so the reserved join slot can be added as a
signed member). The engine copies `accountId`, `genesisHash`, `headVersion`, `headHash` and `authPin` into the install
blob; the bootstrap writes the pin into the box's config; `seal-disk-backup` refuses an install whose `authPin` is not
this order's, signed by a credential that holds `admin` in the head the box verified from `genesisHash` (a revoked
creator's recipe fails). The trust anchor is still the channel (steps 2-4); the head receipt is not in the recipe.

**[R2 server join]** The pin also names the reserved slot's key, `joinKeyId` (§28.12), and its head already holds the
slot: `authPin = { v: 1, accountId, genesisHash, headVersion, headHash, serverDomain, serial, joinKeyId, issuedAt, sig }`.
The installer (`join-server`) refuses a pin that does not name its enrolment secret's key.

The owner's independently authenticated pin is step 1: the device's own chain plus the SAS-compared channel. Peer backups keep PBK; restoring
from peers needs the UMK (admin phone or recovery surface).

**[P23, as built]** What the installer checks today:
- The recipe's pin is `accountId`, `genesisHash` and, when present, `headVersion` and `headHash` (`recipeAuthPin`,
  `scripts/install-helper.ts`). There is no `flagship/recipe/v3` yet, so no admin signature over the recipe and no
  receipt in it: steps 2 and 3 rest on the channel alone (Studio pairing with the SAS compared, or the phone's own USB
  burn). No new recipe field was added for P23.
- `seal-disk-backup` (`installDiskBackup.ts`) mints the box's read token with its STK, fetches the chain from `.com`,
  verifies every hop from the pinned genesis in a throwaway auth-state holder, and refuses a head below the recipe's
  (`behind-recipe`). The recipient, `accountId` and `umkEpoch` come from that head. `.com` can withhold the chain (the
  install fails and the install-time key stays) but cannot choose the key.
- The new server's STK is in no state at install, so the generation-1 manifest is checked under the head's STK only
  later, by the reader (§31.2 "Verifying a copy").
- Open: the recipe's admin signature and receipt (steps 2 and 3) need the recipe format change. That is P10's (and the
  creating apps'), not P23's.

### 31.9 Recipe trust chain **[owner, 2026-12-16]**

The installer (Studio, engine) applies a recipe's settings only after it has verified one compact chain from the root
built into it (`recipeTrust.ts`). No account history travels. Phone and browser recipes use the same chain.

| Link | Signed by | What is checked |
|---|---|---|
| ca mandate log | ca-track holders (Ed25519) | forward from the pinned mandate hash |
| CA lease + PQ companion | ca-track holder, hybrid | companion key id is in `CA_LEASE_PQ_PIN`; lease window covers now. **Grandfathered classical leases do not count** |
| CA hybrid key | ca-track holder, hybrid (`flagship/ca-key-pq/v1`) | the lease authorizes this CA key |
| `flagship/recipe-account/v1` | `.com`'s CA, hybrid | account, username, account key, credential, server, serial, head; at most 24 h. Message: `<tag>|canonicalJson(body)` |
| `flagship/recipe-signer-delegation/v1` | the account key (`umkProofKey`), hybrid | this credential record may sign recipes; an admin kind only |
| recipe pin (`authPin`, §31.6) with `blobDigest` | that credential, hybrid | the install blob and its whole AuthCode; server, serial, head, account |

There is no classical fallback at any link. Recipe fields: `recipeTrust = { v: 1, mandates, lease, leasePq, account,
delegation, credential }` beside `authPin`.

The delegation is made with each recipe, valid for that day: a phone holds the account key, and the recovery surface
opens it under the same passkey confirmation that signs the pin. The surface also builds the install blob, so the pin
signs exactly what was confirmed.

**Another legitimate account.** Anyone with an account can make a recipe that verifies. The chain proves which
account, not that it is the reader's. So the installer must learn the account outside the recipe: a paired Studio
takes it from the phone over the SAS-compared channel (`expected.accountKeyId`); a recipe opened from a file shows the
username and server and needs the person to confirm, or `--account <username>` in the engine. That also covers a
compromised `.com` that attests a false account key, but only on the paired path.

**Revocation.** An offline installer cannot learn of a revocation after `.com` signed. The exposure ends with the
attestation (24 h) or the recipe's own expiry. `.com` refuses to attest a credential that no longer holds `admin`; the
box still checks the live head (§31.6) and refuses it, but only after the installer has written the disk. The
installer's clock is trusted for the windows.

**Root rotation.** A new ca-track holder by mandate succession verifies forward from the same pin. A new PQ key needs
its key id in the pin, so a new installer build: ship old and new ids together before the old key is retired. A lost
or stolen root needs a new pin and new builds; recipes from the old root keep verifying on old builds until its
leases lapse.

**Post-quantum security of the root.** The root is a YubiKey Ed25519 key, which a quantum computer would break. The
mandate log is Ed25519 only. What holds against that is the pinned ML-DSA-65 key id on the lease, CA-key statement and
every link below. That ML-DSA key is a software key, encrypted at rest to the YubiKeys (`pq-release-key.md`): its
custody is weaker than the Ed25519 root's.

**Status.** Built: the verifier, `.com`'s attestation, the producers (browser surface, Android, iOS) and the check,
required for **every** recipe, in `loadBlob.ts` (CLI, Linux Studio) and Windows Studio (the same verifier bundled for
Jint, `engine/recipe-verify.js`; about 15 s there, remembered for ten minutes), each after the person confirms the
account. A phone's account-key blob signature is checked as well. Mac Studio still requires the chain only for a
recipe without that signature. Pairing keeps a delivered recipe after every check but the confirmation, which the
step that applies it asks. No producer chains a demo account's recipe (it holds no credential), so no desktop tool
applies one. A retail box checks a claimed recipe by its own rules (`retailClaim/recipe.ts`), not the chain. A phone
writing a stick itself needs no chain. The engine takes an org `blob` only when it is the whole recipe.

## 32. Recovery authority (D4)

### 32.1 Recovery records v4: one per admin person **[R2: per individual]**

**Owner decision (2026-12-05, refined the same day).** The recovery factors are the authority ("we believe anyone who
has all the factors"), and they are **per individual**: each admin-level person has their own recovery passkey, their
own passphrase and, if that person turned it on, their own TOTP. The set is bound in the state to the person
(`people[].recovery`, §28.1) and carries that person's level. Only an admin person's factors start or cancel a
recovery (§32.3).

Each admin person P with factors has one record:

```
master    = Argon2id(passphrase_P, salt = ASCII("flagship/recovery-argon2/v4|" + accountId hex + "|" + personId hex),
            m = 46 MiB, t = 3, p = 1, 32-byte output)                                       [R2: personId in the salt]
prfSalt   = HKDF-SHA256(IKM = master, salt = 32 zero bytes, info = "flagship/recovery-salt/v4", 32)
prfOut    = WebAuthn PRF(eval.first = prfSalt) of P's recovery passkey (RP ID recovery.<apex>)
recipientKeyId = SHA-256(passkey credential id bytes)[0..16]  hex
wrapKey   = HKDF-SHA256(IKM = prfOut, salt = ASCII("flagship/recovery-wrap/v4"), info = accountId(16) ‖ personId(16) ‖ recipientKeyId(16), 32)
plaintext = canonicalJson({ "v": 4, "accountId", "personId", "raEdSeed": hex 32 B, "raMldsaXi": hex 32 B,
                            "escrowKemSeed": hex 32 B, "genesisHash": hex 32 B, "head": { "version", "stateHash" } })
                            [R2: no "umk", no "umkEpoch": the UMK is sealed separately, below]
blob      = nonce(12, random) ‖ AES-256-GCM(wrapKey, nonce, aad = ASCII("flagship/recovery-record/v4|" + accountId hex + "|" + personId hex + "|" + recipientKeyId), plaintext)
```

**How several records wrap the same UMK.** Each record holds its person's **escrow KEM key** (`escrowKemSeed` →
X-Wing keypair; the public half is `people[P].recovery.escrowKemPub` in the state). The UMK itself is kept beside the
records, once per admin person and epoch:

```
umkSeal[P, epoch] = hybridSeal(escrowKemPub_P, purpose "flagship/escrow-umk/v1", sender key id = 32 zero bytes,
                               context [accountId(16), personId(16), u64be(umkEpoch)], plaintext = UMK ‖ SRK)
                               [R2, owner 2026-12-05: the sub-root key travels with the UMK, §26.3.1]
```

Any UMK holder (an admin phone, the recovery surface during an operation) writes the seals for every admin person with
factors at setup, when a person's factors change and at every rotation, without anyone's passphrase. So a UMK rotation
no longer needs every admin's factors (§33.2). Opening needs P's factors (record → escrow KEM key → seal).

- `.com` stores per `(accountId, personId)`: `{ recipientKeyId, passkeyPublicKey, blob, totpRequired }` and the current
  `umkSeal`; it releases `blob` and the seal only for P's passkey assertion (+ P's TOTP when on). A rename keeps
  recovery working (the salt uses `accountId` and `personId`, not the username).
- **Bound to the state.** `people[P].recovery.escrowDigest = SHA-256(blob)`. `.com` stores a new blob only staged beside
  the hop that names its digest and activates it in the same D1 transaction as that hop.
- **Creating a person's factors** (set up or replace): on an admin device of P, with a fresh receipt: make the
  authority and escrow KEM seeds (OS RNG), write P's record, register P's passkey at the recovery RP, seal the UMK to
  the new escrow KEM key, reopen the record (a fresh assertion and the passphrase) and **derive and compare**, then sign a
  `change` setting `people[P].recovery` (the credential + `recovery-authority-new`). **Immediate**, with a push to every
  admin ("Recovery for <person> was changed"). On the recovery surface the same is done by P's key-surface
  credential. Nobody sets factors for another person.
- **Retiring a person's factors**: by P's admin device (`change` removing `people[P].recovery`), by P's own factors
  (`recovery-retire`, §32.6), by a cancel of P's recovery (§32.3), or by removing person P (an admin `change`). `.com`
  deletes the record, the passkey key and the seals in the same transaction.
- **Derive and compare before "recovery ready" (finding 7).** After setup, restore and rotation, the writer reopens the
  record, derives P's authority and escrow KEM public keys and, through the seal, the UMK proof key and the account
  backup recipient, and compares them with the effective head; only then do the apps show "Cloud recovery is ready".
  A writer that seals the UMK for **another** person cannot test that person's record; that person's own devices run
  the same check at their next unlocked session ("Check my recovery").
- **Escrow anchor.** `head` is refreshed whenever the record is rewritten; a recovering device requires the chain to
  contain exactly that `stateHash` at that version (§28.11).
- **[P02R, adopted in P12R; open to the reviewer] The escrow anchor names the state the record was written against.**
  The hop that sets `people[P].recovery` names `escrowDigest = SHA-256(blob)`, so the blob cannot name that hop's own
  state. The record's `head` is the state it was written **against** (the `S_prev` of the hop that sets its digest; at
  signup `{ version: 0, stateHash: 64 zeros }` with `genesisHash` the same zeros; a reader refuses zero hashes at any
  other version and real hashes at version 0). The recovering device anchors on the chain itself (`escrowAnchor`): the
  record's `head` is in the verified chain, a later entry introduces a set for P with the record's authority and
  `escrowDigest = SHA-256(blob)` (that entry carries the authority's own signature: `recovery-authority` at genesis,
  `recovery-authority-new` in a change, which `.com` cannot forge without the record's seeds), and that set is still
  P's in the effective head (`recovery-mismatch` otherwise). Signup's genesis names the founder's real digest.
- **[P12R] As built on `.com`.** D1 **0188** `recovery_escrow_v4` keyed `(accountId, personId, escrowDigest)`, state
  `staged | active` (0186's per-account table is dropped). A record rides the request whose hop names its digest:
  `POST …/auth-state { hops, recovery: [{ personId, passkeyCredentialId, passkeyAttestationObject, blob, umkSeal }] }`
  (at most 8; the UMK seal's header must name the set's `escrowKemKeyId`, the passkey's attestation the recovery RP).
  It is staged only after that hop verified and activated when the hop is the head; a hop naming a digest `.com` does
  not hold is `409 recovery-record-missing`. A hop (or a cancel's retire hop) that removes a person's set or the person
  drops all that person's rows, so a cancel deletes the initiating passkey, record and seals. A recovery proposal whose
  delta sets new factors brings its record staged the same way; the effect activates it. A hop that sets, replaces or
  retires any person's factors sends the content-free push to every device (event `recovery-factors-changed`). The
  person's gated download: `POST /api/recovery/accounts/<id>/people/<pid>/challenge` then `…/fetch` with the person's
  passkey assertion over that challenge (spent once) returns `{ blob, escrowDigest, umkSeal, umkEpoch, recipientKeyId,
  passkeyCredentialId }`. Interim until P25: no rp3 is minted there and the TOTP check is not asked on it (TOTP is per
  person in R2).
- **[P25, as built (2026-12-05)] Per-person factors on `.com`.** The download above mints P's `rp3` (§32.2) and, while
  P's code check is on, asks a current code from P's authenticator (`401 invalid-totp-code` otherwise). The check is
  per admin person: D1 **0196** `recovery_totp (account_id, person_id, secret_encrypted, changed_at, command_json)`
  replaces 0183's per-account rows (dropped, clean cutover). `POST /api/accounts/<id>/recovery-totp/begin { personId }`
  returns a fresh secret (otpauth URL, text, QR) and `pending` (the secret sealed under `FLAGSHIP_TOTP_KEK` with the
  account, the person and the time, one hour); `POST /api/accounts/<id>/recovery-totp { command, pending?, code? }`
  takes the person's own `com.recovery-totp` through `.com`'s gate: it sets the **signer's** person only, who must be
  an admin person of the head (`403 recovery-totp-admin-only`; members carry none), each change newer than the stored
  one (`409 recovery-totp-stale`), "on" naming the pending secret's digest with one current code from it. Both land in
  Activity. The v3 routes (challenge, gated fetch, by-username read and delete) and the v3 upload are deleted; the
  passkey helpers v4 still uses live in `recoveryPasskey.ts`.
- **[P25, as built (2026-12-06)] Previous-epoch seals.** While a UMK rotation is committed but not done, the download
  also returns `previousUmkSeals` (`[{ umkEpoch, umkSeal }]`, newest first): see §33.5, marked for the reviewer.

### 32.2 `rp3` and `proposalHash` **[R2]**

```
rp3  = "rp3." + grantId(16 hex) + "." + expiresAt + "." + hex(mac)
mac  = HMAC-SHA256(rp3 secret, "flagship/recovery-proof/v3|<accountId>|<personId>|<grantId>|<recipientKeyId>|<totp on|off>|<expiresAt>")
```

- Minted with the gated download (P's passkey assertion at RP ID `recovery.<apex>`, + P's TOTP when on), valid 1 h,
  **single use**: the **factor grant** of person P. `.com` consumes it in exactly one of: a `recovery-replace` intake
  (P = the person recovered), a cancel, or a standalone `recovery-retire`, and binds it there to that action's
  `proposalHash` (or the retire's `stateHash`). R1 minted it for a `proposalHash` named before download, an order a
  clean device could not follow (finding 2). Its own secret (P25). Boxes never see it.
- **`proposalHash`** = `SHA-256(lp8("flagship/recovery-proposal/v1") ‖ canonicalJson({ "body": delta, "records",
  "sigs" }))`: the `recovery-replace` hop without its `rp3`.

- **[P04R, as built (2026-12-05)]** `recoveryProofV3.ts` mints and verifies this form; the gated download
  (`handleEscrowFetch`) returns it for P's active record, marked `totp on` when it checked the code. Single use is a
  primary key: `recovery_grants_used (grant_id, account_id, person_id, bound_to, used_at, expires_at)` (D1 **0191**),
  inserted in the same batch as the action it proves (a second spend aborts it); the tick sweeps expired rows.
  ~~**Interim until P25:** the grant shares `FLAGSHIP_RECOVERY_PROOF_SECRET` with the download's challenge, and the TOTP
  checked is the account's (`recovery_totp` by username), not a per-person one.~~ **[P25]** `rp3` is minted and
  verified under its own secret, `FLAGSHIP_RECOVERY_GRANT_SECRET` (`authStateDeps.recoveryProofSecret`, the download's
  `grantSecret`); `FLAGSHIP_RECOVERY_PROOF_SECRET` keeps only the download challenge. The TOTP checked is P's own
  (§32.1 [P25]).

### 32.3 Pending, deadline, cancel, effect **[R2: rewritten]**

**What the 72 h protects.** A recovery started with one admin person's factors waits 72 h while every admin device of
the account is notified (at start, every 24 h, at the end). In that window **any admin person's full factor set**
(the person recovered, or any other admin) may cancel it. Admin devices cannot cancel; they keep every ordinary admin
power (in a business account another admin may also revoke the recovered person's new device after it takes effect,
an ordinary change). This wait is the **only** delay in recovery: setting or replacing one's own factors from an admin
device is immediate (§32.1).

**One admin versus several.** A recovery restores **one** admin person's access: it enrols new devices for that person,
may remove that person's lost devices and may replace that person's factors; it never touches other people (§28.3
delta). With one admin person this is the whole account's admin access; with several (a business), the others keep
working during the wait and afterwards, and any of them can cancel with their own factors.

**A cancel deletes the initiating passkey.** Cancelling a recovery started with P's factors retires P's factor set
(`recovery-retire` of P) and deletes P's recovery passkey key and record at `.com`, atomically. Nobody can start again
with those factors, so there is no back-and-forth; R1's retry rule (30 days, 7 days, uncancellable, O-12) is
**deleted**. P keeps any admin devices it still has and sets up new factors from one of them at once.

**Persisted records.** `.com`: D1 `recovery_pending` (one row per account) and `recovery_history` (append-only: every
proposal, cancel and decision; never rewritten). Box: `<dataDir>/recovery/pending.json` and
`<dataDir>/recovery/history.jsonl` (append-only, `durableFile`). History is kept independently of the last pending
record, for the account's lifetime.

```
record   = { proposalHash, person, baseVersion, baseHash, hop, cancelBy, firstSeenAt, firstSeenElapsed (box),
             state: "pending" | "cancelled" | "effective", decision? }
cancelBy = delta.issuedAt + recoveryDelaySec·1000          one deadline from signed data at every holder
```

At most one recovery is pending per account (`recovery-pending` for a second).

**`.com`** (the only judge of cancels):

- **Intake.** `|issuedAt − now| ≤ SKEW` (no backdating), base = `.com`'s effective head, nothing pending, P is an admin
  person whose factor set is named in the base, a valid unused `rp3` of P (`factors-required`; `recovery-retired` when
  P has no factor set), the staged record when the delta replaces P's factors.
- **Changes while pending.** A hop touching person P (P's credentials, P's factors, P's person entry) is refused
  (`recovery-pending`); every other hop is accepted, and the delta applies onto whatever the head is at effect.
- **Cancel by receipt, not by signature time.** A cancel (§32.6) counts only if `.com` **received** it at or before
  `cancelBy` on its own clock (`recovery-late` after) and its `issuedAt < cancelBy` (`recovery-effective`). A cancel
  signed in time but delayed or withheld does not count; the app knows because only a received cancel gets the signed
  `cancelled` decision back at once, and until then it keeps resending and shows "Cancel not confirmed yet".
- **One transaction per outcome.** The pending row changes by compare-and-set; the first commit wins. A cancel commits
  only while `now ≤ cancelBy`, the effect only when `now > cancelBy`, so they cannot both qualify. A cancel commits
  together: decision `cancelled`, history, the `recovery-retire` of P as the new head, and the deletion of P's
  passkey, record and seals. The effect commits together: decision `effective`, history, `S' = apply(head, delta)`,
  P's staged record activated. Hop intake after `cancelBy` first runs the effect, so `S'.issuedAt = cancelBy` always
  precedes later hops.
- **Decisions**, signed by the receipt key (§26.7.1):

```
flagship/recovery-decision/v1|<accountId>|<proposalHash>|<outcome>|<baseVersion>|<baseHash>|<cancelBy>|<decidedAt>|<cancelDigest | "none">
  outcome = "cancelled" | "effective";   cancelDigest = SHA-256(canonicalJson(cancel)) for "cancelled"
```

  Receipts name a pending proposal until its decision. Conflicting decisions, or a receipt hiding a proposal another
  shows, are an equivocation proof (§26.7.2).

**Boxes** follow `.com` and keep their own wait:

- A box records the proposal when it first sees it in a receipt-covered chain (`firstSeenAt` on `trustedNow`,
  `firstSeenElapsed` on the elapsed clock, §26.7.4), however late.
- **Cancelled**: the `cancelled` decision **and** the cancel, whose two signatures it verifies itself under the
  canceller's authority (an admin person of the base state) and the base UMK proof key, with `issuedAt < cancelBy` (the
  factor grant is `.com`'s check alone). It adopts the `recovery-retire` from the chain.
- **Effective**: the `effective` decision, receipts at or after the effect, **and its own wait**: `trustedNow −
  firstSeenAt ≥ delay` **and** elapsed time since first sight `≥ delay` (time the box was running; the TPM clock where
  present). Then it computes `S'` and verifies the descendants in order (§28.10). It does not need the effect to be
  `.com`'s current head (R1), so an offline box catches up after its own wait.
- **No decision** (offline from `.com`): stays pending, never applies on its own clock. **Reboot**: the record and the
  elapsed accumulator survive; power-off time does not count, so a box that was off waits longer, never shorter.

**Stateless clients** show pending, cancelled or effective from verified decisions and never consume a pending
proposal (§28.10).

Pure function `recoveryStep(record | null, effectiveHead, event, now, holder)`:

| Event | Condition | Result |
|---|---|---|
| a verified `recovery-replace` for admin person P (`.com`: with P's grant) | nothing pending, base = effective head | `pending` |
| same | P not an admin person, or P has no factor set | `auth-state-scope` / `recovery-retired` |
| same | another proposal pending | `recovery-pending` |
| same | base ≠ effective head | `auth-state-chain` |
| cancel (§32.6) | no pending record for `proposalHash` | `recovery-not-pending` |
| same | canceller not an admin person with a factor set in the base | `auth-state-signers` |
| same | `.com`: received after `cancelBy` / `issuedAt ≥ cancelBy` | `recovery-late` / `recovery-effective` |
| same | `.com`: grant missing, used, expired, or that passkey already deleted | `factors-required` |
| same | otherwise | `cancelled`; P's factors retired and P's passkey deleted |
| a hop touching P | pending for P | `recovery-pending` |
| any other hop | pending | accepted |
| tick | `.com`: `now > cancelBy` | `effective`: `S' = apply(head, delta)` |
| tick | box: decision `effective`, both waits passed, receipts cover | `effective`; then descendants |
| tick | box: otherwise | stays `pending` |
| two conflicting decisions | — | `equivocation` |

Gym builds (`FLAGSHIP_GYM=1`) may shorten `recoveryDelaySec`; `RETRY_DELAY` and `RETRY_WINDOW` are deleted.

- **[P04R, as built (2026-12-05)]** One `commit` per outcome on `.com`: the start (pending row + `proposal` history
  entry + P's grant), the effect (effect entry with the decision + pending `effective` + `decision` history + escrow
  activation/retirement of the changed factor sets), and the cancel (retire hop + pending `cancelled` + `cancel` and
  `decision` history + Q's grant + every records-v4 row of P deleted). A hop after `cancelBy` first runs the due
  effect. `recovery_history (seq, account_id, proposal_hash, kind proposal|cancel|decision, entry_json, at)` is
  served to read-token holders at `GET /api/accounts/<id>/recovery-history`; `rp3` is stripped from every stored entry.
  D1 **0191** also drops `recovery_pending.retry`. The 24 h reminder push is P25's.
- **[P25, as built (2026-12-05)] The 24 h reminder.** The recovery tick (`runRecoveryTick`, every 10 min) reads due
  and remindable records in one query (`recoveryTickRows`): a record still in its delay whose last reminder (or its
  `first_seen_at`) is at least 24 h old is claimed with a conditional update of `recovery_pending.reminded_at` (D1
  **0196**; a new proposal on the account resets it) and then pushed (`recovery-reminder`, content-free, to every
  device of the account, like the start and the effect). Two ticks never send one reminder twice; the 72nd hour sends
  the effect, not a reminder.
- **[P05R, as built (2026-12-05)] The box.** `<dataDir>/recovery/pending.json` holds the record with `firstSeenAt`
  (signed `trustedNow`) and `firstSeenElapsed`; a missing `firstSeenElapsed`, or one greater than the elapsed clock
  now, restarts the wait. `<dataDir>/recovery/history.jsonl` appends `{event: seen|restarted|cancelled|effective, at,
  elapsed, proposalHash, person, baseVersion, cancelBy, decision?}`. The proposal comes from `.com`'s recovery record
  on the chain read (fetched also when a receipt's `pending` names a proposal the box does not hold) or from an effect
  entry first seen in the chain. The effect is adopted (`tick()`, and every adoption walk) only once both clocks passed
  the delay since first sight and the decision verifies; an offline box with the chain catches up to the effective
  ancestor after its own wait. The cancel needs `.com`'s `cancelled` decision and the cancel itself (`verifyRecoveryCancel`
  against the base state). Re-offering a decided proposal is refused. No D1 migration.

### 32.4 Documented limits **[R2: rewritten]**

- **Whoever holds all of an admin person's factors is treated as that admin.** They can take that person's access over
  after 72 h (with notices to every admin device) or block any pending recovery with a cancel, which also deletes the
  initiating passkey. Admin devices get the notices but cannot cancel. Keeping the passphrase secret is each admin's
  responsibility; TOTP adds a factor. The setup screens say this plainly before the person confirms (P12/P26 strings).
- **A thief holding an unlocked admin device** can change that person's factors at once (accepted, owner refinement:
  they could already revoke that person's other devices) but cannot touch another person's factors, start a recovery
  without factors, or cancel one.
- A copied UMK alone recovers nothing: a recovery also needs a person's authority (only in that person's record) and
  `.com`'s factor grant.
- With every device lost there is no notice channel (no email), so the wait protects nothing against someone who holds
  all of that person's factors.
- **When no factors remain** (every admin person's set retired or never made): no recovery is possible. Any admin device
  sets up its own person's factors at once. If every admin device is lost while no admin person has factors, the
  account cannot be recovered; the owner makes a new account. The apps show "Cloud recovery is off" on every admin
  device until a set exists.
- A malicious `.com` can withhold a decision (boxes stay pending: safe) or equivocate (detected, §26.7.2). It cannot
  forge a recovery or a cancel (each needs a person's authority and the UMK proof key).
- Moving a box's wall clock forward does not shorten its wait (§26.7.4).

### 32.5 The recovery surface (owner decision O-5)

- Origin `recovery.<apex>`, WebAuthn RP ID `recovery.<apex>`, served by its own static Worker `flagship-recovery`
  **in the same Cloudflare account**, deployable only with **its own narrowly scoped API token** (Workers scripts
  edit for that one script and its route; held by no other pipeline: not the `.com` CI, not the webapp deploy).
- **[R2] Privilege boundary (who can change the recovery surface).** A deploy script verifies only the path that runs
  it, so the boundary is stated per object and tested live:
  | Object | Who may change it | How it is enforced |
  |---|---|---|
  | the `flagship-recovery` script | only the recovery deploy identity (a Cloudflare member or token with the per-Worker role scoped to `flagship-recovery`) | Cloudflare roles; the `.com`, webapp and gym identities have no role on it |
  | routes for `recovery.<apex>` (zone permission) | only the recovery deploy identity or the owner | the `.com` and webapp tokens get **no zone Workers Routes write** where Cloudflare allows; where a token needs routes for its own Worker, `recovery.` is a Custom Domain owned by `flagship-recovery`, which another script's route cannot shadow |
  | DNS for `recovery.<apex>` | the owner only | no deploy identity has DNS edit on the zone |
  | the release verifier (`RECOVERY_RELEASE_PIN`) and the deploy guard | a commit on `main` reviewed by the owner | release guard + the pin in code |
  A live check (`scripts/recovery-boundary-check.mjs`, P11 rework) uses each ordinary deploy identity to attempt: a
  script upload to `flagship-recovery`, a route for `recovery.<apex>`, a DNS edit; every attempt must be refused, and
  the result is recorded in RESUME §10 before release. If Cloudflare cannot express the boundary inside one account,
  the recovery Worker moves to its own account (O-5 option (a)); that is an owner decision (packet §8).
- **[R2] Same zone, residual risk accepted and monitored (owner decision 2026-12-05; supersedes the move to a
  separate account or domain above).** The surface stays on `recovery.flagshipserver.com` in the same account and zone.
  - Residual risk: any identity with **Workers Routes write or DNS edit on the `flagshipserver.com` zone** (or an
    account-wide Workers Scripts edit) could repoint the recovery host or replace the script, and a page served there
    would receive passphrases, PRF outputs and UMKs of everyone who uses it while repointed. The release signature does
    not stop that: browsers do not check it.
  - Mitigations: (1) per-Worker roles: the recovery deploy token is Editor on `flagship-recovery` only, and every other
    token is narrowed to its own Workers, with no account-wide Workers Scripts edit, Workers Routes write only on the
    zones it routes and no DNS edit on `flagshipserver.com` (`docs/runbooks/recovery-subdomain.md` "Narrow every
    Cloudflare token"); (2) hardware-key 2FA on every Cloudflare login, token and member notifications to security@;
    (3) **monitoring**: `npm run url-watch` (`scripts/url-watch.ts`, expectations `release/url-expectations.json`,
    hourly GitHub workflow `url-watch.yml`) checks that the recovery host's custom domain belongs to
    `flagship-recovery`, that no route or DNS record shadows it, that its live files hash to the latest
    YubiKey-signed manifest committed in `release/recovery/` and the served signature verifies under
    `RECOVERY_RELEASE_PIN`, that its CSP is intact, and that the audit log shows no route, custom-domain, guarded DNS
    or recovery-Worker change; any deviation emails security@ a content-free notice (`docs/runbooks/url-watch.md`).
  - Detection is hourly, not prevention: a repoint inside one window exposes whoever uses the page in it; the
    incident steps (restore, rotate tokens, UMK-rotation notice to exposed owners) are in the url-watch runbook.
- **[R2] RP and origins.** The recovery RP ID is exactly `recovery.<apex>`; `.com` validates every assertion's
  `rpIdHash`, the client data `origin` (`https://recovery.<apex>` or the listed Android app origins) and `type`; the UP
  flag is required. The UV flag is requested but **nothing is promised on it** (owner decision on finding 8).
- **Every release is signed with the release YubiKey** (`flagship/recovery-release/v1|<manifest sha256>|<commit>|<issuedAt>`,
  hybrid when the PQ release key is pinned) and the deploy script verifies the signature against the pinned key
  **before** uploading; the `.com` and webapp deploy scripts refuse to deploy it, and it refuses to run from their
  pipelines (`scripts/deploy-recovery-static.sh`, P11).
- Strict CSP (no inline script; `connect-src` only `.com`'s recovery and auth-state routes), no JavaScript shared
  with the app origin, `frame-ancestors 'none'`, no third-party script.
- **postMessage (amended by P12, 2026-12-05).** The app origin opens the surface as a top-level popup
  (`#signup` or `#enrol`, then `&lang=`). Both sides pin the peer's origin **and** window (`event.source` is the popup
  / `window.opener`). The enrolment rides the §34.4 messages unchanged, with `transcript = none` (§27.4):
  - surface → app `{ type: "flagship-recovery-ready", mode }`;
  - app → surface `{ type: "flagship-recovery-signup", username, msg: enrol-request }` or
    `{ type: "flagship-recovery-enrol", account, msg: enrol-request }` (`account`: the accountId or the username);
  - surface → app `{ type: "flagship-recovery-msg", msg: enrol-challenge }`, app → surface
    `{ type: "flagship-recovery-msg", msg: enrol-proof }`;
  - surface → app `{ type: "flagship-recovery-msg", msg: enrol-result }` (§34.4 step 5: the chain from genesis,
    ~~the checkpoint~~ **[R2]** a head receipt, one seal per secret the confirmed permissions allow (§34.5), sealed to
    the browser's `kemBackup`; never `umk`, which `acceptEnrolResult` refuses for a browser), or
    `{ type: "flagship-recovery-status", op, ok: false, code }`.

  **[R2] The full exchange (finding 5).** Every message is checked for exact origin (`https://webapp.<apex>` ↔
  `https://recovery.<apex>`), exact window (the pinned `event.source`), and a 10-minute transaction window from the
  surface's `ready`:
  1. surface → app `ready { mode, surfaceNonce (32 B) }`;
  2. app → surface `signup`/`enrol { …, msg: enrol-request }` (record, requested permissions, label);
  3. the surface checks the record and the ceiling (below) **before** showing anything, then computes
     `txId = SHA-256("flagship/recovery-confirm/v1" ‖ surfaceNonce ‖ recordHash ‖ canonicalJson(requested) ‖
     utf8(label) ‖ utf8(app origin))`;
  4. surface → app `enrol-challenge { accountId, challenge (fresh 32 B), ctUnlock, ctBackup }` (the **outgoing** fresh
     challenge and KEM ciphertexts, §27.4, which R1's text left out);
  5. app → surface `enrol-proof { pop, kemConfirm }` (§27.4, `transcript = none`; the KEM confirmation binds the
     ciphertext digests);
  6. the surface shows the label, fingerprint and permissions (the user may untick any; unticking recomputes `txId`
     over the final set), then runs the passkey ceremony with WebAuthn challenge = `SHA-256(txId ‖ final
     permissions)`: the confirmation is bound to this exact transaction;
  7. surface → app `enrol-result` (sealed secrets only) or a status with a code. Nothing else crosses.

  **[R2] Ceiling on every ordinary-app request, whatever it claims to be.** Before step 3 the surface refuses any
  request from the app origin whose record is not `kind: "browser"` with `software` custody (`enrol-mismatch`), or that
  asks for anything above the browser ceiling (`admin`, `restore-unlock`: `permission-denied`), irrespective of the
  message type or claimed record kind. An ordinary origin therefore cannot appoint itself admin, obtain escrow secrets
  or read service roots it was not granted.

  Everything posted to the app is public or sealed to the app's own credential. The surface refuses, before showing
  anything, a record that is not `kind: "browser"` with `software` custody (`enrol-mismatch`) and any requested
  permission a browser may not hold (`permission-denied`; §28.4 kind limits). It shows the device label, the
  fingerprint (§34.4 step 4) and each permission with a plain line; the user may untick any; the confirmation is the
  passkey ceremony with user verification.
- **Signup (P12; [R2] amended).** The surface makes `accountId`, the UMK, the first person (`personId`, level admin) and
  that person's recovery authority and escrow KEM key (OS RNG), its own key-surface credential (`person` = that person;
  `admin`, `restore-unlock` and the `use:*`/`wallet` permissions it needs; software; ~~`checkpoint`, `uv: none`~~), the
  genesis (key-surface credential + the person's authority; `people[0].recovery` with the record's `escrowDigest`), a
  `change` hop enrolling the browser (same person), the UMK seal for the person, and record v4 (§32.1; the passkey's
  user handle is `accountId ‖ personId`),
  then reopens the record and derives-and-compares (§32.1) before reporting success. One request,
  `POST /api/recovery/signup` `{ username, hops: [genesis, change], recovery: { passkeyCredentialId,
  passkeyAttestationObject, blob, umkSeal } }` ~~`checkpoint`~~: `.com` verifies both hops and that `SHA-256(blob)`
  equals the person's `escrowDigest`, returns a head receipt, accepts only that shape (genesis = the key-surface admin alone and no
  server; the change adds exactly one browser credential), reads the passkey key from the attestation (RP ID
  `recovery.<apex>` only), claims the name (offered within the hour), binds the accountId, stores the chain and the
  record (and checks that the UMK seal's header names the founder's `escrowKemKeyId`, `recovery-mismatch` otherwise; the
  answer names the founder's `personId`). A retry of the same body completes an interrupted signup. A 0.5 account has no account key: its name row
  holds `SHA-256("flagship/no-account-key/v1|" ‖ accountId)` where the IRK was, which nobody can sign for.
- **The key-surface credential at rest (P12).** IndexedDB on `recovery.<apex>` keeps the credential's stored form
  (seeds under a non-extractable AES-GCM key, as every browser credential) with that ciphertext wrapped once more
  under `HKDF-SHA256(PRF(eval = SHA-256("flagship/key-surface-prf/v1|" ‖ accountId)), salt =
  "flagship/key-surface-wrap/v1", info = accountId ‖ credId)`, ~~the sub-roots and wallet key~~ **[P14b]** the account's
  `UMK ‖ SRK` (64 bytes) under the same key (AES-256-GCM, AAD `"flagship/key-surface-wrap/v1|umk-srk|" ‖ accountId ‖ "|"
  ‖ personId`; stored form v3), the passkey id and the head it last accepted; the sub-roots and the wallet key are derived
  from them when it opens. The PRF needs the recovery passkey, not the passphrase. **Orchestrator decision (2026-12-05,
  P12R question 1):** the key surface may keep `UMK ‖ SRK` at rest, wrapped exactly like its credential (passkey-protected,
  user verification at every use), so a browser-only owner who forgot the passphrase but still has the key surface can set
  new factors, as an admin phone can. Consequence, the same as an admin phone's: whoever holds this browser profile and the
  recovery passkey holds the UMK; a UMK rotation (§33.2) must re-wrap every key surface's copy (P27). **[R2] Device-local
  admin key:** this wrapped credential is never uploaded, never in the escrow and never on `.com`; losing the browser
  profile loses it, and the owner gets admin control back only through the 72 h recovery (§30.6 "Restore UI rules"). To administer, the surface reads `.com`'s public head, signs a `com.read-token` command, reads the chain
  from genesis and refuses one that ends below its pinned head (`auth-state-rollback`) or differs at it
  (`auth-state-fork`).
- **[P12R] "Check my recovery" and "Set my recovery" on the surface** (`#check`, `#factors`, opened by the owner, not the
  app). Check: one assertion of the saved recovery passkey over `.com`'s challenge (PRF first = the passphrase's salt,
  second = the key-surface wrap) opens the record and the UMK seal; the surface verifies the chain from its pin, anchors
  the record and derives-and-compares every key with the head ("Cloud recovery is ready" only then). Set: the same
  opening of the **current** factors gives the UMK and SRK, or **[P14b]** without the passphrase ("I forgot my current
  passphrase") one assertion of the saved recovery passkey (PRF second only) opens the key surface's own `UMK ‖ SRK`, the
  chain is verified from its pin and the UMK must derive the head's UMK proof key and account backup recipient; then a new passkey (user handle `accountId ‖ personId`) and
  passphrase, a new record written against the current head, a new UMK seal, a `change` signed by the key-surface
  credential and the new authority, reopened with an assertion's PRF and compared against the chain ending in that
  change before one `POST …/auth-state { hops, recovery }`; the key-surface wrap moves to the new passkey. Immediate;
  `.com` pushes every device.
- **[P12R] The full exchange as built.** `ready` carries `surfaceNonce`; every app message, whatever its type, is held to
  the ceiling (`ceilingRefusal`: any `record` must be a software browser, any `requested`/`permissions` below `admin`,
  `restore-unlock`) before it is read; `txId` as step 3; the signup passkey `create` and the enrol `get` take
  `SHA-256(txId ‖ canonicalJson(final permissions))` as their WebAuthn challenge; 10 minutes from `ready`
  (`expired`). The browser receives exactly `enrolSecretsAllowed("browser", permissions)`, sub-roots from the SRK.
- **Routes under the CSP (P12).** The surface reaches `.com` only below `/api/recovery/`: `/api/recovery/signup` and
  the aliases `/api/recovery/accounts/<id>/{auth-state, auth-state/head, head-receipt [R2], read-token}` (~~`checkpoint`~~ removed in R2; the same handlers
  as `/api/accounts/…`; `<id>` is the accountId, also for `read-token`, which takes the accountId or the current name (P14), so a rename never breaks it). The surface's CSP adds `'wasm-unsafe-eval'` for the
  pinned ML-DSA module (WebAssembly compile only).

### 32.6 The factor proof: starting, cancelling and retiring **[R2]**

**Owner decision (2026-12-05, supersedes the veto-passkey recommendation and O-12's canceller rule).** Every recovery
action is proved by **one admin person's full factor set** and nothing else:

| Part | Proves | Checked by |
|---|---|---|
| that person's passkey assertion at RP ID `recovery.<apex>` over a fresh `.com` challenge (+ that person's TOTP when on) → the single-use grant `rp3` (§32.2) | the passkey (+ TOTP) | `.com` only |
| signatures by that person's recovery authority and the UMK proof key of the base state | the person's record was opened (its blob is released only to the passkey; unwrapping needs the passkey's PRF salted by the passphrase; the UMK proof key needs the UMK seal opened with the record's escrow KEM key) | every holder |

- **Start** (`recovery-replace` for person P): P's factors (§28.3).
- **Cancel** (any admin person Q, Q = P allowed), to `POST /api/recovery/cancel`:

```
statement = flagship/recovery-cancel/v1|<accountId>|<proposalHash>|<cancellerPersonId>|<baseHash>|<issuedAt>
cancel    = { "v": 1, "accountId", "proposalHash", "canceller": personId, "baseHash", "issuedAt",
              "sigs": [ { "role": "recovery-authority", "person": Q, … }, { "role": "umk-proof", … } ],
              "retireHop": recovery-retire of P signed by the same two keys, "rp3": Q's grant }
```

- **Standalone retire** (a person turns their own cloud recovery off with their factors): `recovery-retire` of that
  person with that person's `rp3`. (From an admin device the same is a `change`, §32.1.)
- No credential, admin or otherwise, signs a cancel; no biometric, user-verification flag or custody label is involved
  anywhere (the WebAuthn UV flag is requested by the platform's normal ceremony and nothing is promised on it).
- Symmetry is intended: if an attacker started a recovery with a person's factors, that person (or another admin) cancels
  with factors; the deletion of the initiating passkey ends the exchange in one step.

- **[P04R, as built (2026-12-05)]** `POST /api/recovery/cancel` takes the cancel with `accountId` in its body
  (`handleRecoveryCancel`): a missing or settled proposal is `recovery-not-pending` before anything else, then the
  signatures, Q's grant bound to the `proposalHash`, the deadline and ±`SKEW` on `retireHop.issuedAt`. A standalone
  `recovery-retire` arrives on `POST …/auth-state` with `rp3` beside the hop; it must retire its own signer
  (`auth-state-scope` otherwise) and binds the grant to the new `stateHash`. The old
  `/api/recovery/accounts/<id>/recovery-cancel` is gone. Rate limit: the `auth-state-post` budget.

### 32.7 The clean-device order (recovery surface or a new phone) **[R2]**

1. Resolve the typed username to `accountId` (public metadata); fetch the public head and a receipt; the person picks
   themselves by their recovery passkey (the passkey's user handle is `accountId ‖ personId`).
2. The person types their passphrase: Argon2id → `master` → `prfSalt` (§32.1).
3. `.com` issues a fresh challenge; the passkey asserts with PRF `eval.first = prfSalt` (+ TOTP when on). `.com`
   returns that person's blob, the current UMK seal, the single-use `rp3` and a read token scoped to this recovery.
4. Unwrap locally; refuse a plaintext whose `accountId` or `personId` differs; open the UMK seal with the escrow KEM key.
5. Fetch the chain with the scoped token; verify from `genesisHash` (historical validation, §28.11); require the
   escrowed head at its version; compute the effective head; **derive and compare** the person's authority and escrow
   KEM keys, the UMK proof key and the account backup recipient with the effective head, and `SHA-256(blob)` with the
   person's `escrowDigest`; otherwise stop ("This recovery record does not match the account").
6. Offer the two separate actions of §30.6: unlock a server's disk now, or get admin access back.
7. To get access back: make the new credential(s) for this person and, optionally, new factors (a new record staged
   and reopened); build the delta; sign with the person's authority and the UMK proof key; compute `proposalHash`.
8. Submit `{ hop, rp3, stagedBlob?, umkSeal? }`; `.com` checks the grant (unused, unexpired, this account, person and
   passkey), binds it to `proposalHash`, consumes it and stores everything in one transaction, and returns the receipt
   naming the proposal pending.

## 33. Revocation and UMK rotation

### 33.1 Revocation

A `change` hop without the credential (or with narrowed permissions). Effects, in order, at each holder that accepts
it: `.com` stops serving its wrap and refuses its commands; the box refuses its commands; keyd deletes its wrap,
rotates `K_boot` (§30.1) and rewrites the projection; the apps holding `lease:` re-deposit unattended leases (O-11,
§30.7); the premount refuses it from the new projection. No UMK
rotation is needed for a credential that never held the UMK (browser, member phone, watch, share). Revoking an
**admin phone** offers a UMK rotation with a recommendation (owner decision O-1: recommend, do not force, for
hardware custody; force for software custody or a reported compromise).

**[R2] Ending access after delivery (finding 5).** Removing a credential (or narrowing it) stops future delivery, but
cannot erase what it already copied. So the revocation screen lists what the credential had received (from its `use:*`
and `wallet` permissions, §34.5) and offers, per item: the sub-roots and the vault root → a UMK rotation (§33.2, which
re-derives them); the wallet key → `wallet.reissue` (the remaining unspent vouchers are spent and reissued under a
fresh blinding at `.com` in one D1 transaction, so copies of the old vouchers are worthless) followed by re-sealing the
wallet under the current key; unlock wraps and boot shares → automatic (`K_boot` rotation, §30.1); backup wraps → only
backups made later exclude it, earlier backups stay readable by it (shown).

**[P28, as built]** `revocation.ts` (ports: webapp `lib/revocation.js` with a byte-identical copy in the recovery
window, Swift `Revocation.swift`, Kotlin `Revocation.kt`; vectors `revocation`) holds the list edit
(`credentialEdit`: revoke, permissions, label; `signer-unknown`, `bad-encoding`, `no-admin-left`), the report above
(`revocationReport`: items `umk`, `srk`, each sub-root, `wallet-key`, `unlock-wraps`, `backup-wraps` with actions
`umk-rotate`, `wallet-reissue`, `automatic`, `later-backups-only`; rotation `required` for a UMK holder in software
custody or a reported compromise, `recommended` for an admin phone in hardware(-wrapped) custody, `offered` when only
sub-roots or the vault root were delivered, else `none`) and O-11's gate (`unattendedRedeposits`). An admin phone signs
the `change` itself (iOS and Android Trusted devices: Remove, Edit permissions, managed name = the entry's `label`). A
browser never holds `admin`, so the webapp asks the recovery window (`#edit`, `runCredentialEdit`): the app origin sends
the credential's kind, custody and permissions as it displayed them, can only remove, narrow (`keep` ⊆ current) or
name, the surface confirms with the passkey bound to the transaction and publishes only when the verified head says the
same (`enrol-mismatch` otherwise). A browser may remove itself (it then forgets its credential); the key surface may
remove itself while another admin remains. On a head that removes credentials `.com` pushes every device first (event
`credentials-revoked`, so the removed one wakes) and then drops their device labels, unlock wraps and push tokens
(`dropRevoked`). The legacy device DELETE and managed-profile routes are deleted. The UMK-rotation offer is P27's entry
point (an advice dialog until `umk-rotate` exists); the lease re-deposit itself is P20's (lease v4 comes with P18), which
calls `unattendedRedeposits`; `wallet.reissue` is P33's.

**[P28 follow-ups, orchestrator 2026-12-05]** (a) **Any credential may remove itself** ("Remove this device", member
phones, watches and browsers included): a `change` signed by the leaving credential whose only difference is its own
entry (§28.3 self-removal row); the last admin cannot. (b) **Edit permissions may widen as well as narrow**, within the
kind's limits (`permissionAllowed`, the §28.4 rules), signed by an admin phone, or by the recovery window for a
browser-only owner (the surface shows every permission it adds and confirms with the passkey). A widening that newly
allows secrets (`widenedSecrets`: `admin` on a phone → UMK and SRK; `use:*` → the sub-root; `wallet` → the wallet key)
is followed by a **grant delivery** (`flagship/grant-delivery/v1`, `enrolmentV3.ts grantDelivery` /
`acceptGrantDelivery`, every port, vectors kind `grant` in `enrolment-v3`): the enrolment seals of §34.4 (purpose
`flagship/enrol-secret/v1`, context [accountId, credId, u64be(umkEpoch), name], sender id = the approver) to the
credential's `kemBackupPub`, with the approver's signature over
`flagship/grant-delivery/v1|accountId|credId|version|stateHash|secretsDigest` naming the state its own hop produced,
deposited at `.com` for the credential to fetch. The receiver opens it only when that state is in its verified chain,
its hop's credential signer is the approver and held `admin` before it, every secret is allowed to it there by §34.5,
and its effective head still names it. `restore-unlock` delivers nothing (the box seals to the device at restore). The
same object carries a rotation's re-delivery (§33.2 step 6).

### 33.2 `umk-rotate` **[R2: staged, verified, crash-safe; finding 7]**

~~R1's five steps (new UMK, hop, record, reseal, re-deliver).~~ R1 could reseal backups before the keyslot changed, let
a row for the new epoch hold the old passphrase, and replace the recovery record before every archive was reopened.
R2 orders the work so that **at least one authorized recovery path works at every step**:

1. **Stage (initiating device: an admin phone or the recovery surface, with a fresh receipt).** Make the new UMK;
   derive the new proof key, account backup recipient and sub-roots; seal the new UMK to **every admin person's escrow
   KEM key** (`umkSeal[P, toEpoch]`, §32.1) and stage the seals at `.com` (not active). No passphrase is needed: the
   records themselves do not change. Write the migration journal (`flagship/umk-migration/v1`, §33.3) with
   `migrationId`. (Each person's devices later run "Check my recovery" against the new epoch, §32.1.)
2. **Deliver to every admin phone (authenticated).** `flagship/umk-delivery/v1`: `hybridSeal(kemBackupPub of each other
   admin phone in the effective head, sender key id = initiator credId, context [accountId, credId, u64be(toEpoch),
   migrationId], canonicalJson({ newUmk, oldUmk, migrationId }))`, signed by the initiator credential and deposited at
   `.com`. Each admin phone opens it only if the signer is an admin in its effective head and the derived keys match
   the staged hop. The old UMK is included so any admin phone can resume the migration.
3. **Commit the state.** The `umk-rotate` hop (§28.3); `.com` appends it and activates the staged UMK seals in one
   transaction (compare-and-set). From here the new recipient is authoritative for
   new copies; the old UMK is still held for the migration.
4. **Per server, through keyd (the box's journal, §33.3):** `slot-staged` (a new random `P'`, a new LUKS keyslot added
   beside the old, `keyslotGen + 1`) → `slot-verified` (`--test-passphrase` with `P'` against that slot) →
   `backup-sealed` (a disk backup of `P'` to the new recipient with its manifest, §31.2, deposited) →
   `backup-verified` (a UMK holder opened it and sent `server.disk-backup-verified`) → `wraps-committed` (a new
   `K_boot` for `P'`, the wraps and the projection deposited and acknowledged) → `old-slot-retired` (only now the old
   keyslot is removed) → optional `reencrypt-running` → `done`. For a rotation that is **not** a compromise response the
   keyslot may stay (`slot-*` steps skipped, `P` resealed to the new recipient with `keyslotGen` unchanged and the
   manifest re-signed); the order of the remaining steps is the same.
5. **Per archive:** each kept server backup's `account` wrap is opened with the old UMK and sealed to the new recipient;
   the box records a box-signed checkpoint `{ archiveId, newRecipientKeyId, wrapDigest }` per archive. Exposure is
   tracked apart: see §33.4.
6. **Re-deliver** sub-roots, wallet (re-sealed under the new wallet key, compare-and-set) and SWK/CGK
   (`keys.swk-deliver`, `keys.cgk-deliver`) to the credentials allowed them (§34.5).
7. **Destroy old material** when every affected server's journal is `done` (or `old-slot-retired`) and every archive
   has its checkpoint: each admin phone erases `oldUmk`; `.com` drops the old staged and delivery objects.

**[R2] Consequences of re-deriving sub-roots** (test them at every rotation, not only at the cutover): visitor ids
change (members are re-identified: each app gets a `visitor-rebind` statement signed by the old and the new per-app key
before the old visitor root is erased), the vault root changes (vault objects rewrapped in step 6), voi.ci thread
seeds change (old threads keep their old seeds in the thread store). See the open owner question in the packet §8.

### 33.3 Migration record (`flagship/umk-migration/v1`) **[R2]**

```
{ "v": 1, "accountId", "migrationId": id16, "serverId", "fromEpoch", "toEpoch", "compromise": bool,
  "step": "staged" | "delivered" | "state-advanced" | "slot-staged" | "slot-verified" | "backup-sealed"
        | "backup-verified" | "wraps-committed" | "old-slot-retired" | "reencrypt-running" | "done",
  "keyslotGen", "archives": { "<archiveId>": "pending" | "rewrapped" }, "reencrypt": "requested" | "declined" | "not-needed",
  "updatedAt" }
```

- **The box's journal is the truth**, written through `durableFile` before and after each step, each step idempotent
  and checking its own postcondition **against the real system** (LUKS reports the slot; the deposited manifest
  verifies; `.com` acknowledged the wraps). `.com`'s mirror is a **hint** for the apps' progress view, never a
  postcondition.
- **Resume after the initiating device is lost.** Any admin phone that holds the delivery (step 2), or the recovery
  surface after reopening the active record and the delivery, resumes the per-server and per-archive steps from the
  box's journal; the box resumes its own steps after a restart. The gym shows a migration finished after the
  initiating device is deleted mid-way (P27 test).

### 33.4 Disk and archive exposure **[R2]**

- **Disk.** As below (O-3): `exposed` until a keyslot change and a full re-encryption both finish. Also exposure (R-4):
  a retained old share with its matching old `K_boot` (§30.1).
- **Archive exposure is tracked separately** from the live LUKS key: if the old UMK and an old archive's `account` wrap
  were both copied, that archive's content key is exposed, and rewrapping does not change it. A compromise rotation
  marks every archive made before it `content-key-exposed` (shown per backup: "made before the key change; a copy of
  the old key could open it"); only making a new backup clears that for the data it contains.

When `P` may have leaked (a UMK compromise or the owner's report), the server's status is `exposed` until the keyslot
change **and** a full online `cryptsetup reencrypt` both finish. Re-encryption is optional (accepted default); if the
owner declines it, the label stays with the wording of owner decision O-3: "This server's disk key was changed;
re-encrypt to finish securing it." Rewrapping alone never clears it. After any rotation the apps state that the old
UMK can still open account-recipient copies made before it (O-8).

### 33.5 As built (Q01 P27, 2026-12-05) **[P27]**

- **Library** `packages/protocol/src/umkRotation.ts` (vectors `umk-migration`, read by TS, the recovery window's
  `rsRotation.js`, Swift `UmkRotation.swift`, Kotlin `UmkRotation.kt`): `stageUmkRotation` (fresh UMK, a fresh SRK when
  `rotateSrk`, the `umk-rotate` hop signed by the initiator and both proof keys and verified before it leaves the device,
  one `umkSeal[P, toEpoch]` per admin person with factors, one `flagship/umk-delivery/v1` per other UMK holder: every
  other admin phone and the key surface), `openUmkDelivery` (only once the receiver's own chain holds the committed
  `umk-rotate` to `toEpoch`, `auth-state-unknown` before; the hop's credential signer must be the initiator and an admin
  before it; the receiver must be a UMK holder in its effective head, `not-a-holder`; both UMKs must derive the proof
  keys and recipients on either side of the hop, `umk-mismatch`), `candidateMatches` (derive and compare),
  `sealMigrationKey` (the current disk passphrase sealed to the box, in keyd's one `disk-rekey-key` shape), the journal
  (`flagship/umk-migration/v1`, `migrationPath`, `nextMigrationStep`, `advanceMigration` one step only, `setReencrypt`,
  `diskExposure`, `oldMaterialDestroyable`) and `archiveRewrapStatement`
  (`flagship/archive-rewrap/v1|accountId|serverId|migrationId|archiveId|newRecipientKeyId|wrapDigest`, STK-signed). New
  refusal codes (§26.5): `umk-mismatch`, `delivery-mismatch`, `not-a-holder`, `migration-step`.
- **The delivery's plaintext** is `canonicalJson({ migrationId, newUmk, oldUmk, newSrk, oldSrk? })` (both SRKs when the
  rotation replaced it, so a holder can re-derive old per-app keys for `visitor-rebind`), purpose `flagship/umk-delivery/v1`,
  context [accountId, credId, u64be(toEpoch), migrationId]; the initiator signs
  `flagship/umk-delivery/v1|accountId|credId|fromEpoch|toEpoch|migrationId|SHA-256(seal)`.
- **`.com`** (D1 **0195**, `umkRotationService.ts`): `POST /api/accounts/:id/umk-rotation { hop, umkSeals, deliveries,
  compromise }` stages after verifying the hop on its head, exactly one seal per admin person with factors (the seal's
  header names that person's escrow KEM key) and exactly one delivery per other holder signed by the hop's credential
  signer (one staged rotation per account). `POST …/auth-state` refuses a `umk-rotate` nobody staged (`409
  umk-rotation-not-staged`) and commits the head, the rotation and every active recovery row's new seal and epoch in one
  transaction (`AuthCommit.umk`). `GET …/deliveries?cred=` (read token) returns the credential's grant deliveries and its
  UMK deliveries of committed rotations; `POST …/umk-rotation/<migrationId>/done { sig }` (an admin credential over
  `flagship/umk-rotation-done/v1|accountId|migrationId`) drops the deliveries (the old UMK in them, step 7). Grant
  deliveries (`POST …/deliveries`) are kept only when the widening hop's credential signer signed them, and are dropped
  with the credential (`dropRevoked`).
- **Box** (`server-daemon/src/umkMigration.ts`): the journal `<dataDir>/umk-migration.key` (0600, `durableFile`) runs
  the §33.2 step 4 path, each step checked against the real system: `diskkey add` / `diskkey test` (the new passphrase
  opens its own keyslot, not the old one), keyd's manifest for the deposited backup (generation + 1 on a compromise),
  `server.disk-backup-verified` for exactly that manifest digest and generation, keyd's `disk.keyslot.advance` with the
  wraps re-deposited and acknowledged, `diskkey kill` (exactly one keyslot), `diskkey reencrypt-start` (a transient
  `flagship-reencrypt` unit running `cryptsetup reencrypt --resilience checksum`, resumed with `--resume-only` after an
  interruption) polled by `diskkey reencrypt-status`. The broker admits only these fixed arguments (TS privd and Rust
  broker, shared policy vectors). Without a compromise only the backup is resealed (generation unchanged). P' stays in
  the journal while a declined re-encryption may still be asked for (the journal lives on the volume P' opens); the old
  passphrase goes at `done`. The current passphrase reaches the box only from a UMK holder (sealed beside
  `server.umk-migrate`, its `keyDigest`). Ops: `server.umk-migrate { migrationId, toEpoch, compromise, keyDigest }`,
  `server.reencrypt { migrationId, action: start | decline }` (admin, F), in every port and the `command-v1` vectors;
  `executeUmkMigrationOp` is the executor the box command gate registers once box orders run on command v1 (P29). The
  heartbeat carries the journal's step and `exposure` (unsigned hint, `/pods` `umkMigration`).
- **Not built yet:** the native and recovery-window rotation flows (staging is ported to the recovery window and
  tested, but no screen starts it), admin phones fetching and adopting their delivery, the per-archive rewrap (needs
  P24's `.flagship` v3 `account` wraps), the visitor rebind and vault rewrap of step 6, and the box command route (P29).
- **[P25, as built (2026-12-06)] The previous-epoch seal stays until done (finding 7). For the reviewer.** Between
  step 3 and step 7 the disk backups and archives may still be sealed to the old recipient, so a factor-only recovery
  must still reach the old UMK. The commit no longer overwrites a person's seal: it moves the replaced
  `umkSeal[P, fromEpoch]` into the row's `prev_umk_seals` (D1 **0196**, a JSON list `[{ umkEpoch, umkSeal }]`; the
  `UPDATE` reads the old row, and skips a row already at `toEpoch`) in the same transaction as the head. The download
  (§32.1) returns `previousUmkSeals` (newest first) beside `umkSeal`/`umkEpoch`. `POST …/umk-rotation/<migrationId>/done`
  drops, in the same D1 batch as the rotation's `done`, every person's entry for that rotation's `fromEpoch`; a second
  rotation committed before the first is done keeps both earlier epochs until each is done. The recovering device
  (`openEscrowUmks`: TS `recoveryRecordV4.ts`, the recovery window's `rsSurface.js`; vectors `recovery-record-v4` kind
  `umk-open-any`) opens the current seal first, then each previous seal newest first, an epoch once, skipping a seal that
  does not open (`decrypt-failed` only when none does); the current epoch's UMK is the one the head's proof key must
  match, the others only open copies not yet resealed. The recovery window keeps them as `previousUmks` and wipes them
  with the factors. Points for review: (a) "done" is the admin's signed word that `oldMaterialDestroyable` holds, `.com`
  does not check it; (b) a person who sets new factors mid-migration starts with no previous seal (the old seals name
  their old escrow KEM key), so that person's factor-only path to the old UMK ends there while the other admins' stays;
  (c) the previous seals are as strong as the current one (same escrow key, same gate), so keeping them widens nothing
  for an attacker who has the person's factors, who could open the old UMK from the old seal before the rotation anyway.
  Not built: Swift and Kotlin `openUmks` (the phones' factor recovery is P26; their vector tests skip the kind), and no
  screen yet opens a disk backup with a previous UMK (P14/P26).

## 34. QR pipe v3 and enrolment v3

### 34.1 Roles and the QR

The **displayer** D shows the QR; the **scanner** S scans it. D makes a fresh X-Wing key pair `(ekSk, ekPub)` for
this session only (never stored).

```
commit = SHA-256(lp8("flagship/qr-pipe/v3/commit") ‖ lp8(channel) ‖ ekPub)
QR     = https://<control apex>/<path>#v=3&c=<channel>&s=<sid>&k=<base64url(commit)>
channel ∈ { "enrol", "voici-sign-in", "call-handoff", "remote", "studio" }
sid    = 16 random bytes, base64url without padding
```

The relay (`/qr-pipe/<sid>?role=browser|phone`) sees only public data and ciphertext. **[P14b, as built]** v3 uses the
relay's two-way session, `?v=3` on both upgrades (`apps/com/src/buildRelay.ts`): D connects first as `browser`
(`{ "kind": "accepted" }`), S as `phone` (`accepted` to S, `{ "kind": "peer-joined" }` to D, after which D sends
`reveal`); every later text frame that is a JSON object with a string `t`, at most 512 KiB, is forwarded untouched; an
`abort`, a malformed frame, either side leaving or 10 minutes end the session for both (`{ "kind": "peer-left" }`,
`expired`) and the sid is never served again. A v2 upgrade on a v3 session (or the reverse) is refused (409). The v2
one-way pipe stays only for the channels P09/P10 have not moved yet.

- `<path>` per channel: `enrol` → `join`; the others are fixed by their packages (P09 `voici-sign-in`,
  `call-handoff`, `remote`; P10 `studio`). The fragment keys are exactly `v`, `c`, `s`, `k` in any order.
- Parsing (`qrPipeV3.ts` `parseQrV3`): `v` other than `3`, or an unknown channel: `unsupported-version` (naming it);
  a missing or repeated key, `s` not 16 bytes, `k` not 32 bytes (base64url without padding, canonical): `bad-encoding`.

### 34.2 Key agreement

1. D → S: `{ "t": "reveal", "ek": base64url(ekPub) }`. S checks `commit` (`qr-commit-mismatch`) and the key
   (`bad-public-key`, §4.2). The two key-agreement frames are plain JSON text frames on the relay; any other `t`
   before the key agreement is done: `bad-encoding`, except **[R2, P06R]** `{ "t": "abort" }` (exactly that member),
   which either side may send at any time and which ends the session for its receiver (`session-closed`).
2. S: `(ss, ct) = X-Wing.Encapsulate(ekPub)`. S → D: `{ "t": "encap", "ct": base64url(ct) }`.
3. D: `ss = X-Wing.Decapsulate(ekSk, ct)` (refusal: `decrypt-failed`), then erases `ekSk`; a second `encap` in the same
   session is refused (`decrypt-failed`).

### 34.3 Keys, SAS, messages

```
T    = SHA-256(lp8("flagship/qr-pipe/v3") ‖ lp8(channel) ‖ sid(16) ‖ ekPub(1216) ‖ ct(1120))
PRK  = HKDF-Extract-SHA256(salt = ASCII("flagship/qr-pipe/v3"), IKM = ss)
kDS  = HKDF-Expand-SHA256(PRK, ASCII("d2s") ‖ T, 32)
kSD  = HKDF-Expand-SHA256(PRK, ASCII("s2d") ‖ T, 32)
sas  = u32be(HKDF-Expand-SHA256(PRK, ASCII("sas") ‖ T, 4)) mod 1000000, shown as 6 digits with leading zeros
msg  = AES-256-GCM(k, nonce = 4 zero bytes ‖ u64be(counter), aad = T, utf8(canonicalJson(object)))
```

Encrypted frame on the relay: `{ "t": "box", "c": base64url(ciphertext ‖ tag) }`; D seals with `kDS`, S with `kSD`.
Frame text and decrypted objects are parsed duplicate-member-safe (§26.8); a frame's text is at most 512 KiB.

`counter` starts at 0 per direction and increases by 1 per message; a message out of order or repeated fails
(`decrypt-failed`). S authenticated D by the QR commitment (only D can decapsulate). D authenticates S by the SAS
comparison: a relay that substitutes `ct` shares a key with D but cannot know S's `ss`, so it cannot steer D's code
to S's. D sends no secret before the human confirms the SAS on D.

**[R2] Session rules (R-6, conditionally accepted).** The comparison is private and physical (both screens side by
side), with **one committed attempt per session**: the scanner encapsulates once and the displayer decapsulates once
(§34.2), and the code is compared on **both** devices. A mismatch, a "No" on either device, an interrupted relay or 10
minutes without completion ends the session on both sides; continuing needs a new QR (a new `ekPub`, `sid` and
commitment). Six digits give about one in a million chance of accidental agreement per independent blind attempt, and
bounded attempts keep it there. Counters: each direction's key is unique to the session (derived from `T`), delivery is
in order, a counter never resets under a live key, and a counter at `2^64 − 1` aborts the session. Each channel
(`enrol`, `voici-sign-in`, `call-handoff`, `remote`, `studio`) enforces the confirmation on the device that sends
secrets.

**[P06R, as built (2026-12-05)]** Every port (`qrPipeV3.ts`, webapp `lib/qrPipeV3.js`, Swift `QrPipeV3`, Kotlin
`QrPipeV3`) enforces these rules in its session objects: the displayer's key and the scanner's session
(`QrScanner`) each take **one** attempt (a refusal or a second attempt at the scanner is `session-closed`; a second
encapsulation at the displayer stays `decrypt-failed`); both carry `deadline = shown/scanned + 600000 ms` into the
keys, and past it key agreement or the channel answers `expired`. A channel (`QrSecureChannel`) is opened **once per
key set** (a second one is `session-closed`, so counters cannot restart under the same keys); any failed frame, a
received `abort`, a local `abort()` (a "No" on the SAS) or `close()` (completion) erases its keys, and every later
call is `session-closed`. Counters are unsigned 64-bit; `nonce(counter)` refuses `2^64 − 1` (`session-closed`). A
frame that may leave only after this side confirmed the SAS is sealed with `afterSas` and refused before
`confirmSas()`. Vectors `qr-pipe-v3` kinds `rule` (one fixed scenario per name, replayed by every port) and
`counter`.

### 34.4 Enrolment v3 (channel `enrol`; D = an admin device, S = the new device)

Every message below is an encrypted frame (§34.3); its plaintext object has exactly the fields shown (`bad-encoding`
otherwise; `t` unknown: `unsupported-version`).

1. S → D: `{ "t": "enrol-request", "record": §27.1, "requested": [permission], "label": string ≤ 64 }`
   (`requested` sorted, unique, non-empty, §28.4 grammar; `label` 1-64 UTF-8 bytes).
2. D → S: `{ "t": "enrol-challenge", "accountId", "challenge": hex 32 B, "ctUnlock": hex, "ctBackup"?: hex }`.
   (`ctBackup` present exactly when the record has `kemBackupPub`.)
3. S → D: `{ "t": "enrol-proof", "pop": sigObject, "kemConfirm": hex 32 B }` (§27.4, `transcript = T`; **[R2]**
   ~~`popCheckpoint`~~ deleted).
4. D shows: the device kind and label, the **fingerprint** (the first 8 bytes of `credId` as four groups of four
   lowercase hex digits; a display aid only, R-3), the custody label (disclosed, not a guarantee), the SAS, and each
   permission with its plain-language line. The admin may narrow the permissions. On confirm D, **[R2] holding a fresh
   receipt for its effective head (§26.7.5)**, signs a `change` hop adding the credential and publishes it by
   compare-and-set (§28.11).
5. D → S: `{ "t": "enrol-result", "genesisHash", "hops": [hop, …] (from genesis to the new head; at most 256, §26.8),
   "receipt": head receipt (§26.7) [R2, replaces "checkpoint"], "secrets": [ { "name", "seal" }, … ] [R2],
   "delivery": sigObject [P06R] }` where each seal is
   `hybridSeal(kemBackupPub, purpose "flagship/enrol-secret/v1", sender key id = D's credId (32) [R2: no padding],
   context [accountId(16), credId(32), u64be(umkEpoch), utf8(name)], plaintext = the secret (32 bytes))` and `name` is
   one of `directory-key`, `household-key`, `srk`, `thread-seed-root`, `umk`, `vault-root`, `visitor-root`, `wallet`
   (**[P06R]** the entries are sorted by name, unique, and carry the name in the clear; `srk` is the sub-root key of
   §26.3.1, delivered beside the UMK; §34.5 says which a credential may receive).
   **[P06R] `delivery`** is D's credential signature (§27.2, purpose `flagship/enrol-delivery/v1`) over
   `flagship/enrol-delivery/v1|<accountId>|<credId>|<version>|<stateHash>|<channel>|<secretsDigest>`, where
   `version`/`stateHash` name the state that added the credential, `channel` is the QR transcript `T` (hex), the
   recovery transaction id, or `none` on the recovery surface's postMessage path, and `secretsDigest = SHA-256(for
   each entry in order: lp8(name) ‖ SHA-256(seal))`. It authenticates D as the producer of exactly these seals for
   exactly this result, also outside the channel (finding 4, §31.5): the sender key id alone is a public label. ~~`subRoots` (one bundle), `wallet`, `umk` with
   `flagship/enrol-subroots/v1`, `enrol-wallet/v1`, `enrol-umk/v1`~~ are replaced by this one form, so each secret
   follows its own permission.
   S verifies the chain from `genesisHash` to the head (§28.3 codes) and the receipt (§26.7), computes the effective
   head, then refuses with `enrol-mismatch` when a seal's sender key id is not the credId of the credential that signed
   the last hop, when the effective head has no unexpired entry for its `credId` with its `recordHash`, when the entry's
   permissions are not a subset of `requested`, or when the set of secret names differs from exactly what §34.5 allows
   for the entry (missing or extra), **[P06R]** or when `delivery` is not that signer's valid signature over this
   result, these seals and S's own channel value. The receipt must make the effective head fresh (§26.7.3):
   `receipt-bad` when it does not verify, `auth-state-unknown` when it names a newer head, `auth-state-stale`
   otherwise. Opening a seal: `decrypt-failed`. D's own checks of S's proof are §27.4's. A
   longer chain than 256 hops: the result carries `hops` from the newest hop the receipt covers back as far as fits
   and S fetches the rest over the authenticated chain route before accepting.
6. The admin's confirmation (step 4) happens only after the SAS matched on both screens; D sends `enrol-challenge`
   only after it received `enrol-request`, and `enrol-result` only after `verifyEnrolmentProof` (§27.4) returned `ok`
   and the admin confirmed.
   **[P06R, as built]** The ports enforce the order in the challenge secret D keeps: `verifyEnrolProof` consumes it
   (the KEM secrets are erased; a second proof is `replayed`, §27.4 step 4), and `enrolResult` refuses unless that proof
   was `ok` (`enrol-mismatch`), refuses a second result for it (`replayed`), and refuses unless D's own receipt made its
   head fresh (`auth-state-stale`, §26.7.5). The result frame is sealed with the channel's `afterSas` rule.

**[P15, decided (orchestrator, 2026-12-05)]** The joining phone's request names `admin` (and `restore-unlock`) as its
ceiling, and that is accepted as built by P07/P08: the approver can grant only a subset of `requested` (step 5's check
stays), so "Make this an admin phone" works only because the phone asked for it; a phone that did not ask for `admin`
can never be made one in the same enrolment (the admin adds it later with a `change` hop). The admin's review starts at
member level (§34.4 P08 note), so naming `admin` in the request grants nothing by itself. After the result a phone
holding `use:directory` keeps its own sealed name at `.com` (`com.device-label`, §29.5), and every credential registers
its own push token on its first refresh (`com.push-token`); neither needs the approver.

**[P07, as built (2026-12-05)]** iOS: the phone joins as S (`EnrolJoinV3`) with its own credential
(`PhoneCredentialStore`, §27.3 label = the weaker half) and asks every `use:*` plus `admin`, `order:*`,
`restore-unlock`, `unlock:*` and `wallet`; an admin phone approves as D (`EnrolApproveV3`): the review shows the request
beside the code, the change is signed on a fresh receipt and, on `409 auth-state-conflict`, re-signed on the head that
won (at most three tries). The recovery window's "Add a device" also takes a `phone` request from the sealed channel
(orchestrator decision; the browser ceiling stays on app-origin messages) and seals UMK ‖ SRK to an admin phone.

**[P08, as built (2026-12-05)]** Android is the same (`core/pq/EnrolFlowsV3.kt`, `CredentialSession.kt`,
`QrRelayV3.kt`; `keystore/PhoneCredentialStore.kt`: four OS-RNG seeds wrapped together by an AES Keystore key in StrongBox
or the TEE, opening for a window after a strong biometric or the device credential, so the label is the probe's and
both halves share it). **Member level by default (orchestrator decision 2026-12-05, all three approvers):** a new
phone's request still names `admin` and `restore-unlock` (the granted set must be a subset of the requested set), but
the review starts with both off; the approver turns on "Make this an admin phone" to grant them, and only then are the
UMK and SRK sealed to it. iOS (`EnrolApproveV3.adminLevel`), Android (`EnrolApproveV3.ADMIN_LEVEL`) and the recovery
window (`recovery.js` `ADMIN_LEVEL`) carry the same pair.

### 34.5 Secret-by-permission matrix **[R2, finding 5]**

A credential receives a secret **only** if its entry in the effective head holds the permission in this table, and
only through the channels named. Nothing else is ever delivered to it.

| Secret | Permission that allows it | Kinds that may hold it | Delivered by |
|---|---|---|---|
| UMK | `admin` on kind `phone` | phone | enrolment (§34.4), rotation delivery (§33.2) |
| SRK (§26.3.1) **[P06R]** | `admin` on kind `phone` | phone | enrolment (§34.4, name `srk`), rotation delivery (§33.2) |
| visitor root | `use:apps` | phone, browser, key-surface | enrolment, re-delivery after a rotation |
| directory key | `use:directory` | phone, browser, key-surface | same |
| household key | `use:household` | phone, browser, key-surface | same |
| thread-seed root | `use:calls` | phone, browser, key-surface | same |
| vault root | `use:vault` | phone, browser, key-surface | same |
| wallet key | `wallet` | phone, browser, key-surface | same |
| any of the above, newly allowed by a widening `change` **[P28 follow-up]** | the widened permission | as above | grant delivery (§33.1) |
| its own unlock wrap (`S` for one server) | `unlock:<sid>`, `unlock:*`, `lease:<sid>` | phone, watch, browser, share, key-surface | `com.unlock-wraps-read` (§30.2) |
| a server-backup content key | `backup-open:<sid>` / `*` | phone, browser, key-surface | the backup's wrap (§31.3) |
| SWK, CGK, PBK | never delivered to a credential; derived by the UMK holders | — | — |

- **An unlock-only browser** (only `unlock:<sid>`) holds its own four keys and fetches its own boot-share wraps for the
  granted servers; it receives no sub-root, no wallet key and no UMK. It can answer start-up approvals and nothing else.
- Narrowly scoped service keys are delivered only for features granted explicitly; an app that needs one (for example
  a visitor key for one app) derives it on a device that holds `use:apps`, never sends the root.
- The admin's approval screen and the browser's own permission editor list each `use:*` with a plain line ("Sign in to
  your apps as you", "See your devices' names", …); the defaults for a new phone of the owner are all of them, for a
  new browser `use:apps`, `use:directory` and `wallet` (as P14 shipped) plus what the admin ticks.
- How access ends after delivery: §33.1.
- **[P06R, as built]** `enrolSecretsAllowed(kind, permissions)` (every port) returns exactly this table's names for an
  entry, sorted; the vectors' kind `matrix` pins it (an unlock-only browser, a watch and a share receive nothing).
- **[P14b, as built]** The webapp asks `order:apps`, `order:lifecycle`, `order:members`, `unlock:*`, `use:apps`,
  `use:directory` and `wallet` for a new browser (`BROWSER_REQUESTED`); the approver may untick any. A browser joins as S
  (webapp `lib/enrolJoin.js`); a browser never adds a device itself (no `admin`): "Add a device" in the webapp runs on the
  account's key surface as D (`rsFlows.js runAddDevice`, mode `#add`), which makes the QR key, decapsulates, shows the
  code with the request, confirms with the recovery passkey (WebAuthn challenge over the transaction id, which also names
  `T`) and seals every frame; the app origin only shows the QR the surface hands it (a v3 `enrol` link on the control
  apex) and carries frames between the surface window and the relay. A substituted QR or relay gives codes that differ
  on the two screens. The key surface enrols only `browser` credentials (ceiling); phones are added from an admin
  phone.

## 35. Custody interface

### 35.1 keyd

```
interface CustodyBackend {
  label(): "tpm" | "software" | "tee";
  seal(name: string, secret: Uint8Array): Promise<void>;        // name ∈ stk, stk-mldsa, boot, boot-mldsa, box-kem, lease-kem, k-boot
  unseal(name: string): Promise<Uint8Array>;
  sign?(name: string, purpose: string, payload: Uint8Array): Promise<Uint8Array>;   // for backends that keep keys inside
  attest?(): Promise<Uint8Array | null>;
}
```

- `tpm2`: sealed data objects under PolicyPCR (§19.4's PCR set, review N10 pending); resealed after an approved
  boot. `software`: files 0600 (on `/boot` for the boot-time seeds, on the encrypted root otherwise). `tee`: a
  placeholder whose every method throws `custody-unavailable` until implemented (fail closed).
- The label is carried in the `box-stk` binding and in the state's server entry (`custody`).

### 35.2 The TPM counter

On a TPM box keyd defines one NV index (counter type, owner-authorized, `TPMA_NV_COUNTER | TPMA_NV_AUTHREAD |
TPMA_NV_OWNERWRITE`) and increments it to the projection's `version` after writing a newer projection (TPM counters
only go up; keyd increments until equal). The premount reads it with tpm2-tools and refuses a projection whose
`version` is below it (`unlock-below-floor`). The NV index number is fixed by P05 and written to
`/boot/flagship-unlock-authority.tpm`.

**[R2]** The counter is a version floor only: it cannot tell two hashes at one version apart (the receipt and the
exact-agreement rule of §30.5 do that). Two more uses of the TPM: per-lease use counters for the lease verifier
(§30.9; one NV counter per lease slot, at most 4 slots, reused after a lease expires with its base recorded the same
way as the projection counter's) and the TPM `clock` as the box's elapsed clock (§26.7.4).

**[R2] Amendment (P17, accepted): the counter base.** A TPM 2.0 counter starts at the highest value any counter on that TPM has
reached, so it cannot equal a version. Defined as: the daemon (keyd has no devices) defines the counter
`0x01000f50`, increments it once, and records that value as `base` in a second index `0x01000f51` (ordinary, 8 bytes
big-endian, `TPMA_NV_OWNERREAD | TPMA_NV_OWNERWRITE | TPMA_NV_WRITEDEFINE`, written once then `tpm2_nvwritelock`,
so it stays locked until undefined, which needs owner authorization). After each newer projection it increments
until `counter − base ≥ version`. The premount reads both indices from the TPM and refuses a projection with
`version < counter − base` (`unlock-below-floor`). `/boot/flagship-unlock-authority.tpm` =
`{"v":1,"index":"0x01000f50","baseIndex":"0x01000f51","base":"<decimal>"}` is a hint only: the premount never takes
`base` from `/boot`, since whoever can edit `/boot` could raise it and replay an older projection. A counter found
without a base index (a define cut short) records its current value as the base.

### 35.3 Devices

§27.3. The approval screen (§34.4 step 4) shows the label; `policy.minCustody` can require a minimum per
permission; the default requires none, so nothing changes for the owner. **[R2]** The label is a disclosed attribute,
not a guarantee (finding 8): nothing in the protocol depends on it except the owner's own `minCustody` choice, and the
apps never say "protected by your fingerprint at each signature". The physical-device record of P44 (model, OS, the
exact key operation, the unlock fallback, software exposure) is what the packet reports, separated into observed
outcomes, reference vectors and pending work. The §26.3 wording "hardware-wrapped" for the UMK on admin phones means
the platform's key wraps the stored UMK; software-custody admin phones (O-1) hold it in software and are labelled so.

## 36. Tunnel hello v3 and routing authority (Q01 P34, B-13)

**What it closes.** D13's hello (a forged hello steals a name's routing, and with it TLS-ALPN-01 issuance) and, on `.com`,
the IRK-signed RCK registration.

### 36.1 The hello

Version 3 of the tunnel HELLO drops the two IRK-signed entitlements. The relay learns the account, the name and the STK
from `.com`'s registration of the server. The box signs one fresh statement with BOTH halves of its STK (keyd
`sign.hybrid`, purpose `flagship/tunnel-hello/v3`, hybrid only):

`flagship/tunnel-hello/v3|<serverId>|<stkEd25519PubHex>|<nonceHex>|<issuedAt>`

and sends `{version: 3, serverId, issuedAt, nonce, signature (hybrid, hex), binding}`. `binding` is the box's `box-stk`
binding (§9). Skew ±120 s; the nonce is not stored, so the skew bounds a replay.

**Binding commitment.** `.com` serves, on `GET /api/server/by-domain/<name>`, `stkBindingDigest` = SHA-256 of the ML-DSA key
of the verified `box-stk` binding it stores (null when none). The relay verifies the carried binding under the registered
STK, requires its ML-DSA key to hash to the digest, then verifies the signature with `verifyCriticalSignature`. A box
cannot swap in a key `.com` never saw, and a relay log needs 32 bytes per server. Order and codes (`hello-malformed`,
`hello-stale`, `hello-server-mismatch`, `hello-suite`, `hello-binding`, `hello-signature`) are the vectors'
(`packages/protocol/test-vectors/tunnel-hello-v3`, TS and Rust).

**Downgrade.** A server with a digest on file may not say v2 (`hybrid-required`). A server with none keeps v2 until it
publishes a binding. A relay that predates v3 answers "HELLO version must be 2" and the daemon falls back to v2.

**Mesh gap [open].** The Rust relay's mesh `LogDirectory` has no digest source, so there v3 is refused and v2 stays
accepted. Closing it needs a `box-binding` log entry kind holding the 32-byte digest.

### 36.2 RCK registration

`com.rck-register` (admin, sensitive) replaces the IRK / admin-root signed `RegisterRck` on a real account. The command's
`server` is `sha256("flagship/rck-server/v1|" + subdomain)` (`rckRegisterServerRef`), since a command's server id is 32-byte
hex and the server joins no state before it exists; `.com` recomputes it from the subdomain in the body, so a captured
command cannot name another. The account is the command's `accountId` and must own the subdomain's user zone.
A real account registers only by this command: `.com` refuses the IRK / admin-root signed request (403 `add-server-admin-only`); a demo
account keeps it. iOS, Android, the webapp (through the recovery window) and the live gym send the command; the switch
`COM_REQUIRE_COMMAND_AUTH` is gone (clean cutover, 2026-12-06).

### 36.3 Server creation by command

`com.server-create` (admin, sensitive) admits an AuthCode: the command names the label and commits to the exact code by
`authCodeDigest = sha256(authCodeCanonicalBytes)`; the account is the command's `accountId` and must own the code's username.
There is no IRK signature and no admin-root approval. The stored record, and the recipe and register request that carry the
code, hold 64 zero bytes in the signature field (`COMMAND_AUTH_CODE_SIGNATURE`). `/api/server/register` accepts that marker only
when the stored record holds the same marker (so only for a code a command admitted), checks the stored canonical bytes as before
and skips the IRK check and the admin-root pin (the recipe's `authPin` carries the creating credential's signature to the box).
`.com` refuses the IRK-signed issue on a real account (403 `add-server-admin-only`); a demo account keeps it. The `userPubKey` of the
code must equal the account's registered key, which for an account made on the recovery surface is its no-key marker
(`SHA-256("flagship/no-account-key/v1|" ‖ accountId)`, no key): the equality is the check, not Ed25519 validity.

### 36.4 Box without an entitlement bundle

A box whose keyd holds an ML-DSA key starts without the IRK-signed entitlement bundle (`FLAGSHIP_HYBRID_HELLO` not `0`): a bundle
on disk is kept only as the v2 fallback for a relay that predates v3, none is requested from the phone, and a missing or unusable
one is no longer fatal. Until the box's binding is on `.com` the tunnel client waits and retries.

### 36.5 DNS broker

The broker's `/rpc` (the 0.2 box-signed and IRK-signed requests) answers 410 when `RPC_RETIRED=1`, which `wrangler.toml` sets.
Nothing calls it: `.com`'s DNS-01 routes answer 410 and its issuance service uses `/service` with a shared secret. `set-target`
is signed by the RCK itself (a key an admin registered by command), is called by nothing in the repository, and is unchanged.

### 36.6 Not done

The Rust mesh `LogDirectory` has no digest source (needs a `box-binding` relay-log kind with its `.com` producer and vectors), so v3
is refused in mesh mode and v2 stays. Relay mesh links and the feed seal on X-Wing and hybrid relay blessings (D14) wait on B-8
and belong with P37. 

## 31. Box-to-box (Q01 P36, built 2026-12-06)

**B-17, peer-backup mail.** `flagship/pb-mail/v2` (`peerBackupMail.ts`): `0x02 ‖ enc(1120) ‖ nonce(12) ‖ AES-256-GCM`, keys
`HKDF(X-Wing.Encaps(holder key).ss, salt = mailboxId, "flagship/pb-mail/v2|req" / "|resp")`; the holder's `xPub` is the
1216-byte X-Wing key (2432 hex in the checkin, the PIK bind and the directory) and its secret a 32-byte seed. Version 1
is refused. The PIK binding of the holder's key and the checkin signature stay Ed25519 (a pool identity, not an
account credential; named for the reviewer). A holder and an owner on different releases cannot mail each other; bricks stay
and placement repairs as holders re-check in.

**B-19, key exchange.** A box offers another Flagship machine only `X25519MLKEM768` (`PEER_ECDH_CURVE`,
`outboundNet.ts`): the tunnel to the relay, sibling connections, the app-sync stream, peer calls (access sync, gossip, app-sync
peer), the LAN-direct copy fetch. A peer that cannot do it fails the handshake; there is no classical fallback and no opt-out
(through an outbound proxy the curve still applies: `ecdhCurve` is passed to the TLS wrap). Everything that is not a Flagship
machine (AI providers, registries) keeps Node's defaults. Listeners stay mixed: browsers and visitors share :443. A relay
that does not offer the hybrid group refuses a box now: the Rust relay (rustls) and Node 24 do. **App-sync hello:** hybrid
(Ed25519 + ML-DSA-65 under keyd's `flagship/app-sync-hello/v1`), checked against the caller's keys in the account's own head
(`stkEd ‖ stkMldsa`), never `.com`'s directory; a box without the ML-DSA key cannot sync (it already could not be crowned).
**Open (B-19b):** the app-copy hello and the `lan-hint` are still STK Ed25519.


### 36.7 Who sends the create commands (2026-12-06)

**Phones.** One create: the phone signs `com.server-create` and `com.rck-register` with its own credential (`admin`), sends them,
then reserves the slot and signs the account pin (§28.12), all in the create's one unlock. The order matters only in that every
command is signed on `.com`'s current head (a lower `authVersion` is `signer-stale-state`): the commands go first on iOS, the slot
first on Android (whose registration runs after the recipe is minted). The recipe's AuthCode and the blob carry the 64-zero-byte
marker; the blob keeps its IRK signature.

**Browsers.** A browser holds no `admin`, so ONE recovery-window passkey confirmation (`#create`, `rsFlows.js runServerCreate`) signs
the slot change, the pin and both commands on the new head; the app origin sends `{ name, serial, delegatedPubKey, issuedAt,
expiresAt, unlockMode, joinKey (public halves of the key derived from the recipe's enrolment secret), rckPub }` and receives the pin
and the two commands (valid four minutes, one exact code and one routing key). The window rebuilds the AuthCode from the account it
holds, so the page chooses the label, the box's keys and the unlock mode and nothing about whose account it is; it refuses a
domain outside `<name>.<account>.<services apex>`, a recipe over 24 hours, a start more than five minutes off, and any request the
user did not confirm.

**Open (reviewer/owner): an IRK-less recipe.** An account made on the recovery surface has no account key, so the recipe's
`userPubKey` is the marker and both signatures are 64 zero bytes. Studio (Mac, Windows, the engine copy) and `verifyInstallBlob` check
the blob signature under `userPubKey`, so they refuse such a recipe until a rule says how it is authenticated. A plain "skip a zero
signature" loses what the signature protects (`registrationUrl`, `bootUnlockMode`, `diskEncryption`, the installer ref); the pin
signs none of them. Candidate: the pin's credential signs a digest of the blob (a pin field, vectors in four ports).

## 37. Push seal, adapter vetting keys, Vault control keys (Q01 P39, built 2026-12-06)

**B-15, push inner seal.** `flagship/push-seal/v1` (`pushSeal.ts`): `sealPushPayload(recipientPub, tokenId, payload, issuedAt)` is
the shared X-Wing seal (`hybridSeal`, envelope v2) with the token id as context, so a payload cannot be replayed to another
registration; the envelope is the header plus `enc(1120)` plus AES-256-GCM, about 1.2 KB over the payload (at most 2048 bytes),
inside APNs' 4096. A registration's `pushX25519Pub` is now the 1216-byte X-Wing key (name kept on the wire). `.com` accepts
a 64-hex legacy key too (`com.push-token` field type `push-key`) because the store builds before 0.5 register 32 random bytes
nothing ever sealed to; `sealPushPayload` refuses such a key. The webapp registers an X-Wing key (integrated shell v333). **Open:** iOS and
Android registration and the unseal on the device (P19/P20); until then payloads stay content-free.

**B-16, adapter attestation and index signatures.** A pinned vetting key is a hybrid Ed25519 + ML-DSA-65 key (3968 hex): the box's
`release/adapter-vetting-keys.json` parser refuses a classical key, `signerPubHex` carries the hybrid public key, and
attestations and indexes are signed `hybridSign(…, "flagship/adapter-attestation/v1" | "flagship/adapter-index/v1")` and checked
with `hybridVerify` (both halves). The protocol verifier still accepts a 64-hex pin for the old vectors, but no release pins one.
`.com`'s secret `ADAPTER_ATTESTATION_SIGNING_KEY` is now 128 hex (Ed25519 seed then ML-DSA seed); a 64-hex value attests nothing.
The pin list is empty today, so no adapter lookup was ever on: nothing needs migrating. Publisher keys for `eff.app-install`
were not found as a separate signature in this tree (the install effect is gated by the owner's command, §28).

**B-18, Vault control keys.** An owner or writer key is a legacy Ed25519 key (64 hex, 128-hex signatures) or a hybrid key (3968
hex, 6746-hex signatures); the key's length says which and a signature of the other form never verifies
(`vault.ts`: `verify` per purpose tag, `HybridVaultSigner`). `deriveVaultOwnerHybridKey(umk)` derives the hybrid owner key from the
UMK (`flagship/vault-owner-key/v2`, 64 bytes, independent of the v1 key). A hybrid writer is stored and revoked by its SHA-256
(`vaultWriterId`), so `writer-revoke`'s 128-character `arg` still fits. `.com` refuses a legacy key with 403 `classical-key` once
`VAULT_REQUIRE_HYBRID=1`. The Vault writer key is hybrid and independent of the STK (owner, 2026-12-06), so the
Vault API receives no box identity. TypeScript and Rust keyd persist a 32-byte random `vault-writer.key` in their
private state directory and derive independent Ed25519 and ML-DSA seeds by HKDF-SHA-256 with empty salt and the
labels `flagship/keyd/vault-writer-ed/v1` and `flagship/keyd/vault-writer-mldsa/v1`. The daemon receives the public
key from `vault.public` and requests typed signatures from `vault.sign`; the latter refuses download, writer
revocation and out-of-schema requests. The keyd reset discards the seed. A pre-release box with a daemon-held writer
must get an owner-signed grant for its keyd writer before it can upload again. Its vault id, slot and archives stay
intact. **Open (P19/P20):** the phones and the webapp still derive and sign the
legacy owner key; flip `VAULT_REQUIRE_HYBRID` after they sign hybrid, and they must accept a 3968-hex `writerPub` from the box.
The plan wording "owner becomes a credential" (the owner key chained through the account's credential records, checked by
`.com`) is NOT built: the owner key stays a UMK-derived key opened first-wins, now hybrid-capable.


### 37.1 Vault v3: approved revocation and compromise semantics (2026-12-07; not activated)

This is the 0.5 target, superseding B-18's account-linked/first-wins owner path above. Owner identity is
per Vault, authenticated with the genesis through private pairing; no account credential or registered
box attestation accompanies Vault operations to `.com`. Writer keys remain independent of the STK.
The current v3 implementations are protocol/storage prototypes, not a deployed Vault protocol.

An ordinary `retire-writer` changes only the immutable grant ID. Re-admission of the same key is
allowed under a new grant ID, with a new pairing-bound possession proof for the exact permissions,
Vault/genesis, predecessor head and owner challenge. Reusing the old enrollment proof fails. It does
not establish exclusive custody of a key. The UI must explicitly identify grant-only withdrawal;
a generic lost/compromised-box revoke must permanently retire the key.

`retire-writer-key` is owner-authorized, permanently records the canonical hybrid writer key and
retires every matching grant. `replace-compromised-writer` atomically retires it and enrolls a
successor with owner authorization and possession proof. Reusing either exposed public component
is refused; a changed generation number alone cannot prove fresh material. Tombstones survive
ordinary owner rotation and signed-history recovery. A compromised writer cannot nominate its
replacement. TS/Rust keyd now prepare an independent OS-random seed per
`(vaultId, generation, preparationId)`, with durable atomic create and retry. `preparationId` is the
owner’s fresh unpredictable challenge, and replacement proof requires exact challenge equality. A new
ceremony must use a new challenge: a generation number alone could select old material from an exposed
backup. Both hybrid components derive from this independent seed with separate algorithm contexts.
The purpose-separated replacement proof binds the old key and fingerprint, old/new generations and
the complete enrollment transcript. Authenticated pairing on a trusted/remediated box and actual client
adoption remain required; public proof does not prove good entropy or exclusive custody.
Master/derivation-root compromise requires independent secret material. Owner compromise first uses
the independently committed recovery authority; ordinary owner rotation is not compromise recovery.

The v3 write signature purpose is `flagship/vault-write/v3`, with canonical fields in this order:

```
flagship/vault-write/v3|vaultId|genesisDigest|grantId|headDigest|writerPub|permissionsDigest|operationId|op|target|payloadDigest|issuedAt
```

IDs are lowercase 16-byte hex, digests lowercase 32-byte hex, and the writer key is the pinned hybrid
suite. Targets are nonempty UTF-8, at most 1024 bytes, with no control character or `|`. Operations
are upload-start/part/complete/abort and delete. Both signatures cover every field. TS/Rust keyd's
`vault.sign.v3` construct that transcript themselves, refusing the former v1-shaped v3 arguments.
The explicit legacy RPC remains separate until the clean cutover; it cannot authorize a v3 write.

`SqliteVaultAuthorityLedger` is a private trusted-store prototype. Its transaction checks the exact
local authority head against an independently authenticated fresh checkpoint, verifies the grant
and write signature, actual permissions policy and payload digest, then commits SQL effects and a
per-Vault operation-ID receipt together. A prior receipt is checked only AFTER current authorization;
it cannot resurrect G1 after G2 exists. Concurrent revocation wins when it commits first. Remote
S3 effects/presigned URLs require a separate durable workflow; they cannot run inside the SQL effect
callback. The trusted-head callback is a host boundary, not a supplied HTTP field or serving cache.

`VaultWriterPermissionsV3` is a closed document `{version:3, slot, operations}`. The slot is lowercase
16-byte hex; operations are a nonempty unique subset of the five write operations. Canonical bytes are
`flagship/vault-writer-permissions/v3|slot|alphabetically-sorted-comma-separated-operations`.
The enrollment’s `permissionsDigest` commits its SHA-256; owner approval therefore authenticates the
document. The private ledger requires and persists it atomically with enrollment/replacement and
signed history. Writes must name an exact `slot/object` pair of lowercase 16-byte hex IDs in the
granted slot and an allowed operation. Unknown fields, absent policies and substituted restore
policies refuse access. Provider lifecycle, entitlement and capacity checks remain separate and
mandatory. An exact authorized retry returns its committed receipt before rerunning mutable provider
policy; a revoked/stale grant never reaches receipt lookup.

Authority-history recovery verifies every signed transition from the paired genesis and requires
an independently fresh final head. It rejects a stale prefix or withheld head and never imports a
bare materialized snapshot. History-only recovery retains a durable write fence: it is not recovery
of operation receipts or their SQL/remote effects. Complete operation/effect replay, production host
isolation/fencing, nonce-bound freshness transport, actual object paths,
client enrollment/recovery and independent cross-port vectors before activation.

Object admission (`SqliteVaultObjectIntents`) is a private SQL apply callback. Its private dispatch coordinators require recovery barriers before provider effects/output; no production host supplies these yet.
`VaultObjectPayloadV3` is closed and canonical JSON, binding the exact operation and upload-start ID.
Starts commit padded byte count and part size; parts commit their index, byte count and SHA-256; completion commits the ciphertext length, ordered
`{etag,bytes,sha256}` manifest and `flagship/vault-ciphertext/v3` content root;
abort/delete name the exact upload generation. Validate 5 TiB object, 5 GiB part and 10,000-part ceilings,
with 64 MiB padding and a 1 MiB payload ceiling. Provider keys are immutable:
`v3/vaultId/genesisDigest/slot/object/uploadStartOperationId`.
Reservation, queue entry and write receipt share the admission transaction. A target with pending work
refuses competing changes; cleanup always addresses an exact generation. The stable result is
`{status:"pending",operationId}`, not a claim of remote completion. Final content admission freezes original grant/head and the exact manifest atomically with its receipt.
The revocation hook retires unadmitted generations and durably queues cancellation/cleanup; previously
admitted finalizations survive. G2 cannot revive a retired generation. Private dispatch/reconciliation and repeated revoked-upload cleanup now exist with local tests. Production dispatch,
full effect restore and real provider acceptance remain open. Never dispatch restored intents
without trusted recovery/fencing or publish capabilities without current authority.

The ordering point is final content admission, not upload start or part URL issuance. Residual part PUTs
are accepted for 0.5, with short bounded capabilities and immutable generations. They may never alter
authenticated reader-visible content. A finalizer may finish only a previously admitted frozen operation
after revocation; it cannot grant a new completion authorization. Provider checksum enforcement and
late-replacement crash tests remain mandatory before activation.

The S3 adapter now supports `createBoundMultipart` with a SigV4-signed
`x-amz-meta-flagship-v3` digest and authenticated `headBoundObject`. Bound creation selects SHA-256
COMPOSITE checksums. Part URLs sign Content-Length and SHA-256 and are capped at 300 seconds;
completion sends each frozen part checksum. `completeVaultBoundMultipart` validates the signed content
root, then requires exact binding, byte count and composite SHA-256 from checksum-enabled HEAD before
accepting an existing object or a completion result. The composite value is SHA-256 over concatenated
raw part SHA-256 digests, base64 encoded with the part-count suffix. A lost response/NoSuchUpload alone is not success; absent or mismatched metadata
keeps completion unacknowledged. This helper assumes the protected host has durably selected a unique
upload ID at the immutable key. Lost-create reconciliation, orphan cleanup and fenced dispatch now have private coordinators; actual recovery barriers and a real configured-provider proof remain open; do not infer activation or complete recovery from these provider primitives.

The private object store now durably claims each generation’s create exactly once. Only the first
claim returns `dispatch-once`; all later claims, including after restart, return `recover-only`.
Commit the marker AND pass the independent recovery barrier before sending the POST. A crash before
POST can leave a generation that must be abandoned rather than retried at the same key. Recover an
upload ID only from a trusted exact-key listing; never accept a client-provided ID. Selection and the
start result commit atomically. A revocation winning during the provider call keeps a late discovered
ID for cleanup and never publishes it as active. Bounded listings, private dispatch and abandonment are implemented. Production independent recovery acknowledgment and actual client output authorization remain open.

The current private coordinators now implement bounded exact-key upload-ID recovery, once-only
create claims, abandonment tombstones, repeated/fair cleanup and frozen-content finalization. Original
writer signatures/payloads are retained atomically with admission and reverified against the historical
owner chain through the current trusted head. A finalizer checks original start/key/binding, selected
upload ID and the exact frozen content, then stages a private writer-authenticated manifest. Publication
acknowledgment precedes atomic release of manifest, object state and result. Cleanup retains known
IDs and byte debt across empty listings and cannot touch admitted finalizations or replacement keys.
These remain private prototypes with required barrier callbacks: the actual protected Worker,
independent Vault journal/fence, nonce-bound client witness, quota/debt resolution, full effect restore,
part-capability dispatcher and shipping clients are not wired. Do not activate them from local test success.

Acceptance: capture G1 write/proof; retire G1; admit K as G2. Captured artifacts fail, freshly signed
G2 writes within scope succeed. Retire K for compromise, rotate owner and recover: K remains ineligible
under every grant ID. Lost freshness or incomplete write recovery holds writes.

Vault v3 private resource limits (`69c8f4447`) are explicit trusted per-Vault policy, never a client-supplied quota. New starts reserve bytes and upload-generation count in the admission transaction. Count stored/pending objects plus retired physical-byte debt exactly once; abandonment and revocation do not free it. Capability staging atomically reserves count and declared part bytes through its fixed expiry, including unreleased/revoked URLs. Exact retries do not reserve twice. Missing/invalid policy holds new work, while already-admitted finalization and cleanup remain possible. The budget table belongs in full operation/effect recovery. Actual entitlement policy, production limits and provider-proof debt retirement remain open. This bounds simultaneous capabilities/reserved capacity, not repeated PUT bandwidth or the duration of in-flight traffic.
