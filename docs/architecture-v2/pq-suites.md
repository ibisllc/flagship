# Architecture v2: hybrid post-quantum suites

> **Status: draft — pending Q01 external cryptographic review.** Milestone 1
> (§9-§10) pilots the hybrid signature on the box: keyd signs with it, `.com`
> verifies it through the critical-signature gate, and the webapp pins the
> box's ML-DSA key. Strict is enforced only where an installation's stored
> policy says so; no deployed installation has such a row. The encodings may
> still change. A deployed v1 byte string never changes because of this
> document (`IMPLEMENTATION-PLAN.md` §6.4).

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
