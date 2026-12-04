# Post-quantum vouchers: research and recommendation

Status: research, 2026-12-04; the §8 mitigations are built (see §8). Feeds `docs/runbooks/0.5-RESUME.md` §13 item 6.

Owner decision (2026-12-04): payments ship in 0.5 with the existing RFC 9474 blind-RSA vouchers. This page answers
the follow-up question: how do the vouchers become post-quantum (PQ) safe, and what do we do until then?

Read with: `docs/anonymous-vouchers.md`, `docs/payments-privacy-and-rails.md` (§3.4, §5, and the "configurable
feature rights" plan at the top), `docs/architecture-v2/pq-suites.md`, `docs/runbooks/workers-cpu-budget.md`.

## 1. Recommendation

1. **Ship 0.5 on blind RSA, recorded as a narrow §13 exception for issuer authenticity only.** No PQ blind signature
   or PQ anonymous token is standardized, audited, or available in TypeScript, Swift or Kotlin (section 4). The
   privacy half is already quantum-proof: blind RSA's unlinkability is information-theoretic. Only forgery
   (minting value) is exposed, and only to an attacker with a quantum computer able to factor our RSA-3072 key.
2. **Add mitigations that work against any forger in 0.5.** The main one is a per-key **supply ceiling**: `.com`
   never accepts more spends under a key than it signed under that key. It alarms near the ceiling and freezes the
   key at it. Add a spend-rate alarm, keep keys separate per purpose, and run the OHTTP gateway on a PQ KEM
   (section 3). With these, a forger who factors a key can at most take that key's unspent float before the freeze.
   They cannot mint without limit.
3. **Do not add a non-blind "PQ-signed purchase receipt" to redemption.** It either links the purchase to the
   spend, breaking the product's one promise, or it does not stop forgery (section 3.5). A hybrid works only if
   the PQ half is also blind.
4. **Target design: voucher v2 = blind RSA AND a PQ blind signature over the same nonce.** Hybridise the issuer,
   the same way `pq-suites.md` hybridises Ed25519 with ML-DSA-65: forging needs both broken. The leading PQ family
   today is VOLE-in-the-head over a multivariate trapdoor (PoMFRIT with MAYO or UOV). It sends under 1 KB at issue
   and 4 to 7 KB at spend, and Cloudflare and IBM are working on it. The lattice BLNS scheme (22 KB, standard
   assumptions, peer-reviewed at CCS 2023) is the fallback. Neither is ready (section 4), so v2 is gated by the
   triggers in section 7.
5. **Migrate by exchange, not by trust.** When v2 is ready, wallets swap each v1 voucher one for one, blind, over
   OHTTP, and v1 keys stop signing. Unspent balances carry over and the exchange cannot be linked to the purchase.
   v1 acceptance then shrinks to the supply ceiling. Value nobody claimed is preserved under an explicit,
   owner-approved claim path (section 6).

## 2. What we have today

- `packages/protocol/src/blindRsa.ts`: RFC 9474 RSABSSA-SHA384-PSS-Randomized, pure BigInt, the same code on the
  box, in the Worker and in tests. `voucher.ts`: a voucher is `{k, p (32 B prefix), n (32 B nonce), s (PSS
  signature)}`. The nullifier is `SHA-256("flagship/voucher-nullifier/v1|" + k + "|" + n)`.
- Keys: `scripts/voucher-key.mjs` defaults to **RSA-3072**, signs for 1 year and is accepted for 6 years
  (gift-card law). The keys are in the `VOUCHER_SIGNING_KEYS` secret.
- Who uses blind RSA: the $1 vouchers (`blindVouchers.ts`, `voucherRails.ts`, `voucherBatch.ts`,
  `voucherLink.ts`), Vault included-space grants (`vault.ts`, separate keys) and peer-backup space tokens
  (`peerBackupNetwork.ts`). The clients verify offline: `apps/web/public/webapp/lib/vouchers.js` and
  `voucherLink.js`, `FlagshipCore/Vouchers.swift`, Android `core/payments/Vouchers.kt`.
- `.com` is both the issuer and the verifier. Clients verify too, but only to reject damaged or foreign vouchers
  before adding them to a wallet (`planVoucherLinkImport`). Nothing outside Flagship has to verify a voucher.
- Size: one 3072-bit voucher is about 450 bytes raw. A voucher link carries up to 30 of them, about 13,000
  characters at 2048 bits (more at 3072), under the 32,768-character limit.
- D1: `voucher_nullifiers (nullifier, key_id, spent_day)` and `voucher_payments (payment_hash, rail, units,
  key_id, blinded_hash, day, state)`. Together these already give "signed per key" and "spent per key" without any
  account.

## 3. What a quantum attacker can and cannot do to blind RSA

Assume a cryptographically relevant quantum computer (CRQC) that runs Shor's algorithm on a 3072-bit modulus.
Gidney (2025) estimates RSA-2048 at under a million noisy qubits and under a week. 3072 costs more, but not by
orders of magnitude. NIST IR 8547 (draft) plans to deprecate RSA in 2030 and disallow it in 2035.

### 3.1 Cannot
- **Link an issuance to a spend.** For every message, every blinding factor is equally likely, so the blinded
  value the issuer saw is statistically independent of the unblinded voucher. This holds against unbounded
  attackers, quantum or not, and for transcripts recorded today and analysed later. It is the RFC 9474 / Privacy
  Pass property, and the May 2026 Privacy Pass interim minutes restate it for Blind RSA.
- **Spend someone else's voucher.** That needs the nonce, which only the holder's wallet has (sealed under a UMK
  key with AES-256-GCM, symmetric, which quantum attacks do not break).
- **Double-spend.** The nullifier primary key does not depend on RSA.
- **Change another account's plan or forge an entitlement.** Rights after redemption are a CA-signed
  `plan-attestation`. Under the 0.5 PQ gate that statement is hybrid Ed25519 + ML-DSA-65. A forger can only buy
  rights for accounts they choose to pay for.
- **Link Vault to the account.** Same blindness argument, separate keys.

### 3.2 Can
- **Mint value.** From the public key `(n, e)` they recover `d` and sign any nonce. Each forged voucher is fresh
  with a new nullifier, so `.com` accepts it until it runs out of plan time to sell. That means free plans,
  renames, dibs and marketplace credit for any account. **Forged vouchers look exactly like real ones**, so we
  cannot tell which spends were forged.
- **Mint Vault included-space grants and peer-backup space tokens** under those keys: free storage capacity, not
  access to anyone's data. Owner and writer checks stay at the Vault endpoints.
- **Do it under any key `.com` still accepts.** Old keys stay accepted for 6 years. Shortening the issue window
  does not shrink this exposure; shortening the accept window does.
- **Read old traffic whose key exchange was classical** (harvest now, decrypt later), unless the transport is PQ.
  The OHTTP redeem body names the voucher and the account. Reading it later links an account to its nullifiers
  but not to the purchase, which is still blind. Real HTTPS spend paths and the OHTTP gateway's HPKE suite should
  use X-Wing or ML-KEM. This is transport work, not voucher work, and §13 item 5 covers it.

### 3.3 Interim mitigations, ranked

| Mitigation | What it bounds | Cost | Verdict |
|---|---|---|---|
| **Supply ceiling per key**: refuse a spend when `count(nullifiers, key) ≥ sum(units signed, key)`; alarm at 90 %; freeze the key at 100 %. Count every signing (rails, admin comp, gym test issue, org batches) in `voucher_payments` or a sibling per-key counter. | A forger's total take per key is at most the outstanding float, and the forgery becomes visible: honest late spenders hit the ceiling and we see it. | One D1 counter per key, read in the same batch as the nullifier insert. No privacy cost: both numbers are per key and contain no account. | **Do in 0.5.** It is the only measure that stops minting without limit, against any forger. |
| **Spend-rate alarm**: per key, per UTC day, compare spends with a rolling baseline and the remaining float; page the owner above a threshold. | Detects a fast drain before the ceiling. | A cron over `voucher_nullifiers` grouped by `key_id, spent_day`. No new data. | **Do in 0.5.** Alarm only, no automatic refusal: a launch-week spike is real. |
| **Separate keys per purpose** (vouchers, Vault grants, peer-backup tokens, gym) | One factored key never mints across purposes. | Already the case; keep it a rule. | **Keep.** |
| **Shorter accept window / per-epoch keys** | Shrinks the float any one key exposes. | Each extra key splits the anonymity set (a key dates the purchase), and acceptance below 5 years breaks gift-card law unless an exchange is offered. | **Keep 1-year issue keys until volume is high.** Get the time limit from the v2 exchange, not from expiry. |
| **Bigger modulus (RSA-4096 for new keys)** | Raises the quantum cost slightly. | Bigger vouchers and links (about 512 B of signature), and slower BigInt signing in the Worker. | Optional. It does not change the answer. |
| **Redemption-side anomaly rules** (one voucher per spend request, the existing 35-day pay-ahead refusal, per-account plan caps) | Limits how fast forged value turns into service per account. | Exists today. | Keep. A forger can spread over many accounts. |
| **PQ-signed purchase receipt required at redemption** | See 3.5. | | **Reject in this form.** |

### 3.4 What the supply ceiling does not do
It does not tell honest spends from forged ones. Once a key is frozen, the honest holders still holding vouchers
under it are refused. Those holders are owed. Section 6 covers them. The ceiling turns "unlimited minting" into
"a bounded theft from the float that we can see", which is the most any classical scheme can promise against a
CRQC.

### 3.5 Why a non-blind PQ receipt does not work
The receipt must be something `.com` signs at purchase and checks at spend.
- If `.com` sees the receipt's content at both events, that content links them (a receipt id, a hash of the
  order, a commitment it saw). This is exactly what blinding prevents.
- If many buyers share the receipt (an "epoch pass" with no id), it is a public bearer value, and a forger holds
  one too.

So the PQ component has to be blind as well. That makes it a PQ blind signature, which is the problem we started
with. The one exception: the receipt binds to the box or account at redemption rather than to the purchase.
That is the account-bound entitlement, which already exists and does not stop minting.

## 4. Candidates (survey, late 2026)

Requirements key. **U**: unlinkability between issuance and spend. **T**: transferable unspent value (gifts). **S**:
single spend. **A**: issuer authenticity (PQ unforgeability). **R**: account-bound rights after redemption. **V**:
vault/account separation. **Q**: small enough for QR codes and wallets. **W**: verifiable in a Worker. **L**:
TypeScript, Swift and Kotlin feasible. S, T, R and V come from the design around any blind token (nullifier
table, bearer wallet, CA-signed hybrid entitlement, separate keys). They hold for every row unless stated, so the
table scores U, A, Q, W and L.

| # | Candidate | Maturity | Sizes / cost | Libraries | U | A (PQ) | Q | W | L |
|---|---|---|---|---|---|---|---|---|---|
| 0 | **Blind RSA, RFC 9474** (today) | RFC; Privacy Pass (RFC 9578) in production at Apple and Cloudflare for years | ~0.4-0.5 KB voucher; verify is one modexp with e=65537 | ours in TS/Swift/Kotlin; swift-crypto `_RSA.BlindSigning`; Rust `blind-rsa-signatures`; Cloudflare TS/Go | **yes, information-theoretic** | **no** | yes | yes | yes |
| 1 | **BLNS**, Beullens, Lyubashevsky, Nguyen, Seiler, CCS 2023 (ePrint 2023/077) | peer-reviewed; standard lattice assumptions (M-SIS/M-LWE/NTRU), ROM; no standard, no audit, no production | 22 KB signature, ~60 KB transcript | research code only | yes (per paper) | yes | **no** (22 KB a voucher; 30 in a link is impossible) | likely (lattice verify is fast natively; no JS) | no |
| 1b | BLNS **keyed-verification** variant (same paper) | sketch; the authors say the issuance protocol's efficiency needs more work | **48-byte** token; issuer = verifier | none | per paper | yes | yes | yes | no |
| 2 | **del Pino-Katsumata**, CRYPTO 2022 | peer-reviewed, standard assumptions | ~100 KB | research code | yes | yes | no | ? | no |
| 3 | **Blind UOV / Wave** via commit-append-and-prove (MPC-in-the-head), Bouillaguet et al., IEEE S&P 2026 (ePrint 2025/895) | accepted at a top venue; generic compiler from any hash-and-sign; UOV in NIST round 3 | 3.8-11 KB (UOV) | none public | yes (by design) | yes, if UOV holds | borderline (wallet must hold the proof or re-prove) | ? | no |
| 4 | **PoMFRIT**: VOLE-in-the-head + MAYO, Baum, Beckmann, Beullens, Mukherjee, Rechberger (ePrint 2026/109; USENIX Security 2026) | preprint plus venue; Cloudflare's Nov 2026 "VOLE-MOLE" post builds on it (UOV variant) and says it still needs proofs and more UOV cryptanalysis | issuance **0.45 KB**; shown signature 6.7 KB (MAYO) / **4.3 KB** (UOV); showing <76 ms; UOV public key 46.6 KB | research implementations; none in our languages | yes | yes, if MAYO/UOV hold | **yes**: the wallet keeps the small issued credential and proves at spend | likely (hash-heavy verify, a few ms natively) | no |
| 5 | **ML-DSA + VOLE-in-the-head**, Baum and Beckmann (ePrint 2026/2473) | preprint, Oct 2026; the issuer runs unmodified **FIPS 204 ML-DSA** | **~1 MB** blind signature; <1 s to make, ~0.5 s to verify | none | yes | yes, from ML-DSA EUF-CMA plus the proof system | no | no (0.5 s verify, 1 MB body) | no |
| 6 | **zkDilithium Privacy Pass**, Policharla, Westerbaan, Faz-Hernández, Wood (ePrint 2023/414, Cloudflare) | research prototype | 85-175 KB tokens, 0.3-5 s to make | Cloudflare research code | yes | yes | no | no | no |
| 7 | **Generic ZK over hashes** (Longfellow: Ligero + sumcheck, `draft-google-cfrg-libzk-03`, Sept 2026) proving "I hold an ML-DSA signature on a hidden commitment" | CFRG individual draft; only SHA-256 is assumed; Google wallet use for mdoc age proofs | proving ML-DSA-44 possession ~858 ms on an M4 (IETF 126 slides); proofs far larger than a QR code | C++ library, wallet integrations | yes | yes (hash plus ML-DSA) | no | heavy | no |
| 8 | **PQ OPRF tokens** (privately verifiable: token = nonce + PRF_k(nonce)), e.g. LeOPaRd (ePrint 2024/1615), lattice VOPRF (ePrint 2026/2010), Pool (ePrint 2025/1816) | research; no IETF PQ OPRF | token **64 B**; issuance 12-138 KB per token, LeOPaRd's generation reportedly minutes; Pool is semi-honest only | none | yes (computational) | yes | **yes** (token) | issuance heavy | no |
| 9 | IETF ARC / ACT (`draft-ietf-privacypass-arc-*`, `draft-schlesinger-privacypass-act`) | WG and individual drafts | small | several | **no under quantum**: the May 2026 interim says a CRQC links ARC presentations through the DY-PRF tag | **no** (elliptic curves) | yes | yes | partly |

Other notes from the survey:
- **The IETF has no PQ token type.** The privacypass WG treats Blind RSA and VOPRF as "PQ-unlinkable but forgeable".
  The May 2026 interim discussed PQ replacements for ARC's PRF (Legendre PRF, Poseidon-in-ZK, KZG/UHF) with no
  milestone. PACT lists PQ security as a goal with no construction yet.
- **NIST additional signatures.** Round 3 (announced 2026) keeps FAEST, MAYO, MQOM, QR-UOV, SDitH, SNOVA, SQIsign
  and UOV. NIST expects at least two more years and probably another round before standardizing a multivariate
  scheme. HAWK withdrew in July 2026 after an attack was reported. That is a reminder that young trapdoors break,
  and the reason the v2 design below is a hybrid.
- **Hybrid blind signatures** have no published combiner. RFC 9955 (hybrid signature spectrums) covers ordinary
  signatures only. Section 5 gives the construction we would use. It needs Q01 review like every composed
  protocol in `pq-suites.md`.

**Conclusion of the survey:** nothing meets A (PQ) and L together today. The schemes that meet A and Q are 1b, 4
and 8. All are research artifacts without independent implementations or audits, and two rest on young
multivariate assumptions. Under §13 item 2 this makes issuer authenticity a "technically unavoidable and
evidenced" exception for 0.5, and unlinkability is not part of the exception. The evidence is this page. The
retest trigger is section 7.

## 5. Target design: voucher v2 (hybrid issuer)

When a candidate qualifies (section 7):
- **Voucher v2** = `{k1 (RSA key id), k2 (PQ key id), p, n, s1 (RSA-PSS), s2 (PQ blind signature or the issued
  PQ credential)}`, both over `"flagship/voucher/v2|" || n`. Nullifier: `SHA-256("flagship/voucher-nullifier/v2|"
  + k1 + "|" + k2 + "|" + n)`. `.com` accepts only if **both** verify.
- **Forgery** needs breaking both RSA and the PQ scheme. If a young PQ trapdoor breaks classically (HAWK), RSA
  still protects us. After Q-day the PQ half does.
- **Unlinkability** becomes the *weaker* of the two halves. RSA's is information-theoretic. The PQ half's
  blindness is statistical or computational, depending on the scheme. **A hybrid can lower our privacy floor from
  information-theoretic to computational-PQ.** Prefer a PQ scheme whose blindness is statistical. If none
  qualifies, accept computational-PQ blindness and record it as a visible change, not a silent one.
- **Single issuance, one nonce.** The client sends both blinded requests in one issue call, bound by the existing
  order commitment (`voucherOrderCommit` grows a v2 tag). The issuer signs both or neither.
- **Wallet and links.** Store the *issued* PQ credential (PoMFRIT: under 1 KB) and produce the spend proof (4 to
  7 KB) at spend time over OHTTP, so voucher links and QR codes stay small. A scheme whose stored form is 20 KB or
  more needs voucher files instead of links for gifts, which is a UX regression to weigh.
- **Worker.** `.com` is on Workers Paid since 2026-10-20, so the 10 ms Free limit in `workers-cpu-budget.md` no
  longer binds. Still, measure verify and blind-sign with `scripts/cpu-workerd.ts` before choosing. Run the PQ
  half as Rust compiled to wasm (the repo has a Rust workspace), and ship the same Rust core to Swift and Kotlin
  through C/JNI bindings. That gives one implementation and shared vectors (`packages/protocol/test-vectors/`).
- **Privately verifiable option.** Because `.com` is the only real verifier, a keyed-verification PQ token (1b or
  8) is acceptable. It costs offline verification in wallets, which today only filters junk. A wallet could
  instead check a voucher through an OHTTP "is this valid, don't spend" call, which reveals nothing about issuance.
- Vault included-space grants and peer-backup space tokens move the same way. They are monthly and short-lived,
  so they switch at the next issuance with no balance migration.

## 6. Migration that keeps unspent balances
1. **Before v2 (0.5 onward).** Supply ceiling and rate alarm are live. Keep issue keys yearly, and keep `voucher_payments`
   complete for every signing path (admin comps and org batches included), so the ceiling is exact.
2. **v2 launch.** New purchases get v2. The current v1 key's `issueUntil` is set to the launch date.
3. **Automatic exchange.** At the next unlock, each wallet trickles its v1 vouchers through
   `POST /api/vouchers/exchange` over OHTTP. The request is one v1 voucher plus one v2 blinded request. `.com`
   verifies v1, inserts its nullifier and signs v2 in **one atomic D1 batch**, and a retry with the same v1
   nullifier and blinded value returns the same signatures. The exchange is blind on both sides, so it does not
   link to the purchase or to the later spend. Spread exchanges at random times, as the spend trickle does.
4. **Loose vouchers** (files, unopened links, gifts) can be exchanged by anyone holding them, with no account.
5. **Retire v1 acceptance** when a trigger fires (section 7). Before Q-day, v1 stays accepted for exchange and
   spend under the supply ceiling. After retirement, a v1 voucher is refused for spend but can still be
   exchanged while its key's ceiling holds.
6. **Unclaimed value.** If a key freezes, or v1 retires with vouchers outstanding, an honest holder's claim is
   preserved. Per §13 item 6, never reissue on a legacy signature alone. The claim path is opt-in and linkable on
   purpose: the holder shows the purchase evidence (store transaction, Stripe receipt) that `voucher_payments`
   already hashes, and `.com` reissues up to that payment's units minus what the ceiling shows as spent. It must
   be owner-approved, its privacy cost stated plainly, and used only for the leftover.

## 7. Revisit when (any one)
- NIST selects or drafts a standard for UOV, MAYO, FAEST or another round-3 scheme a blind construction builds on,
  or a PQ blind signature or anonymous credential is adopted by CFRG or privacypass (a PQ token type, MOLE or
  PACT with a PQ instantiation).
- An **independently audited**, open-source implementation of a blind scheme in section 4 (PoMFRIT/VOLE-in-the-head,
  BLNS or a successor) exists in Rust or C, or Cloudflare or Apple deploy a PQ Privacy Pass issuer.
- A security review of a candidate's **blindness** settles whether it is statistical, so we know what the hybrid
  costs in privacy.
- Quantum estimates or milestones move: a published RSA-3072 estimate within reach of announced hardware roadmaps,
  a demonstration of hundreds of error-corrected logical qubits, or regulators bringing the RSA deprecation dates
  (NIST IR 8547: 2030/2035) forward.
- **Any supply-ceiling or rate alarm fires.** Freeze, investigate, and treat it as a possible break, whatever the
  cause.
- Product changes: vouchers must be verified by a party other than `.com` (resale, marketplace developers), the
  wallet or link size budget changes, or the Workers plan changes.
- At every release, under the §13 item 2 rule that exceptions are retested each release.

## 8. Work for 0.5 (small, no new crypto)
Status 2026-12-04: the first three bullets are built (D1 0175, `packages/control-plane/src/voucherSupply.ts`, `npm run ops -- vouchers`; the exception is recorded in `docs/runbooks/0.5-RESUME.md` §10). The OHTTP item stays open under §13 item 5.

- `.com`: per-key signed counter, checked in the same D1 batch as the nullifier insert (`blindVouchers.ts`
  redeem, `vault.ts` grant redeem, peer-backup redeem). Alarm at 90 % and freeze at 100 %, with refusal code
  `voucher-key-exhausted` (i18n sentence in every app). Rate alarm cron.
- Make sure every signing path writes the counter (rails, admin issue, gym `VOUCHER_TEST_ISSUE`, org batches).
- Record this exception in the §13 inventory (§10 of the resume runbook) with this page as evidence.
- OHTTP gateway HPKE on a PQ KEM, under §13 item 5.

## Sources
- RFC 9474, RSA Blind Signatures: https://www.rfc-editor.org/rfc/rfc9474
- RFC 9578, Privacy Pass issuance protocols: https://www.rfc-editor.org/rfc/rfc9578
- PRIVACYPASS interim minutes, 2026-05-13: http://ietfminutes.org/minutes/2026-05-13/privacypass.html
- Patton, late binding with PQ unlinkability, privacypass interim 2026: https://datatracker.ietf.org/meeting/interim-2026-privacypass-01/materials/slides-interim-2026-privacypass-01-sessa-late-binding-with-pq-unlinkability-00
- Privacy Pass drafts: https://datatracker.ietf.org/doc/draft-ietf-privacypass-batched-tokens/ , https://datatracker.ietf.org/doc/html/draft-schlesinger-privacypass-act-01
- Cloudflare, "The post-quantum future of web privacy" (Nov 2026): https://blog.cloudflare.com/vole-mole/ ; https://blog.cloudflare.com/pq-anonymous-credentials/
- BLNS, CCS 2023: https://eprint.iacr.org/2023/077
- del Pino-Katsumata, CRYPTO 2022: https://link.springer.com/chapter/10.1007/978-3-030-97131-1_17
- Blinding PQ hash-and-sign (blind UOV/Wave), IEEE S&P 2026: https://eprint.iacr.org/2025/895
- PoMFRIT: https://eprint.iacr.org/2026/109 , https://www.usenix.org/conference/usenixsecurity26/presentation/baum
- ML-DSA + VOLE-in-the-head blind signatures: https://eprint.iacr.org/2026/2473
- zkDilithium Privacy Pass: https://eprint.iacr.org/2023/414
- Longfellow ZK: https://datatracker.ietf.org/doc/html/draft-google-cfrg-libzk-03 ; https://eprint.iacr.org/2024/2010 ; https://datatracker.ietf.org/meeting/126/materials/slides-126-cfrg-longfellow-zk-00
- PQ OPRFs: https://eprint.iacr.org/2024/1615 ; https://eprint.iacr.org/2026/2010.pdf ; https://eprint.iacr.org/2025/1816
- NIST round 3 additional signatures: https://www.nist.gov/news-events/news/2026/05/nine-candidates-advance-third-round-additional-digital-signatures-pqc ; https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures
- RFC 9955, Hybrid Signature Spectrums: https://www.rfc-editor.org/rfc/rfc9955
- Gidney 2025, RSA-2048 with under a million noisy qubits: https://arxiv.org/abs/2505.15917
- NIST IR 8547 (draft): https://csrc.nist.gov/pubs/ir/8547/ipd

Figures in section 4 are as the authors report them. They come from different security levels and models, and
none was reproduced here. Measure before choosing.

## Caveats on the sources
- I did not open the PDFs, so these figures come from the abstracts and the Cloudflare post, not checked against
  the papers: BLNS keyed-verification (48 B), the blindness type of each PQ candidate (statistical or
  computational), and Longfellow's proof sizes.
- The PoMFRIT venue differs between sources (USENIX Security 2026 or Eurocrypt 2026).
- The HAWK withdrawal comes from a NIST news snippet in search results.
- **To check:** the NIST IR 8547 dates (draft; RSA deprecated in 2030, disallowed in 2035) are cited from memory,
  not from the document.
