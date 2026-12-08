# Vault owner v3 derivation vectors

These synthetic, public fixtures cover distinct Vault IDs, generations, master keys and the maximum
JSON-safe generation. Both component seeds and the full hybrid public key are pinned. None is a live key.

Use the 32-byte master seed as HKDF-SHA-256 input key material with empty salt. The versioned context is
`flagship/vault-owner-key/v3|<lowercase 16-byte Vault ID>|ed25519-mldsa65-v1|<decimal generation>`.
Derive separate 32-byte outputs with `|ed25519` and `|ml-dsa-65` suffixes, then use the hybrid suite’s
specified seeded key generation. The generation is an integer from 0 through 9,007,199,254,740,991.

Regenerate with `npx tsc -b packages/protocol && node scripts/gen-vault-owner-v3-vectors.mjs`.
Use `--check` to verify without rewriting. Component seeds are independently checked with Node/OpenSSL
HKDF (initially cross-checked with Python HMAC/HKDF); production TypeScript uses Noble. Swift’s vendored
ML-DSA implementation and Android’s Bouncy Castle implementation verify the same full public keys.

The Swift/Kotlin helpers are not yet wired into shipping Vault setup, grants, recovery or the UI.
Private pairing, a retained random Vault locator and authenticated recovery metadata remain mandatory.
Increasing generation under an exposed master key is not compromise recovery. Independent review and
client protocol adoption remain release gates; these vectors do not freeze the entire Vault format.
