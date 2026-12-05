# Runbook: the recovery surface (`recovery.flagshipserver.com`)

The recovery page is the one place outside an admin phone that handles the recovery passphrase, the
recovery passkey's PRF output and (from P12) the account's UMK. Since Q01 P11 (0.5) it is served by
**its own static Worker, `flagship-recovery`** (`apps/recovery-static`), deployed only by
`scripts/deploy-recovery-static.sh` with its own token and a YubiKey-signed release manifest
(pq-suites.md §32.5, owner decision O-5). `flagship-com` no longer routes the host or uploads the
files; it only 308-redirects the apex's old `/recovery/*` paths there and answers the page's
cross-origin `/api/recovery/*` calls.

## Why it is isolated

- **Origin.** `recovery.<apex>` is its own origin and the WebAuthn **RP ID of every recovery
  passkey**, web and phone. A script on the marketing apex or the webapp cannot ask for a recovery
  passkey's assertion or PRF output, and `.com` refuses any assertion whose RP ID or origin is not
  the recovery host (`recoveryPasskeyPolicy`: RP ID `recovery.<apex>`, origins
  `https://recovery.<apex>` and the Android app's signing-certificate hashes; nothing else).
- **Deployment.** Whoever can deploy `flagship-com` (its token, its CI, a compromised build) can no
  longer change the page that unwraps the UMK. A recovery release needs the release YubiKey's
  signature over its manifest and the recovery Worker's own token, and goes live only from a clean
  `main` checkout.
- **Content.** Strict CSP from the signed `_headers`: scripts, styles and fonts only from itself, no
  inline script or style, no eval, `connect-src` only `https://<apex>/api/recovery/`, no framing
  (`frame-ancestors 'none'` + `X-Frame-Options: DENY`), `no-store`. No JavaScript shared with the
  app origin, no third-party script.

## What lives where

```
apps/web/public/recovery/                 the page (source; not uploaded by flagship-com: .assetsignore)
  index.html, recovery.js, recovery*.js   the page and its modules (WebAuthn, Argon2id, AES-GCM wrap)
  i18n/, vendor/                          its translations and its own Argon2 copy
  .well-known/apple-app-site-association  webcredentials for the iOS app (RP ID recovery.<apex>)
  .well-known/assetlinks.json             get_login_creds for the Android app (RP ID recovery.<apex>)
apps/recovery-static/wrangler.toml        flagship-recovery (+ [env.gym] flagship-recovery-gym)
apps/recovery-static/src/index.js         404 / 405 for what no file answers
scripts/recovery-release.ts               build, manifest, sign (YubiKey), deploy-guard, verify-live
scripts/deploy-recovery-static.sh         the only deploy path
release/recovery/<manifest sha256>.json   committed release signatures
```

The built directory (`apps/recovery-static/public`, git-ignored) is the page plus `_headers`
(generated from `apps/com/src/securityHeaders.ts` `recoveryHeaders`), `release-manifest.json` and,
when one is committed, `release-signature.json`, so anyone can check what the live host serves.

The apex's own `.well-known` files no longer carry `webcredentials` (AASA) or `get_login_creds`
(assetlinks): the apex is no relying party of any passkey.

## Releasing

A release is the built directory for the production apex. Its manifest lists the SHA-256 of every
file, `_headers` and the `.well-known` files included, so the CSP and the phones' bindings are signed
with the page.

1. **Land the change on `main`** (the page under `apps/web/public/recovery/`, or
   `recoveryHeaders`). Check the manifest: `npx tsx scripts/recovery-release.ts manifest`.
2. **Sign it (owner, YubiKey, a real terminal):** on a clean checkout of that `main` commit,
   ```sh
   npx tsx scripts/recovery-release.ts sign            # preview: commit, manifest sha, keys
   npx tsx scripts/recovery-release.ts sign --sign     # PIN + touch; type RECOVERY to confirm
   ```
   It signs `flagship/recovery-release/v1|<manifest sha256>|<commit>|<issuedAt>` with the release
   YubiKey (`yubikey-piv:slot=9c`, the Ed25519 key in `RECOVERY_RELEASE_PIN`) and the hybrid PQ half
   with the PQ release key (decrypted with a YubiKey, as for endorsements; pq-suites.md §14), checks
   the result against the pin, and writes `release/recovery/<manifest sha256>.json`. Commit that file
   on `main`.
3. **Deploy (owner), on its own, from a clean `main` checkout:**
   ```sh
   export FLAGSHIP_RECOVERY_DEPLOY_TOKEN=…   # the recovery Worker's token, from its own vault entry
   export FLAGSHIP_RECOVERY_ACCOUNT_ID=…
   bash scripts/deploy-recovery-static.sh
   unset FLAGSHIP_RECOVERY_DEPLOY_TOKEN
   ```
   It refuses, with no override, unless HEAD is on `origin/main`, the tree is clean, a committed
   signature names exactly the build it is about to upload and verifies under
   `RECOVERY_RELEASE_PIN` (both halves), the signed commit is in HEAD's history, its own token and
   account id are set (and the broad `CLOUDFLARE_API_TOKEN`, if set, is not the same value), no
   other argument was given, and it was not started by the `.com` deploy, the webapp deploy,
   `release.sh` or the gym. wrangler then runs with an empty environment and a throwaway `HOME`
   (no wrangler login, no other `CLOUDFLARE_*` variable), and the script fetches every live file and
   compares it with the signed build (`verify-live`), retrying for a minute.
4. **Never** run it with the `.com` or webapp deploy, and never put the recovery token in their
   environment: `scripts/predeploy-com.sh` and `scripts/deploy-webapp-static.sh` refuse when
   `FLAGSHIP_RECOVERY_DEPLOY_TOKEN` is set, when `flagship-com`, its gym config or
   `flagship-webapp` routes a `recovery.` host, or when `apps/web/public/.assetsignore` stops
   listing `recovery/` (`scripts/static-assets.ts` `recoveryIsolationFindings`).

Anyone can recheck the live host at any time: `npx tsx scripts/recovery-release.ts verify-live`.

### The gym twin

`recovery.gym.flagshipserver.com` is `flagship-recovery-gym` (`[env.gym]`), built for the gym apex
(CSP `connect-src https://gym.flagshipserver.com/api/recovery/`). It needs its own token and a clean
tree, not the YubiKey signature:

```sh
FLAGSHIP_RECOVERY_GYM_DEPLOY_TOKEN=… FLAGSHIP_RECOVERY_ACCOUNT_ID=… bash scripts/deploy-recovery-static.sh --gym
```

The gym Worker (`flagship-com-gym`) no longer routes `recovery.gym.`. `scripts/gym-refresh.sh` does
not deploy the twin yet (it was not edited while a gym run held the lock): deploy it by hand after
each change to the page, or wire it into `gym-refresh.sh` (phase 5, after the gym Worker) when no run
is going.

## Owner: one-time setup (before the first 0.5 deploy)

Nothing here has been created; the code only expects it.

1. **Create the Worker by deploying it.** The first deploy of `flagship-recovery` creates the script
   and moves the `recovery.flagshipserver.com` custom domain off `flagship-com` (wrangler asks, as it
   did for `flagship-webapp`). Do it **before** deploying the `flagship-com` that no longer lists the
   host, so the host always has an owner: sign (above), then `bash scripts/deploy-recovery-static.sh`,
   then the `.com` deploy (deploy sheet step 16). Rollback before `.com` moves: none needed (the
   old `flagship-com` still serves the page). Rollback after: redeploy the previous
   `flagship-recovery` version (`wrangler rollback` with the recovery token), never by putting the
   route back on `flagship-com`.
2. **Create the deploy token** (Cloudflare dashboard, My Profile → API Tokens → Create Custom Token),
   named `flagship-recovery deploy`:
   - Account → **Workers Scripts → Edit** (account `<the Flagship account>`);
   - Zone → **Workers Routes → Edit**, zone `flagshipserver.com` only;
   - optional: Client IP filtering to the owner's address; a TTL (renew yearly).
   Cloudflare does not offer a per-script scope for Workers Scripts tokens: this permission can edit
   any Worker in the account. What keeps it narrow in practice: it exists only in the owner's vault
   under its own name, no CI or other pipeline holds it (the `.com` and webapp deploys refuse to run
   while it is set), the deploy script uses nothing else, and a release still needs the YubiKey
   signature before the script uploads it. A truly per-Worker scope would need a separate
   Cloudflare account (O-5 option (a), not chosen). If the first deploy fails moving the custom
   domain for want of a permission, attach the domain once in the dashboard (Workers → flagship-recovery
   → Settings → Domains & Routes) and rerun.
3. **Make a second token for the gym twin** the same way (`flagship-recovery-gym deploy`), or reuse
   the gym's own credentials if the owner prefers; keep it in `FLAGSHIP_RECOVERY_GYM_DEPLOY_TOKEN`.
4. **DNS / route.** None by hand: the custom domain provisions the proxied record and the edge
   certificate. After the first deploy check `dig +short recovery.flagshipserver.com`,
   `curl -sI https://recovery.flagshipserver.com/ | grep -i content-security-policy` (the new CSP
   names `/api/recovery/`), and that `https://recovery.flagshipserver.com/.well-known/apple-app-site-association`
   and `/.well-known/assetlinks.json` answer 200 with JSON.
5. **The pinned key.** `RECOVERY_RELEASE_PIN` in `scripts/recovery-release.ts` names the release
   YubiKey's Ed25519 key `2137e739…71d7` (the key the committed release-key binding
   `.maintainers/release-pq/bindings/1c07f1ffe8e6e8b8.json` names, i.e. the ca-track holder that
   signs endorsements and webapp shells) and the PQ release key from `RELEASE_PQ_PIN`. Confirm it is
   the key on your YubiKey (`sign` prints both); a change of key is a reviewed code change.
6. **Phones.** iOS's `webcredentials:recovery.flagshipserver.com` entitlement (Associated Domains)
   must be on the App ID in the developer portal before the store build; Apple fetches the AASA from
   the recovery host, so the recovery Worker must be live before the 0.5 iOS build is reviewed.
   Android verifies `recovery.flagshipserver.com/.well-known/assetlinks.json` when it creates a
   passkey; a new signing certificate goes in both assetlinks files and in `ANDROID_CERT_SHA256`.

## Rotation / re-enrollment

Recovery passkeys made before P11 on the phones were scoped to the apex (`flagshipserver.com`) and
can no longer be used (clean cutover): owners set up cloud recovery again from the 0.5 apps. Web
passkeys were already scoped to `recovery.<apex>`.

## Testing locally

`npx tsx scripts/recovery-release.ts build` writes `apps/recovery-static/public`; serve it with
`cd apps/recovery-static && wrangler dev` (assets only; no token needed locally). The Fastify dev
server (`apps/web`) still serves the source at `/recovery/` for the unit tests. Delete
`apps/recovery-static/public` afterwards.
