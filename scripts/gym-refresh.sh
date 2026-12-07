#!/usr/bin/env bash
#
# gym-refresh — bring the gym test env up to date before a run. Idempotent;
# run it before every live gym run (gym:weekly runs it as its first phase).
#
#   1. branch   the `gym` branch is `main` + the gym-only seams. Rebase it onto
#               origin/main in a dedicated worktree (its own node_modules) and
#               push it (--force-with-lease). A conflict stops the refresh.
#   2. build    npm ci when the lockfile changed, then tsc -b, in that worktree.
#   2b. CA PQ   the gym CA's ML-DSA half (scripts/gym-ca-pq.mjs): pin, holder binding, lease companion and CA
#               statement on the gym branch (committed when missing), the seed as the gym Worker's
#               FLAGSHIP_CA_MLDSA_SEED_HEX (phase 4). Without it the gym answers crown-issuer-unavailable.
#   3. D1       apply every missing migration to flagship-state-gym and stamp
#               the schema_version ledger the deploy gate reads.
#   4. secrets  every secret name prod's Worker has must exist on the gym
#               Worker (values are the gym's own, from .gym-secrets.env or
#               generated; never copied from prod). Same for the gym Fly app.
#   4b. artifact the gym box release, signed with the gym key and its PQ companion; then a check that fails when the
#               published release (or update target) lacks the companion (scripts/gym-pq-release-key.mjs check)
#   5. deploy   the gym Worker FROM THE GYM BRANCH (clean build + predeploy gates,
#               pointed at the gym D1, then `wrangler deploy --config wrangler.gym.toml`),
#               then the gym Fly app, scaled to one machine. It NEVER runs `npm run
#               deploy` and never touches flagship-webapp (the production static Worker
#               that owns webapp./remote.flagshipserver.com). Then every gym relay machine is
#               started (scripts/gym-relays.sh on: flagship-services-gym and -gym-b); they stay
#               stopped, with autostart off, between runs (`gym-relays.sh off` after a run). `on` also
#               gives flagship-services-gym a fresh dedicated IPv4 (released by `off`) and publishes it:
#               the gym A records, the gym Worker's SERVICES_PASSTHROUGH_IPV4 secret, then the relay echo.
#   5b. test CA when wrangler.gym.toml names the gym's Pebble (docs/gym-test-acme.md), restart it: a fresh root
#               and empty state for the run (GYM_ACME_RESTART=0 keeps it running).
#   6. health   gym.flagshipserver.com and flagship-services-gym answer 200.
#
# Usage: bash scripts/gym-refresh.sh [--no-push] [--skip-fly-deploy] [--skip-deploy] [--dry-run]
#
# Env: GYM_WORKTREE      (default ~/.cache/flagship/gym-worktree)
#      GYM_RELAY=rust    the Rust relay (fly.gym.relay.toml); GYM_MESH=on the relay mesh profile (*.mesh.toml)
#      GYM_SECRETS_FILE  (default <main checkout>/.gym-secrets.env)
#      GYM_UPCLOUD_TOKEN_FILE (default ~/.config/flagship/upcloud-token)
#      GYM_BASE_REF      rebase the gym branch onto this ref instead of origin/main (never pushed)
#      GYM_START_REF     start the gym worktree from this ref instead of origin/gym, e.g. a pushed
#                        `gym-ux` that already is a feature branch plus the gym seams (never pushed)
#      GYM_INSTALLER_GIT_REF  the exact commit demo boxes install (default: the commit the gym box
#                         release from phase 4b names; a branch name is refused since boxes
#                         install a signed artifact for one exact commit)
#      GYM_UPDATE_TARGET=0    skip the update target for targeted runs without update groups
#      GYM_ROLLBACK_TARGET=1  also build the rollback drill release (gym-update-target.sh --flavor broken)
#                         for the live update-rollback group (one more VM build, ~20 min)
#      GYM_REFRESH_DRY_RUN=1  same as --dry-run
#      GYM_ARTIFACT_ARCHES  the box artifact's architectures (default amd64; amd64,arm64 for the arm64 lane,
#                         tools/live-e2e/lanes/arm64-box.ts)
#
# Never touches prod: prod is only READ (its secret names, to compare).

set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$HOME/.fly/bin:$PATH"

GYM_INSTALLER_GIT_REF="${GYM_INSTALLER_GIT_REF:-}"
DRY="${GYM_REFRESH_DRY_RUN:-0}"
push=1 fly_deploy=1 deploy=1
for arg in "$@"; do
  case "$arg" in
    --no-push) push=0 ;;
    --skip-fly-deploy) fly_deploy=0 ;;
    --skip-deploy) deploy=0; fly_deploy=0 ;;
    --dry-run) DRY=1 ;;
    -h|--help) sed -n '2,36p' "$0"; exit 0 ;;
    *) echo "unknown argument: $arg (see --help)" >&2; exit 2 ;;
  esac
done

WT="${GYM_WORKTREE:-$HOME/.cache/flagship/gym-worktree}"
# GYM_BASE_REF tries the gym on unlanded work (e.g. a feature branch): the gym
# branch is rebased onto it locally and never pushed.
BASE="${GYM_BASE_REF:-origin/main}"
[ "$BASE" = "origin/main" ] || push=0
COMMON_DIR="$(git -C "$REPO" rev-parse --path-format=absolute --git-common-dir 2>/dev/null || echo "$REPO/.git")"
MAIN_CHECKOUT="$(dirname "$COMMON_DIR")"
SECRETS_FILE="${GYM_SECRETS_FILE:-$MAIN_CHECKOUT/.gym-secrets.env}"
UPCLOUD_TOKEN_FILE="${GYM_UPCLOUD_TOKEN_FILE:-$HOME/.config/flagship/upcloud-token}"
FLY_APP="flagship-services-gym"
ACME_APP="flagship-acme-gym"
# GYM_RELAY=rust runs the gym on the Rust relay (Dockerfile.relay); anything else keeps the Node hub.
FLY_CONFIG="fly.gym.toml"; [ "${GYM_RELAY:-}" = rust ] && FLY_CONFIG="fly.gym.relay.toml"
# GYM_MESH=on deploys the same relay as `gym-a` of the gym relay mesh (fly.gym.mesh.toml / fly.gym.relay.mesh.toml,
# docs/runbooks/relay-mesh.md "Gym"); anything else keeps today's relay. It needs the relay's key seed as a Fly secret.
if [ "${GYM_MESH:-}" = on ]; then FLY_CONFIG="${FLY_CONFIG%.toml}.mesh.toml"; fi
PROD_FLY_APP="flagship-services"
D1="flagship-state-gym"
CFG="wrangler.gym.toml"
CONTROL_HEALTH="https://gym.flagshipserver.com/api/health"
SERVICES_HEALTH="https://flagship-services-gym.fly.dev:8443/api/health"

# Secrets prod has that the gym deliberately goes without: store pushes, the
# public adapter index, the inference shim (the gym has none), and the
# suspended Hetzner account. FLAGSHIP_INFERENCE_ENDPOINT is a plain [vars] setting since 0.3; prod keeps the old
# secret until release.sh's secrets step deletes it, and the gym needs neither.
GYM_ONLY_SECRETS="PB_TOKEN_RSA_JWK PB_FILLER_SECRET PB_TAG_SECRET"
# Device attestation (Apple DeviceCheck: APPLE_TEAM_ID, APPLE_DEVICECHECK_KEY_ID, APPLE_DEVICECHECK_KEY with
# VOICI_DEVICE_SECRET; Google Play Integrity: PLAY_INTEGRITY_SA_JSON) needs real store-signed devices, which the gym has
# none of: without them .com puts every device on the slow tier, the path the gym tests. CLOUDFLARE_PURGE_TOKEN purges
# production's voi.ci files zone only. APPLE_IAP_ENVIRONMENTS is a production secret but a plain [vars] value
# ("Sandbox") in wrangler.gym.toml, so it never shows in the gym's secret list. DOMAIN_CONNECT_PRIVATE_KEY_PEM signs
# Domain Connect links against production's published _dck1 key (no gym provider trusts a gym key);
# MARKETPLACE_SCAN_QUEUE_SECRET is the nightly scanner's bearer, and no scanner runs against the gym (the queue answers
# 503 without it).
NOT_NEEDED_IN_GYM="ADAPTERS_GITHUB_TOKEN APNS_BUNDLE_ID APNS_KEY_ID APNS_PRIVATE_KEY_PEM APNS_TEAM_ID FLAGSHIP_INFERENCE_ENDPOINT HCLOUD_TOKEN APPLE_TEAM_ID APPLE_DEVICECHECK_KEY_ID APPLE_DEVICECHECK_KEY VOICI_DEVICE_SECRET PLAY_INTEGRITY_SA_JSON CLOUDFLARE_PURGE_TOKEN APPLE_IAP_ENVIRONMENTS FCM_PROJECT_ID FCM_SERVICE_ACCOUNT_JSON DOMAIN_CONNECT_PRIVATE_KEY_PEM MARKETPLACE_SCAN_QUEUE_SECRET"

phase() { echo; echo "──── gym-refresh: $1"; }
say() { echo "  $*"; }
die() { echo "✗ gym-refresh: $*" >&2; exit 1; }
run() { if [ "$DRY" = "1" ]; then echo "  DRY-RUN would exec: $*"; else "$@"; fi; }

if [ "$DRY" != "1" ]; then
  [ -f "$SECRETS_FILE" ] || die "no gym secrets file at $SECRETS_FILE (bash scripts/gym-setup-live-env.sh creates it)"
  set -a
  # shellcheck disable=SC1090
  . "$SECRETS_FILE"
  set +a
fi

# ── 1. branch ─────────────────────────────────────────────────────────────
phase "1/6 gym branch rebased on $BASE ($WT)"
if [ "$DRY" = "1" ]; then
  say "DRY-RUN would: fetch origin; worktree $WT at origin/gym; rebase onto $BASE if behind; push HEAD:gym --force-with-lease"
else
  START="${GYM_START_REF:-origin/gym}"
  # Every origin/* ref the worktree resolves is fetched with an explicit refspec, in $REPO AND in the repo that owns the
  # worktree: $WT may be a worktree of another clone (made from ~/flagship), whose origin/* refs a fetch here never moves,
  # so it would start from, or rebase onto, a stale origin/<branch>.
  refresh_branches=(main gym)
  for ref in "$START" "$BASE"; do
    case "$ref" in
      origin/*) b="${ref#origin/}"; case " ${refresh_branches[*]} " in *" $b "*) ;; *) refresh_branches+=("$b") ;; esac ;;
    esac
  done
  fetch_origin() {
    local dir="$1" specs=() b
    for b in "${refresh_branches[@]}"; do specs+=("+refs/heads/$b:refs/remotes/origin/$b"); done
    git -C "$dir" fetch -q origin "${specs[@]}"
  }
  fetch_origin "$REPO"
  if ! git -C "$WT" rev-parse --git-dir >/dev/null 2>&1; then
    mkdir -p "$(dirname "$WT")"
    git -C "$REPO" worktree add --detach "$WT" origin/gym >/dev/null
    say "created worktree $WT"
  fi
  [ "$(git -C "$WT" rev-parse --path-format=absolute --git-common-dir)" = "$COMMON_DIR" ] || fetch_origin "$WT"
  # gym-box-artifact.sh rewrites the trust file with the gym's key on every run; a build that failed halfway leaves that
  # derived edit behind. It is regenerated each time, so drop it rather than stopping the next refresh.
  if [ "$(git -C "$WT" status --porcelain)" = " M release/box-artifact-trust.json" ]; then
    git -C "$WT" checkout -- release/box-artifact-trust.json
    say "reset the gym key edit a failed artifact build left in release/box-artifact-trust.json"
  fi
  [ -z "$(git -C "$WT" status --porcelain)" ] || die "$WT has uncommitted changes; commit or discard them first"
  old_gym="$(git -C "$WT" rev-parse origin/gym)"
  git -C "$WT" checkout -q --detach "$START"
  if git -C "$WT" merge-base --is-ancestor "$BASE" HEAD; then
    say "gym already contains $BASE ($(git -C "$WT" rev-parse --short "$BASE"))"
  else
    say "rebasing gym ($(git -C "$WT" rev-list --count HEAD.."$BASE") commits behind) onto $BASE"
    # A conflict resolved once (anywhere in this repo) is replayed by rerere;
    # the rebase only stops for one nobody has resolved yet.
    rr() { git -C "$WT" -c rerere.enabled=true -c rerere.autoupdate=true "$@"; }
    if ! rr rebase -q "$BASE"; then
      tries=0
      while [ "$tries" -lt 50 ] && [ -d "$(git -C "$WT" rev-parse --path-format=absolute --git-path rebase-merge)" ] && [ -z "$(git -C "$WT" diff --name-only --diff-filter=U)" ]; do
        tries=$((tries + 1))
        say "conflict resolved from rerere; continuing"
        GIT_EDITOR=true rr rebase --continue >/dev/null 2>&1 || true
      done
      if [ -d "$(git -C "$WT" rev-parse --path-format=absolute --git-path rebase-merge)" ]; then
        git -C "$WT" diff --name-only --diff-filter=U | sed 's/^/  unresolved: /'
        git -C "$WT" rebase --abort || true
        die "gym does not rebase cleanly onto main; resolve by hand (docs/runbooks/gym-test-env.md, 'Keeping the gym branch current')"
      fi
    fi
    if [ "$push" = "1" ]; then
      git -C "$WT" push -q --force-with-lease="gym:$old_gym" origin HEAD:gym
      git -C "$REPO" fetch -q origin +refs/heads/gym:refs/remotes/origin/gym
      git -C "$WT" fetch -q origin +refs/heads/gym:refs/remotes/origin/gym
      say "pushed rebased gym ($(git -C "$WT" rev-parse --short HEAD))"
    else
      say "--no-push: rebased locally only"
    fi
  fi
  git -C "$REPO" branch -f gym "$(git -C "$WT" rev-parse HEAD)" >/dev/null 2>&1 || true
fi

# ── 2. build ──────────────────────────────────────────────────────────────
phase "2/6 install + build in the gym worktree"
if [ "$DRY" = "1" ]; then
  say "DRY-RUN would: npm ci (when package-lock.json changed) && npx tsc -b in $WT"
else
  lock_hash="$(shasum -a 256 "$WT/package-lock.json" | cut -d' ' -f1)"
  if [ "$(cat "$WT/node_modules/.gym-refresh-lock" 2>/dev/null || true)" != "$lock_hash" ]; then
    (cd "$WT" && npm ci --no-audit --no-fund >/dev/null)
    echo "$lock_hash" > "$WT/node_modules/.gym-refresh-lock"
    say "npm ci done"
  fi
  (cd "$WT" && npx tsc -b) || die "tsc -b failed on the gym branch"
  say "tsc -b clean at $(git -C "$WT" rev-parse --short HEAD)"
fi

# ── 2b. the gym CA's PQ half ──────────────────────────────────────────────
# .com issues sync crowns and feature-rights documents only hybrid-signed (caKeyPq.ts). Production gets the CA's ML-DSA
# half from rotate-and-endorse-ca.mjs --pq; the gym gets the same from scripts/gym-ca-pq.mjs with gym keys only (K, the
# gym PQ release key, ~/.config/flagship/gym-ca-pq-key.json). Normally a no-op: the material is committed on the gym
# branch. When it is missing or names another key it is written and committed here (before the box artifact, so gym
# boxes carry the pin and the holder binding), and the tree is rebuilt.
phase "2b gym CA PQ half (pin, holder binding, lease companion, CA statement)"
if [ "$DRY" = "1" ]; then
  say "DRY-RUN would: node $WT/scripts/gym-ca-pq.mjs ensure --worktree $WT (commit when it changed), then check"
else
  ca_pq="$(cd "$WT" && node scripts/gym-ca-pq.mjs ensure --worktree "$WT")" || die "could not make the gym CA's PQ half"
  say "$ca_pq"
  if [ "$ca_pq" != "unchanged" ]; then
    (cd "$WT" && git add .maintainers/ca-pq release/head-receipt-keys.json packages/protocol/src/caLeasePq.ts apps/web/public/webapp/lib/maintainerTrust.js \
        apps/mobile/shared/Sources/FlagshipCore/CaLeasePq.swift apps/mobile/android/app/src/main/java/com/flagshipserver/app/core/CaLeasePq.kt \
        rust/crates/flagship-crypto/src/ca_time.rs \
      && git -c user.name="flagship-gym" -c user.email="gym@flagshipserver.com" commit -q -m "gym: the gym CA's PQ half (scripts/gym-ca-pq.mjs)" \
        -m "Gym boxes verify hybrid crowns and feature-rights documents under the gym's ca-track holder, as production boxes do under theirs.") \
      || die "could not commit the gym CA's PQ half"
    (cd "$WT" && npx tsc -b) || die "tsc -b failed after the gym CA PQ commit"
    say "committed and rebuilt at $(git -C "$WT" rev-parse --short HEAD)"
  fi
  (cd "$WT" && node scripts/gym-ca-pq.mjs check --worktree "$WT") | sed 's/^/  /' || die "the gym CA's PQ half does not verify"
fi

wr() { (cd "$WT/apps/com" && npx wrangler "$@"); }

# ── 3. D1 ─────────────────────────────────────────────────────────────────
phase "3/6 gym D1 migrations ($D1)"
if [ "$DRY" = "1" ]; then
  say "DRY-RUN would: wrangler d1 migrations apply $D1 --config $CFG --remote; stamp schema_version"
else
  applied=0
  for attempt in 1 2 3; do
    if out="$(wr d1 migrations apply "$D1" --config "$CFG" --remote </dev/null 2>&1)"; then applied=1; break; fi
    say "migrations apply attempt $attempt failed; retrying"
    sleep 10
  done
  if [ "$applied" != 1 ]; then
    echo "$out" | tail -20
    die "migrations apply failed on $D1"
  fi
  echo "$out" | grep -E '✅|No migrations' | sed 's/^/  /' || true
  now_ms="$(($(date +%s) * 1000))"
  values="$(ls "$WT/packages/storage/migrations" | grep -oE '^[0-9]{4}' | sort -u | sed "s/.*/('&', $now_ms)/" | paste -sd, -)"
  wr d1 execute "$D1" --config "$CFG" --remote \
    --command "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES $values" </dev/null >/dev/null
  say "schema_version ledger stamped through $(ls "$WT/packages/storage/migrations" | grep -oE '^[0-9]{4}' | sort | tail -1)"
fi

# ── 4. secrets ────────────────────────────────────────────────────────────
phase "4/6 secrets (gym vs prod, names only)"
secret_names() { wr secret list "$@" 2>/dev/null | grep -oE '"name": *"[^"]+"' | sed -E 's/.*"([^"]+)"$/\1/' | sort -u; }
# Gym value source for each secret a refresh may need to (re)create.
gym_value_var() {
  case "$1" in
    ACCOUNT_READ_TOKEN_SECRET) echo GYM_ACCOUNT_READ_TOKEN_SECRET ;;
    FLAGSHIP_RECOVERY_PROOF_SECRET) echo GYM_RECOVERY_PROOF_SECRET ;;
    FLAGSHIP_RECOVERY_GRANT_SECRET) echo GYM_RECOVERY_GRANT_SECRET ;;
    FLAGSHIP_TOTP_KEK) echo GYM_TOTP_KEK ;;
    SERVICES_CONTROL_SECRET) echo GYM_SERVICES_CONTROL_SECRET ;;
    USAGE_REPORT_SECRET) echo GYM_USAGE_REPORT_SECRET ;;
    BOOT_NOTIFY_SECRET) echo GYM_BOOT_NOTIFY_SECRET ;;
    FLAGSHIP_INFERENCE_TOKEN_SECRET) echo GYM_INFERENCE_TOKEN_SECRET ;;
    PB_FILLER_SECRET) echo GYM_PB_FILLER_SECRET ;;
    PB_TAG_SECRET) echo GYM_PB_TAG_SECRET ;;
    *) echo "" ;;
  esac
}
ensure_gym_value() {
  local var="$1"
  if [ -z "${!var:-}" ]; then
    printf -v "$var" '%s' "$(openssl rand -hex 32)"
    ( umask 077; printf '%s="%s"\n' "$var" "${!var}" >> "$SECRETS_FILE" )
  fi
}
put_gym_secret() { printf '%s' "$2" | wr secret put "$1" --config "$CFG" >/dev/null 2>&1; }
if [ "$DRY" = "1" ]; then
  say "DRY-RUN would: compare 'wrangler secret list' names (prod vs --config $CFG), set missing gym values, same for Fly"
else
  # The gym CA's ML-DSA seed (phase 2b), put on every refresh: the value lives only in the gym key file, and the
  # statement committed on the gym branch names its public key, so a stale secret would sign what no box accepts.
  put_gym_secret FLAGSHIP_CA_MLDSA_SEED_HEX "$(cd "$WT" && node scripts/gym-ca-pq.mjs seed-hex)" \
    && say "set FLAGSHIP_CA_MLDSA_SEED_HEX (the gym CA's ML-DSA seed)" || die "could not set FLAGSHIP_CA_MLDSA_SEED_HEX on the gym Worker"
  # Head receipts (pq-suites §26.7): gym boxes adopt their join (§28.12), and so take owner commands, only under them.
  put_gym_secret HEAD_RECEIPT_KEY "$(cd "$WT" && node scripts/gym-ca-pq.mjs receipt-secret-hex)" \
    && say "set HEAD_RECEIPT_KEY (its certificate is release/head-receipt-keys.json on the gym branch, phase 2b)" || die "could not set the gym head-receipt key"
  prod_names="$(secret_names)"
  gym_names="$(secret_names --config "$CFG")"
  [ -n "$prod_names" ] || die "could not list prod secret names (wrangler not authed?)"
  unresolved=()
  for name in $(comm -23 <(echo "$prod_names") <(echo "$gym_names")); do
    case " $NOT_NEEDED_IN_GYM " in *" $name "*) continue ;; esac
    var="$(gym_value_var "$name")"
    if [ -n "$var" ]; then
      ensure_gym_value "$var"
      put_gym_secret "$name" "${!var}" && say "set $name (gym value)" || unresolved+=("$name")
    elif [ "$name" = UPCLOUD_TOKEN ] && [ -r "$UPCLOUD_TOKEN_FILE" ]; then
      put_gym_secret UPCLOUD_TOKEN "$(tr -d '\n' < "$UPCLOUD_TOKEN_FILE")" && say "set UPCLOUD_TOKEN (from $UPCLOUD_TOKEN_FILE)" || unresolved+=("$name")
    elif [ "$name" = WEBPUSH_CONTACT ]; then
      put_gym_secret WEBPUSH_CONTACT "mailto:gym@flagshipserver.com" && say "set WEBPUSH_CONTACT" || unresolved+=("$name")
    elif [ "$name" = WEBPUSH_VAPID_PUBLIC_KEY_B64URL ] && [ -n "${GYM_VAPID_PRIVATE_PEM:-}" ]; then
      if [ -z "${GYM_VAPID_PUBLIC:-}" ]; then
        GYM_VAPID_PUBLIC="$(printf '%s' "$GYM_VAPID_PRIVATE_PEM" | tr '|' '\n' | node -e '
          const { createPrivateKey, createPublicKey } = require("node:crypto");
          const pem = require("node:fs").readFileSync(0, "utf8");
          const jwk = createPublicKey(createPrivateKey(pem)).export({ format: "jwk" });
          const raw = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]);
          process.stdout.write(raw.toString("base64url"));')"
        ( umask 077; printf 'GYM_VAPID_PUBLIC="%s"\n' "$GYM_VAPID_PUBLIC" >> "$SECRETS_FILE" )
      fi
      put_gym_secret "$name" "$GYM_VAPID_PUBLIC" && say "set $name" || unresolved+=("$name")
    else
      unresolved+=("$name")
    fi
  done
  if [ "${#unresolved[@]}" -gt 0 ]; then
    die "gym Worker lacks secrets prod has and no gym value is known: ${unresolved[*]} (set them with 'wrangler secret put <NAME> --config $CFG', or add them to NOT_NEEDED_IN_GYM with the reason)"
  fi
  say "gym Worker has every secret prod has (except: $NOT_NEEDED_IN_GYM)"
  # Secrets the gym needs whether or not prod has them yet: peer backup's
  # (docs/peer-backup.md §13), so the live peer-backup group can run first.
  for name in $GYM_ONLY_SECRETS; do
    case "$gym_names" in *"$name"*) continue ;; esac
    if [ "$name" = PB_TOKEN_RSA_JWK ]; then
      if [ -z "${GYM_PB_TOKEN_RSA_JWK:-}" ]; then
        GYM_PB_TOKEN_RSA_JWK="$(node -e 'process.stdout.write(JSON.stringify(require("node:crypto").generateKeyPairSync("rsa",{modulusLength:2048}).privateKey.export({format:"jwk"})))')"
        ( umask 077; printf "GYM_PB_TOKEN_RSA_JWK='%s'\n" "$GYM_PB_TOKEN_RSA_JWK" >> "$SECRETS_FILE" )
      fi
      put_gym_secret PB_TOKEN_RSA_JWK "$GYM_PB_TOKEN_RSA_JWK" && say "set PB_TOKEN_RSA_JWK (gym value)" || die "could not set PB_TOKEN_RSA_JWK"
    else
      var="$(gym_value_var "$name")"
      ensure_gym_value "$var"
      put_gym_secret "$name" "${!var}" && say "set $name (gym value)" || die "could not set $name"
    fi
  done

  fly_names() { flyctl secrets list -a "$1" 2>/dev/null | awk 'NR>1 && $1 ~ /^[A-Z_]+$/ {print $1}' | sort -u; }
  fly_missing="$(comm -23 <(fly_names "$PROD_FLY_APP") <(fly_names "$FLY_APP") || true)"
  staged=0
  for name in $fly_missing; do
    var="$(gym_value_var "$name")"
    [ -n "$var" ] || die "gym Fly app lacks $name and no gym value is known"
    ensure_gym_value "$var"
    printf '%s=%s\n' "$name" "${!var}" | flyctl secrets import --stage -a "$FLY_APP" >/dev/null
    say "staged $name on $FLY_APP"
    staged=1
  done
  if [ "$staged" = "1" ] && [ "$fly_deploy" = "0" ]; then
    flyctl secrets deploy -a "$FLY_APP" >/dev/null && say "deployed staged Fly secrets"
  fi
fi

# ── 4b. box artifact ──────────────────────────────────────────────────────
# Every bootstrap installs a signed box artifact for one exact commit (SEC-INSTALL-001); the gym signs
# its own, for its own tip, with its own key.
phase "4b box artifact for the gym tip (built and signed with the gym key)"
if [ "$DRY" = "1" ]; then
  say "DRY-RUN would: bash scripts/gym-box-artifact.sh --worktree $WT (build, sign with the gym key, upload to the gym bucket, commit the gym's box release)"
elif [ "${GYM_SKIP_BOX_ARTIFACT:-0}" = "1" ]; then
  say "GYM_SKIP_BOX_ARTIFACT=1: leaving the gym's box release as it is"
else
  bash "$REPO/scripts/gym-box-artifact.sh" --worktree "$WT" --arch "${GYM_ARTIFACT_ARCHES:-amd64}" $([ "$push" = "1" ] || echo --no-push) || die "gym box artifact failed"
  # The update group's destination: one newer signed release, kept out of the index until that group runs.
  if [ "${GYM_UPDATE_TARGET:-1}" = "1" ] || [ "${GYM_ROLLBACK_TARGET:-0}" = "1" ]; then
    bash "$REPO/scripts/gym-update-target.sh" build --worktree "$WT" $([ "$push" = "1" ] || echo --no-push) \
      || say "no update target built (the live update group will report nothing to update to)"
  else
    say "GYM_UPDATE_TARGET=0: skipping the update target for this targeted run"
  fi
  # The update-rollback group's destination (plan G1): a child of the update target whose daemon exits at
  # start, so the guard and the Rust updater must roll it back. One more VM build: opt-in (the release
  # gate's scripts/gym-release-run.sh turns it on).
  if [ "${GYM_ROLLBACK_TARGET:-0}" = "1" ]; then
    bash "$REPO/scripts/gym-update-target.sh" build --flavor broken --worktree "$WT" $([ "$push" = "1" ] || echo --no-push) \
      || say "no rollback target built (the live update-rollback group will skip)"
  fi
fi
# The gym pins its own PQ release key as production pins its (scripts/gym-pq-release-key.mjs): fail here, not on a box,
# when the gym branch lost the pin or a published box release (or the update target built on it) has no companion.
if [ "$DRY" = "1" ]; then
  say "DRY-RUN would: node scripts/gym-pq-release-key.mjs check --worktree $WT"
elif [ "${GYM_SKIP_BOX_ARTIFACT:-0}" = "1" ]; then
  # Nothing was built, so the release may predate the gym's PQ pin: report it, and let a Worker-only refresh go on.
  node "$REPO/scripts/gym-pq-release-key.mjs" check --worktree "$WT" --arch "${GYM_ARTIFACT_ARCHES:-amd64}" 2>&1 | sed 's/^/  /' \
    || say "WARNING: the gym's box release has no PQ companion (GYM_SKIP_BOX_ARTIFACT=1, so nothing was rebuilt); gym boxes will refuse it"
else
  node "$REPO/scripts/gym-pq-release-key.mjs" check --worktree "$WT" --arch "${GYM_ARTIFACT_ARCHES:-amd64}" | sed 's/^/  /' \
    || die "the gym's box release lacks its PQ companion (or the gym branch pins no PQ key): rebuild it with scripts/gym-box-artifact.sh"
fi
# Demo boxes install the gym's own box release, named by its exact commit (a branch name is refused).
if [ -z "$GYM_INSTALLER_GIT_REF" ] && [ "$DRY" != "1" ]; then
  GYM_INSTALLER_GIT_REF="$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).commit)' "$WT/release/box-release.json")"
  [[ "$GYM_INSTALLER_GIT_REF" =~ ^[0-9a-f]{40}$ ]] || die "the gym box release names no exact commit ($GYM_INSTALLER_GIT_REF)"
  say "demo boxes install the gym box release ${GYM_INSTALLER_GIT_REF:0:12}"
fi

# ── 5. deploy ─────────────────────────────────────────────────────────────
phase "5/6 deploy the gym Worker (from gym) + the gym Fly app"
if [ "$deploy" = "0" ]; then
  say "--skip-deploy: leaving both deployments as they are"
else
  if [ "$DRY" = "1" ]; then
    say "DRY-RUN would: (cd $WT/apps/com && clean-build-com.sh && predeploy-com.sh && wrangler deploy --config $CFG) with the migration gate on $D1; never the production static Worker"
  else
    # NOT `npm run deploy`: that script deploys the production static Worker `flagship-webapp`
    # first, which owns webapp./remote.flagshipserver.com. Once a gym run put the gym webapp (its
    # own CA pin) live there. The gym Worker serves its own webapp on webapp.gym., so the gym path
    # runs the same build and predeploy gates and then deploys flagship-com-gym only.
    if ! out="$(cd "$WT/apps/com" && export FLAGSHIP_GYM_DEPLOY=1 FLAGSHIP_MIGRATION_CHECK_DB="$D1" FLAGSHIP_MIGRATION_CHECK_CONFIG="$CFG" \
        && { bash ../../scripts/clean-build-com.sh \
        && FLAGSHIP_CHECK_PROD_MIGRATIONS=1 bash ../../scripts/predeploy-com.sh \
        && npx wrangler deploy --config "$CFG" ${GYM_INSTALLER_GIT_REF:+--var "DEMO_INSTALLER_GIT_REF:$GYM_INSTALLER_GIT_REF"}; } 2>&1)"; then
      echo "$out" | tail -30
      die "gym Worker deploy failed"
    fi
    echo "$out" | grep -E 'Current Version ID|migration-check|Uploaded' | sed 's/^/  /' || true
  fi
  if [ "$fly_deploy" = "1" ]; then
    if [ "$DRY" = "1" ]; then
      say "DRY-RUN would: flyctl deploy -c $FLY_CONFIG -a $FLY_APP --remote-only --strategy=immediate"
    else
      if [ "${GYM_MESH:-}" = on ]; then
        flyctl secrets list -a "$FLY_APP" 2>/dev/null | grep -w 'FLAGSHIP_RELAY_KEY_SEED' >/dev/null \
          || die "GYM_MESH=on but $FLY_APP has no FLAGSHIP_RELAY_KEY_SEED secret (docs/runbooks/relay-mesh.md \"Gym\")"
      fi
      # The relays are stopped between runs: start them first so the deploy replaces a running machine.
      GYM_WRANGLER_DIR="$WT/apps/com" bash "$REPO/scripts/gym-relays.sh" on || die "could not start the gym relays"
      (cd "$WT" && flyctl deploy -c "$FLY_CONFIG" -a "$FLY_APP" --remote-only --strategy=immediate --yes 2>&1 | tail -3 | sed 's/^/  /') \
        || die "gym Fly deploy failed"
    fi
  fi
fi
run flyctl scale count 1 -a "$FLY_APP" --yes
# A deploy with --strategy=immediate can still be replacing a machine when it returns ("machine getting replaced,
# refusing to start"): retry the start for up to two minutes before giving up.
if [ "$DRY" = "1" ]; then
  run bash "$REPO/scripts/gym-relays.sh" on
else
  relays_up=0
  for attempt in 1 2 3 4 5 6 7 8; do
    if GYM_WRANGLER_DIR="$WT/apps/com" bash "$REPO/scripts/gym-relays.sh" on; then relays_up=1; break; fi
    say "the gym relays did not start yet (attempt $attempt of 8); retrying in 15 s"
    sleep 15
  done
  [ "$relays_up" = 1 ] || die "could not start the gym relays after the deploy"
fi

# ── 5b. test CA ───────────────────────────────────────────────────────────
# docs/gym-test-acme.md: when the gym Worker issues from the gym's Pebble (ISSUANCE_ACME_DIRECTORY in $CFG), restart
# it so the run starts on a fresh root and an empty state. .com registers its ACME account again on its own when the CA
# has forgotten it; the live runner fetches the new root. GYM_ACME_RESTART=0 keeps the running Pebble.
ACME_DIR="$(grep -E '^[[:space:]]*ISSUANCE_ACME_DIRECTORY[[:space:]]*=' "$WT/apps/com/$CFG" 2>/dev/null | head -1 | sed -E 's/^[^=]*=[[:space:]]*"([^"]*)".*/\1/' || true)"
phase "5b test CA (${ACME_DIR:-none, Lets Encrypt})"
if [ -z "$ACME_DIR" ]; then
  say "the gym Worker issues from Let's Encrypt: this is the real-LE lane, or the test CA isn't configured"
elif [ "$deploy" = "0" ] || [ "${GYM_ACME_RESTART:-1}" = "0" ]; then
  say "leaving the test CA running"
else
  case "$ACME_DIR" in
    https://flagship-acme-gym.fly.dev/*) ;;
    *) die "ISSUANCE_ACME_DIRECTORY in $CFG names $ACME_DIR, not the gym's Pebble (flagship-acme-gym); refusing to restart anything" ;;
  esac
  run flyctl apps restart "$ACME_APP"
  if [ "$DRY" != "1" ]; then
    ok=0
    for _ in $(seq 1 30); do
      if curl -fsS --max-time 10 "$ACME_DIR" >/dev/null 2>&1 && curl -fsS --max-time 10 "${ACME_DIR%/dir}/roots/0" >/dev/null 2>&1; then ok=1; break; fi
      sleep 5
    done
    [ "$ok" = 1 ] || die "the gym's test CA did not come back: $ACME_DIR"
    say "test CA up: root $(curl -fsS --max-time 10 "${ACME_DIR%/dir}/roots/0" | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 | cut -c1-23)…"
  fi
fi

# ── 6. health ─────────────────────────────────────────────────────────────
phase "6/6 health"
if [ "$DRY" = "1" ]; then
  say "DRY-RUN would poll: $CONTROL_HEALTH and $SERVICES_HEALTH → 200"
  echo "✓ gym-refresh DRY-RUN OK"
  exit 0
fi
wait_200() {
  for _ in $(seq 1 30); do
    if curl -fsS --max-time 10 "$1" >/dev/null 2>&1; then return 0; fi
    sleep 10
  done
  return 1
}
wait_200 "$CONTROL_HEALTH" || die "gym control plane not healthy: $CONTROL_HEALTH"
say "control plane 200"
wait_200 "$SERVICES_HEALTH" || die "gym data plane not healthy: $SERVICES_HEALTH"
say "data plane 200"
echo "✓ gym-refresh OK — gym $(git -C "$WT" rev-parse --short HEAD) on main $(git -C "$REPO" rev-parse --short "$BASE")"
