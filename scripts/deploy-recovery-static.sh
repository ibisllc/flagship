#!/usr/bin/env bash
# Deploy the recovery surface (recovery.flagshipserver.com) as its own static Worker,
# flagship-recovery (apps/recovery-static; pq-suites.md §32.5, q01-plan-v2 P11, owner decision O-5).
#
#   bash scripts/deploy-recovery-static.sh          production (flagship-recovery)
#   bash scripts/deploy-recovery-static.sh --gym    the gym twin (flagship-recovery-gym, recovery.gym.)
#
# Run it by hand, on its own. It refuses (scripts/recovery-release.ts deploy-guard; there is no
# override) unless:
#   - HEAD is on origin/main and the tree is clean (production);
#   - a signature in release/recovery/<manifest sha256>.json, made with the release YubiKey
#     (`npx tsx scripts/recovery-release.ts sign --sign`), names exactly the build it is about to
#     upload and verifies under RECOVERY_RELEASE_PIN, Ed25519 and PQ halves both (production);
#   - its own token is set, FLAGSHIP_RECOVERY_DEPLOY_TOKEN (gym: FLAGSHIP_RECOVERY_GYM_DEPLOY_TOKEN),
#     with FLAGSHIP_RECOVERY_ACCOUNT_ID;
#   - it was not started by the .com deploy, the webapp deploy, release.sh or the gym.
# wrangler then runs with an EMPTY environment and a throwaway HOME: only that token, never a
# wrangler login or another CLOUDFLARE_* variable. Afterwards every live file is fetched and
# compared with the signed build.
#
# The .com and webapp deploys refuse in turn when the recovery token is in their environment or
# when either Worker routes a recovery. host (scripts/static-assets.ts recoveryIsolationFindings).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

target_flag=()
token_var=FLAGSHIP_RECOVERY_DEPLOY_TOKEN
env_args=()
if [ "${1:-}" = "--gym" ]; then
  target_flag=(--gym)
  token_var=FLAGSHIP_RECOVERY_GYM_DEPLOY_TOKEN
  env_args=(--env gym)
  shift
fi

# Builds apps/recovery-static/public for the target and refuses unless it may go live.
# Any other argument is refused there (it could rename the Worker or pick another config).
npx tsx scripts/recovery-release.ts deploy-guard ${target_flag[@]+"${target_flag[@]}"} "$@"

token="${!token_var}"
account="${FLAGSHIP_RECOVERY_ACCOUNT_ID}"
wrangler_bin="$(command -v wrangler || true)"
[ -n "$wrangler_bin" ] || { echo "wrangler is not on PATH" >&2; exit 1; }
node_dir="$(dirname "$(command -v node)")"

scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch/home" "$scratch/config"

(
  cd apps/recovery-static
  env -i \
    PATH="$node_dir:/usr/bin:/bin" \
    HOME="$scratch/home" \
    XDG_CONFIG_HOME="$scratch/config" \
    CLOUDFLARE_API_TOKEN="$token" \
    CLOUDFLARE_ACCOUNT_ID="$account" \
    WRANGLER_SEND_METRICS=false \
    "$wrangler_bin" deploy ${env_args[@]+"${env_args[@]}"}
)

# The custom domain can take a moment to serve the new version.
for attempt in 1 2 3 4 5 6; do
  if npx tsx scripts/recovery-release.ts verify-live ${target_flag[@]+"${target_flag[@]}"}; then
    exit 0
  fi
  echo "verify-live: attempt $attempt failed; retrying in 10 s" >&2
  sleep 10
done
echo "The live recovery host does not serve the signed build. Investigate before anything else (docs/runbooks/recovery-subdomain.md)." >&2
exit 1
