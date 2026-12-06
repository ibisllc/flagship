import { BOX_RELEASE } from "./boxReleaseConfig.js";
import type { InstallBlob } from "@flagship/protocol";
import { ENGINE_APT_PACKAGES, ENGINE_SETUP_BLOCK, type BoxStack } from "./boxStack.js";
import { INSTALL_BOX_ARTIFACT_SH, VERIFY_BOX_ARTIFACT_SH } from "./boxInstallerScripts.js";
import { bytesToHex } from "./hex.js";

function b64Utf8(s: string): string {
  // The Worker's V8 has btoa. Encode the string to ASCII-safe form
  // first via TextEncoder + iteration (the input is always ASCII for
  // the install-blob shape — hex / urls / usernames / numbers).
  const bytes = new TextEncoder().encode(s);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  // Workers global btoa is available in the workerd runtime; fall back
  // to a tiny inline encoder for the unit-test (node) environment.
  if (typeof (globalThis as { btoa?: (s: string) => string }).btoa === "function") {
    return (globalThis as { btoa: (s: string) => string }).btoa(bin);
  }
  return Buffer.from(bin, "binary").toString("base64");
}

/**
 * Build the cloud-config YAML that Hetzner hands to cloud-init. The
 * resulting blob is plain ASCII ≤ ~16 KB; well under Hetzner's
 * `user_data` cap (~64 KB).
 *
 * Exported so the unit test can eyeball the script Hetzner will run
 * (same convention as buildCloudInitUserData in W11).
 *
 * Inputs:
 *   - installBlobJson  the SAME InstallBlobJsonShort shape the W11
 *                      build-ticket persists; the bootstrap drops it
 *                      verbatim at /var/flagship/install-blob.json so
 *                      install-helper.ts sign-server-register reads it.
 *   - installerGitRef  the exact 40-hex commit whose signed box artifact is installed.
 */
export function buildCloudConfigUserData(args: {
  installBlobJson: string;
  installerGitRef: string;
  /**
   * Demo User IRK private key (hex). Shipped on the demo cloud-init path
   * so the box can mint the IRK-signed entitlement bundle (N12b) after
   * generating its STK identity, then shred this file. The IRK is
   * deterministic-from-KEK for demo accounts; the KEK is the real
   * secret. Real installs deliver the bundle from the phone instead and
   * never ship the IRK priv.
   */
  demoUserIrkPrivHex: string;
  /**
   * gating v2 — the owner's STABLE AID pubkey (hex). Pinned into the box config
   * (ownerAidPubHex) so the daemon verifies AID-signed service-invite create/
   * revoke + the box-as-authority redeem. Deterministic-from-KEK for demo; a
   * real install would carry it from the signed blob. OPTIONAL: absent ⇒ the
   * config omits it and the box falls back to owner-IRK verification.
   */
  ownerAidPubHex?: string;
  /**
   * The account's ADMIN MASTER ROOT keypair (hex), when the demo account is
   * admin-pinned (`.com` stores `adminRootPubHex`). Both halves are required
   * TOGETHER and change how the box authorizes itself:
   *   - the PUB is pinned into the box config (`adminRootPubHex`) so the daemon's
   *     local self-check (`authorizeSensitiveOrder`) accepts an admin-signed
   *     RootEntitlement, and
   *   - the PRIV signs the minted RootEntitlement instead of the IRK, because the
   *     tunnel hub verifies an admin-pinned account's RootEntitlement against the
   *     admin root ONLY (no IRK fallback — `apps/web/src/tunnel/tunnelHub.ts`).
   * WITHOUT this the box self-mints an IRK-signed entitlement that the hub
   * rejects at HELLO (`rootEntitlement signature failed verification`) and never
   * serves. Deterministic-from-KEK for demo (`deriveDemoAdminRoot`). OPTIONAL:
   * absent ⇒ legacy IRK-signed path (correct only for un-pinned accounts).
   */
  adminRootPubHex?: string;
  adminRootPrivHex?: string;
  /**
   * False: the box gets no account key and asks the phone for its blessing like a real box (the
   * entitlement relay), carrying its first-contact proof (the live gym's first-contact group). Default true.
   */
  selfMintEntitlements?: boolean;
  /**
   * The container stack (protocol boxStack.ts): "arch-v2" (Podman + the Rust path) or "classic"
   * (Docker + TS). Default: the release's `newBoxStack`, so gym boxes are built like real new ones;
   * the release gym runs both.
   */
  stack?: BoxStack;
  /**
   * GYM ONLY: an SSH public key added to root's authorized_keys, so a gym box that never comes up can
   * still be read (its daemon log is otherwise only reachable over the HTTPS it failed to get).
   */
  debugSshPublicKey?: string;
  /**
   * GYM ONLY: the box's sealing key (SWK) instead of a random one. A migration's
   * new box must hold the old box's SWK to open its backup; a real phone derives
   * both from the account (deriveSWK), so the gym passes the same derived value
   * to both boxes. Absent ⇒ a random SWK, as before.
   */
  swkHex?: string;
  /** GYM ONLY: FLAGSHIP_BACKUP_INTERVAL_MS (the peer-backup pass; ≥ 60 s, default 6 h). */
  backupIntervalMs?: number;
}): string {
  const blobB64 = b64Utf8(args.installBlobJson);
  if (!/^[0-9a-f]{64}$/i.test(args.demoUserIrkPrivHex)) {
    throw new Error("buildCloudConfigUserData: demoUserIrkPrivHex must be 32-byte hex");
  }
  if (args.ownerAidPubHex !== undefined && !/^[0-9a-f]{64}$/i.test(args.ownerAidPubHex)) {
    throw new Error("buildCloudConfigUserData: ownerAidPubHex must be 32-byte hex");
  }
  // admin root pub+priv are all-or-nothing: pinning the pub without the priv
  // (or vice-versa) would leave the box unable to satisfy both the local
  // self-check AND the hub, i.e. the exact bug this arg fixes.
  if ((args.adminRootPubHex === undefined) !== (args.adminRootPrivHex === undefined)) {
    throw new Error("buildCloudConfigUserData: adminRootPubHex and adminRootPrivHex must be provided together");
  }
  if (args.adminRootPubHex !== undefined && !/^[0-9a-f]{64}$/i.test(args.adminRootPubHex)) {
    throw new Error("buildCloudConfigUserData: adminRootPubHex must be 32-byte hex");
  }
  if (args.adminRootPrivHex !== undefined && !/^[0-9a-f]{64}$/i.test(args.adminRootPrivHex)) {
    throw new Error("buildCloudConfigUserData: adminRootPrivHex must be 32-byte hex");
  }
  if (args.swkHex !== undefined && !/^[0-9a-f]{64}$/i.test(args.swkHex)) {
    throw new Error("buildCloudConfigUserData: swkHex must be 32-byte hex");
  }
  if (args.backupIntervalMs !== undefined && (!Number.isSafeInteger(args.backupIntervalMs) || args.backupIntervalMs < 60_000)) {
    throw new Error("buildCloudConfigUserData: backupIntervalMs must be an integer ≥ 60000");
  }
  const swkLine = args.swkHex
    ? `printf '%s' '${args.swkHex.toLowerCase()}' > /var/flagship/swk.hex`
    : `openssl rand -hex 32 > /var/flagship/swk.hex 2>/dev/null \\
    || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \\n' > /var/flagship/swk.hex`;
  const backupEnvLine = args.backupIntervalMs !== undefined ? `\nFLAGSHIP_BACKUP_INTERVAL_MS=${args.backupIntervalMs}` : "";
  // Pinned at TEMPLATE time (deterministic-from-KEK, like the git-ref) — it is
  // NOT in the install blob the bootstrap reads on the VPS.
  const ownerAidConfigField = args.ownerAidPubHex
    ? `,"ownerAidPubHex":"${args.ownerAidPubHex}"`
    : "";
  const adminRootConfigField = args.adminRootPubHex
    ? `,"adminRootPubHex":"${args.adminRootPubHex}"`
    : "";
  // Validate git-ref shape inline (defense in depth — the operator
  // could only have set this via the Worker's wrangler.toml or
  // env-coded default, but the ref still gets shell-substituted in the
  // bootstrap below). Same allowlist as the builder's preseed validator.
  if (!/^[0-9a-f]{40}$/.test(args.installerGitRef)) {
    throw new Error("buildCloudConfigUserData: installerGitRef must be an exact 40-character commit");
  }
  // The bootstrap script is heredoc-quoted ('EOF') so cloud-init does
  // NOT expand its $vars at template time — they expand on the VPS.
  // Variables we want resolved at TEMPLATE time (only the git-ref)
  // are inlined directly via JS interpolation.
  const stack: BoxStack = args.stack ?? BOX_RELEASE.newBoxStack;
  const engineBlock =
    stack === "classic"
      ? `apt-get install -y --no-install-recommends docker.io docker-compose apparmor \\
    || echo "[flagship-bootstrap] WARNING: docker install failed; apps won't run"
command -v docker >/dev/null 2>&1 || apt-get install -y --no-install-recommends docker-cli \\
    || echo "[flagship-bootstrap] WARNING: no docker CLI; apps won't run"
# apparmor provides apparmor_parser — Debian enables AppArmor, and without the
# parser \`docker run\` fails to load the docker-default profile (exit 127), so
# NO container ever starts. (Surfaced installing a real service on a gym box.)
systemctl enable --now docker.service 2>/dev/null || echo "[flagship-bootstrap] WARNING: docker enable failed"`
      : `# Architecture v2, as on a real new box (protocol boxStack.ts): Podman and the Rust path.
apt-get install -y --no-install-recommends ${ENGINE_APT_PACKAGES} apparmor \\
    || echo "[flagship-bootstrap] WARNING: podman install failed; apps won't run"
${ENGINE_SETUP_BLOCK}systemctl daemon-reload 2>/dev/null || true
systemctl enable --now podman.socket 2>/dev/null || echo "[flagship-bootstrap] WARNING: podman socket enable failed"`;
  const bootstrap = `#!/bin/bash
# Flagship cloud-init-direct bootstrap (W13).
#
# Runs ONCE on the freshly-booted debian-12 VPS via cloud-init runcmd.
# Does everything installer/install.sh does, minus the partman/d-i
# scaffolding and the trailer parse. The
# install-blob is already at /var/flagship/install-blob.json (written
# by write_files above).
#
# Failure mode: each step appends to /var/log/flagship-bootstrap.log;
# a stalled step leaves enough to debug via journalctl + ssh.

set -uo pipefail
exec >>/var/log/flagship-bootstrap.log 2>&1
date
echo "[flagship-bootstrap] starting"

GIT_REF="${args.installerGitRef}"

# 1. Install build deps FIRST — debian-12 cloud images do NOT ship
#    jq, git, or node by default. Install jq/git/curl/cryptsetup first,
#    then layer on Node.js 20 from NodeSource (Debian-12 only ships
#    Node 18, but flagship + @noble/curves + @peculiar/x509 all need
#    Node 20+ — specifically crypto.getRandomValues as a global, added
#    in Node 19). docker-compose-v2 is not a Debian-12 package; drop
#    it. Daemon registration doesn't need docker on the demo path.
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \\
    git curl jq ca-certificates xxd cryptsetup lvm2 gnupg openssl \\
    || echo "[flagship-bootstrap] WARNING: some apt packages failed; check above"
# Docker on a SEPARATE line so a docker failure can never break the core
# packages (git/curl/jq) the bootstrap depends on — a single bad name aborts the
# whole apt invocation. Debian 12's docker.io bundles the CLI; Debian 13 splits it into
# docker-cli (only a Recommends, so --no-install-recommends drops it, and without it the
# daemon's broker never answers). It goes on its own line: on 12 the name does not exist.
${engineBlock}

# Node ships inside the signed box release (SEC-NODE-001); no NodeSource repository.
apt-get install -y --no-install-recommends xxd openssl \\
    || echo "[flagship-bootstrap] WARNING: xxd/openssl install failed"

# 2. Read the install-blob fields the daemon needs (jq is now installed).
BLOB_JSON=/var/flagship/install-blob.json
SERVER_DOMAIN="$(jq -r .serverDomain "$BLOB_JSON")"
USERNAME="$(jq -r .username "$BLOB_JSON")"
SERVER_NAME="$(jq -r .serverName "$BLOB_JSON")"
REGISTRATION_URL="$(jq -r .registrationUrl "$BLOB_JSON")"
PHONE_DELEGATED_PUBKEY="$(jq -r .phoneDelegatedPubKey "$BLOB_JSON")"
AUTH_CODE_SERIAL="$(jq -r .authCode.serial "$BLOB_JSON")"
# The account (owner) IRK pubkey. The box pins this as the verifier for every
# owner-signed request (front-page / journal / power / dead-man). On the demo
# path it's the deterministic demo User IRK the admin minted into the blob.
USER_IRK_PUB="$(jq -r .authCode.userPubKey "$BLOB_JSON")"
echo "[flagship-bootstrap] domain=$SERVER_DOMAIN user=$USERNAME ref=$GIT_REF"

# Provisioning observability — POST a canonical ProvisionStatusPhase to the
# SINGLE order-status channel (POST /api/order/<serial>/status) so the phone's
# install-progress tracks each step instead of staring at a black box. Keyed by
# the auth-code serial the box already holds (a capability the phone + installer
# share). ALWAYS fail-open: a progress POST that errors MUST NOT abort the
# install (|| true on every call). CTRL_BASE is derived from the registration
# URL, which always points at the same .com origin.
CTRL_BASE="$(echo "$REGISTRATION_URL" | sed 's|/api/server/register$||')"
report_phase() {
    # $1 = canonical ProvisionStatusPhase, $2 = optional detail (with error)
    local _phase="$1"; local _detail="\${2:-}"
    echo "[flagship-bootstrap] phase=$_phase"
    if [ -n "$_detail" ]; then
        curl -fsS -m 10 -X POST -H "content-type: application/json" \\
            --data "{\\"phase\\":\\"$_phase\\",\\"detail\\":\\"$_detail\\"}" \\
            "$CTRL_BASE/api/order/$AUTH_CODE_SERIAL/status" >/dev/null 2>&1 || true
    else
        curl -fsS -m 10 -X POST -H "content-type: application/json" \\
            --data "{\\"phase\\":\\"$_phase\\"}" \\
            "$CTRL_BASE/api/order/$AUTH_CODE_SERIAL/status" >/dev/null 2>&1 || true
    fi
}
report_phase booting

# 3. Persist install-time facts the daemon reads on every boot.
mkdir -p /var/flagship /boot/flagship
echo "$SERVER_DOMAIN"          > /var/flagship/server-domain
echo "$USERNAME"               > /var/flagship/username
echo "$SERVER_NAME"            > /var/flagship/server-name
echo "$PHONE_DELEGATED_PUBKEY" > /var/flagship/phone-delegated.pub
echo "$AUTH_CODE_SERIAL"       > /var/flagship/auth-code-serial
cp "$BLOB_JSON" /boot/install-blob.json
echo "$PHONE_DELEGATED_PUBKEY" > /boot/phone-delegated.pub
echo "$REGISTRATION_URL"       > /boot/registration-url
echo "$SERVER_DOMAIN"          > /boot/server-domain
echo "$GIT_REF"                > /boot/installer-ref

# 4. Generate a random LUKS first-boot key. W13 demo path does NOT
#    re-key root (debian-12's rootfs stays plaintext), but we still
#    mint + seal + upload the key so the contract surface with
#    .com/sealed-luks-key is preserved — drop-in for the W13→(b) volume
#    follow-up.
LUKS_KEY=/run/flagship-luks.key
mkdir -p /run
head -c 64 /dev/urandom > "$LUKS_KEY"
chmod 600 "$LUKS_KEY"

# 5. Install the signed box release (SEC-INSTALL-001): exact commit, k-of-n signed
# manifest, digest, sequence and Node floor are all checked before anything runs.
case "$(dpkg --print-architecture)" in
    amd64) BOX_ARCH=amd64 ;;
    arm64) BOX_ARCH=arm64 ;;
    *) echo "[flagship-bootstrap] FATAL: unsupported architecture"; exit 1 ;;
esac
BOX_ARTIFACT_NAME="flagship-box-\${GIT_REF:0:12}-$BOX_ARCH"
BOX_ARTIFACT_BASE="${BOX_RELEASE.artifactBase}"
mkdir -p /usr/local/lib/flagship-installer /var/flagship
cat > /usr/local/lib/flagship-installer/verify-box-artifact.sh <<'FLAGSHIP_VERIFY_BOX_ARTIFACT_EOF'
${VERIFY_BOX_ARTIFACT_SH}
FLAGSHIP_VERIFY_BOX_ARTIFACT_EOF
cat > /usr/local/lib/flagship-installer/install-box-artifact.sh <<'FLAGSHIP_INSTALL_BOX_ARTIFACT_EOF'
${INSTALL_BOX_ARTIFACT_SH}
FLAGSHIP_INSTALL_BOX_ARTIFACT_EOF
chmod 755 /usr/local/lib/flagship-installer/*.sh
report_phase installing
for _ext in tar.gz manifest.json; do
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --max-time 1800 \\
        -o "/var/tmp/$BOX_ARTIFACT_NAME.$_ext" "$BOX_ARTIFACT_BASE/$BOX_ARTIFACT_NAME.$_ext" \\
        || { echo "[flagship-bootstrap] FATAL: could not download $BOX_ARTIFACT_NAME.$_ext"; exit 1; }
done
BOX_ARTIFACT_SHA="$(jq -er .manifest.artifactSha256 "/var/tmp/$BOX_ARTIFACT_NAME.manifest.json")" \\
    || { echo "[flagship-bootstrap] FATAL: the release manifest has no digest"; exit 1; }
bash /usr/local/lib/flagship-installer/install-box-artifact.sh \\
    --manifest "/var/tmp/$BOX_ARTIFACT_NAME.manifest.json" \\
    --artifact "/var/tmp/$BOX_ARTIFACT_NAME.tar.gz" \\
    --trust-keys "${BOX_RELEASE.trust.keys.join(",")}" \\
    --threshold ${BOX_RELEASE.trust.threshold} \\
    --expect-sha256 "$BOX_ARTIFACT_SHA" \\
    --expect-commit "$GIT_REF" \\
    --arch "$BOX_ARCH" \\
    --node-floor ${BOX_RELEASE.nodeFloor} \\
    --min-sequence ${BOX_RELEASE.minSequence}${BOX_RELEASE.pqInstallerArgs} \\
    || { echo "[flagship-bootstrap] FATAL: the box release was refused"; exit 1; }
rm -f "/var/tmp/$BOX_ARTIFACT_NAME".*
cd /opt/flagship
report_phase downloading

# 6. Generate server identity.
mkdir -p /var/flagship/identity
chmod 700 /var/flagship/identity
flagship-tsx scripts/install-helper.ts gen-identity \\
    --out-priv /var/flagship/identity/identity.priv.hex \\
    --out-pub  /var/flagship/identity/identity.pub.hex \\
    --out-pem  /boot/identity.pem
chmod 600 /var/flagship/identity/identity.priv.hex /boot/identity.pem
SERVER_IDENTITY_PRIV_HEX="$(tr -d '\\n' < /var/flagship/identity/identity.priv.hex)"
SERVER_IDENTITY_PUB_HEX="$(tr -d '\\n' < /var/flagship/identity/identity.pub.hex)"
# The server join (pq-suites §28.12): the ML-DSA and receive-key seeds made now, for flagship-keyd to move in.
for _seed in identity-mldsa identity-kem; do
    (umask 077; head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \\n' > "/var/flagship/identity/$_seed.priv.hex")
done
report_phase downloading

# 6b. Mint the IRK-signed entitlement bundle the daemon presents on
#     every tunnel HELLO (N12b). The RootEntitlement binds this box's
#     STK (the identity pubkey just generated) to its canonical FQDN,
#     signed by the demo User IRK. The hub routes both the pod canonical
#     AND its one-label app children off this single root canonical via
#     the registry wildcard fallback, so no ServiceEntitlement is needed
#     for the demo to serve. Without this file the daemon exits 1
#     (entitlement bundle not found) and never serves. The demo IRK priv
#     was written by cloud-init write_files at /run/flagship-demo-irk.hex;
#     we shred it right after.
#     On an ADMIN-PINNED account the RootEntitlement MUST be signed by the admin
#     master root, not the IRK — the hub verifies a pinned account's root order
#     against adminRootPub only. When the admin priv was shipped we sign with it;
#     otherwise (un-pinned account) we fall back to the IRK. Both files are
#     shredded after minting.
DEMO_IRK_PRIV_FILE=/run/flagship-demo-irk.hex
ADMIN_ROOT_PRIV_FILE=/run/flagship-demo-admin-root.hex
MINT_PRIV_HEX=""
if [ -s "$ADMIN_ROOT_PRIV_FILE" ]; then
    MINT_PRIV_HEX="$(tr -d '\\n' < "$ADMIN_ROOT_PRIV_FILE")"
    echo "[flagship-bootstrap] minting entitlement with the admin master root (pinned account)"
elif [ -s "$DEMO_IRK_PRIV_FILE" ]; then
    MINT_PRIV_HEX="$(tr -d '\\n' < "$DEMO_IRK_PRIV_FILE")"
    echo "[flagship-bootstrap] minting entitlement with the owner IRK (un-pinned account)"
fi
if [ -n "$MINT_PRIV_HEX" ]; then
    flagship-tsx scripts/install-helper.ts mint-entitlements \\
        --irk-priv "$MINT_PRIV_HEX" \\
        --pod-pub "$SERVER_IDENTITY_PUB_HEX" \\
        --username "$USERNAME" \\
        --pod-canonical "$SERVER_DOMAIN" \\
        --out /var/flagship/entitlements.json \\
        || echo "[flagship-bootstrap] WARNING: mint-entitlements failed; daemon will not serve"
    chmod 600 /var/flagship/entitlements.json 2>/dev/null || true
    # The admin's once-per-server grant for *.<user> (what an admin device signs for a real account),
    # so the box's certificate also covers the account's app names.
    flagship-tsx scripts/install-helper.ts mint-wildcard-grant \\
        --priv "$MINT_PRIV_HEX" \\
        --pod-pub "$SERVER_IDENTITY_PUB_HEX" \\
        --username "$USERNAME" \\
        --server-domain "$SERVER_DOMAIN" \\
        --out /var/flagship/server-wildcard-grant.json \\
        || echo "[flagship-bootstrap] WARNING: mint-wildcard-grant failed; app names get no certificate"
    shred -u "$DEMO_IRK_PRIV_FILE" 2>/dev/null || rm -f "$DEMO_IRK_PRIV_FILE"
    shred -u "$ADMIN_ROOT_PRIV_FILE" 2>/dev/null || rm -f "$ADMIN_ROOT_PRIV_FILE"
    echo "[flagship-bootstrap] entitlement bundle minted; signing privs shredded"
else
    echo "[flagship-bootstrap] WARNING: no signing priv at $ADMIN_ROOT_PRIV_FILE or $DEMO_IRK_PRIV_FILE; cannot mint entitlements"
fi

# 7. Keep the LUKS key inside the encrypted root until the first-boot register step seals the account's copy
#    (pq-suites.md §31.2): the seal needs the box's read token, so it runs after registration.
install -m 600 "$LUKS_KEY" /var/flagship/disk-backup-pending.key
shred -u "$LUKS_KEY" 2>/dev/null || rm -f "$LUKS_KEY"

# 7b. Daemon environment. server-daemon reads its two REQUIRED inputs
#     (FLAGSHIP_SUBDOMAIN + FLAGSHIP_IDENTITY_PRIV_HEX) from the process
#     env only; without them it logs "Missing required inputs" and exits
#     2. systemd loads this file via EnvironmentFile= in the unit below.
#     FLAGSHIP_CONTROL_PLANE_BASE_URL pins the daemon to the SAME control
#     plane that provisioned it (CTRL_BASE, derived from the blob's
#     registrationUrl), so hub-discovery (/api/services/endpoints), ACME
#     DNS-01, and the status heartbeat all target this env. Prod boxes get
#     the default flagshipserver.com; a test env (gym) gets
#     gym.flagshipserver.com → the box lands in the gym's hub + DNS zone
#     instead of contaminating (or vanishing into) prod.
mkdir -p /etc/flagship
# Server config (FLAGSHIP_CONFIG). Gives the daemon the owner IRK so
# wireOwnerHandlers() mounts the owner-signed API — front-page (owner-assignable
# apex), journal (IRK-signed diagnostics), power, dead-man. WITHOUT a config the
# daemon logs "FLAGSHIP_CONFIG not provided; skipping local HTTP API" and every
# one of those endpoints 404s (the cfg===null short-circuit). bakPublicKey reuses
# the phone-delegated key — a valid 32-byte pub, and it's NOT on the owner-verify
# path (that's irkPublicKey). A malformed config fails closed (daemon falls back
# to no-cfg), so this never blocks the cert/serving bring-up.
# The account pin the recipe carries (pq-suites §28.5): the box runs its auth-state holder from it.
ACCOUNT_PIN_JSON="$(jq -c 'if ((.accountId | type) == "string") and ((.genesisHash | type) == "string")
    then {accountId, authGenesisHash: .genesisHash} + (if (.headVersion | type) == "number" then {authHeadVersion: .headVersion, authHeadHash: .headHash} else {} end)
    else {} end' "$BLOB_JSON")"
cat > /etc/flagship/config.json <<CFGEOF
{"serverId":"$SERVER_DOMAIN","userId":"$USERNAME","bakPublicKey":"$PHONE_DELEGATED_PUBKEY","irkPublicKey":"$USER_IRK_PUB"${ownerAidConfigField}${adminRootConfigField}}
CFGEOF
jq -c --argjson pin "$ACCOUNT_PIN_JSON" '. + $pin' /etc/flagship/config.json > /etc/flagship/config.json.new && mv /etc/flagship/config.json.new /etc/flagship/config.json
chmod 600 /etc/flagship/config.json
# Sealing key (SWK). The daemon constructs the ServicePlatform — i.e. the whole
# services / build / deploy / screens / vibe surface — ONLY when it has
# host{username,irkPub} (the config above) AND an SWK. Nothing else mints one, so
# generate a random 32-byte SWK here: this is what flips a demo box from
# "cert+serve only" (GET /api/services → 503) to a full app-hosting box. (The
# demo root is plaintext, so this is a TEST sealing key, not a real at-rest key.)
${swkLine}
chmod 600 /var/flagship/swk.hex
cat > /etc/flagship/daemon.env <<ENVEOF
FLAGSHIP_SUBDOMAIN=$SERVER_DOMAIN
FLAGSHIP_IDENTITY_PRIV_HEX=$SERVER_IDENTITY_PRIV_HEX
FLAGSHIP_CONTROL_PLANE_BASE_URL=$CTRL_BASE
FLAGSHIP_CONFIG=/etc/flagship/config.json
FLAGSHIP_SWK_HEX=$(cat /var/flagship/swk.hex)
FLAGSHIP_PSK_PUB_HEX=$PHONE_DELEGATED_PUBKEY
FLAGSHIP_LLM_DEFAULT_MODEL_OPENAI=gpt-4o-mini${backupEnvLine}
ENVEOF
chmod 600 /etc/flagship/daemon.env

# 8. Write systemd units. Three pieces, in order:
#      flagship-data-services  — docker-compose'd postgres/forgejo/chromium
#      flagship-daemon         — the actual server-daemon
#      flagship-first-boot-register — one-shot, POSTs /api/server/register
cat > /etc/sysctl.d/90-flagship-hardening.conf <<'SYSCTL'
# SEC-KEY-003: no core dumps anywhere; a crashed daemon must not leave key material on disk.
fs.suid_dumpable = 0
kernel.core_pattern = |/bin/false
SYSCTL
sysctl -q -p /etc/sysctl.d/90-flagship-hardening.conf 2>/dev/null || true
cat > /etc/systemd/system/flagship-daemon.service <<'UNIT'
[Unit]
Description=Flagship server daemon
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
WorkingDirectory=/opt/flagship
EnvironmentFile=/etc/flagship/daemon.env
# SEC-KEY-003: a crash must never write key material to disk, and files the daemon
# creates are private by default.
LimitCORE=0
UMask=0077
ExecStart=/usr/local/bin/node --disable-warning=ExperimentalWarning packages/server-daemon/dist/index.js
# always, NOT on-failure: the daemon exits 0 to request a self-restart after
# provisioning a post-boot secret (SWK/CGK deposit), rotating the admin root, or
# committing an update (server-daemon/src/index.ts). on-failure would treat
# exit 0 as success and leave the box dead after it consumes its SWK.
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
UNIT

cat > /etc/systemd/system/flagship-first-boot-register.service <<UNIT
[Unit]
Description=Flagship first-boot registration with .com
After=network-online.target
Wants=network-online.target
ConditionPathExists=!/var/flagship/registered.flag

[Service]
Type=oneshot
WorkingDirectory=/opt/flagship
ExecStart=/usr/local/sbin/flagship-first-boot-register.sh

[Install]
WantedBy=multi-user.target
UNIT

# Write the register wrapper as a real script — easier to debug than a
# multi-line ExecStart with backslash continuations + systemd quoting.
cat > /usr/local/sbin/flagship-first-boot-register.sh <<'WRAPPER'
#!/bin/bash
set -uo pipefail
exec >>/var/log/flagship-first-boot-register.log 2>&1
date
echo "[register] starting"
cd /opt/flagship
. /etc/flagship-bootstrap.env
NOW=$(date +%s%3N)
if [ -n "\${SERVER_IDENTITY_PRIV_HEX:-}" ]; then ID_ARGS=(--priv-hex "$SERVER_IDENTITY_PRIV_HEX"); else ID_ARGS=(--keyd-socket /run/flagship-keyd/keyd.sock); fi
flagship-tsx scripts/install-helper.ts sign-server-register "\${ID_ARGS[@]}" \
    --auth-code-blob /var/flagship/install-blob.json \
    > /run/register-payload.json
echo "[register] POST $REGISTRATION_URL"
curl -fsS -X POST -H "content-type: application/json" \
    --data @/run/register-payload.json \
    "$REGISTRATION_URL"
CTRL_BASE=$(echo "$REGISTRATION_URL" | sed 's|/api/server/register$||')
# The server join (pq-suites §28.12): fill the slot reserved for this order, so the account history holds this box's
# keys. Without it the box takes no owner command.
if [ -n "$(jq -r '.enrollmentKeyHex // empty' /var/flagship/install-blob.json)" ]; then
    flagship-tsx scripts/install-helper.ts join-server "\${ID_ARGS[@]}" \\
        --control-plane "$CTRL_BASE" --username "$USERNAME" --server-domain "$SERVER_DOMAIN" \\
        --blob /var/flagship/install-blob.json --wait-ms 300000 \\
        && date > /var/flagship/server-joined.flag \\
        || echo "[register] WARNING: the server did not join the account"
fi
# The account's copy of the disk key (pq-suites.md §31.2): sealed to the recipient of the account's verified
# authorization state (the recipe pins its genesis). Best effort on a demo box: without a pinned account the box
# keeps no copy on .com and logs why.
if [ -s /var/flagship/disk-backup-pending.key ]; then
    if flagship-tsx scripts/install-helper.ts seal-disk-backup "\${ID_ARGS[@]}" \
        --control-plane "$CTRL_BASE" --username "$USERNAME" --server-domain "$SERVER_DOMAIN" \
        --blob /var/flagship/install-blob.json --wait-ms 120000 \
        --in /var/flagship/disk-backup-pending.key > /run/disk-backup.json && [ -s /run/disk-backup.json ]; then
        flagship-tsx scripts/install-helper.ts sign-sealed-key \
            "\${ID_ARGS[@]/--priv-hex/--priv}" \
            --server-id "$SERVER_DOMAIN" \
            --backup /run/disk-backup.json \
            --issued-at "$NOW" \
            > /run/sealed-key-payload.json
        curl -fsS -X POST -H "content-type: application/json" \
            --data @/run/sealed-key-payload.json \
            "$CTRL_BASE/api/server/$SERVER_DOMAIN/sealed-luks-key" \
            || echo "[register] WARNING: the disk-key backup upload failed"
    else
        echo "[register] WARNING: no disk-key backup sealed (the recipe pins no verifiable account state)"
    fi
    shred -u /var/flagship/disk-backup-pending.key 2>/dev/null || rm -f /var/flagship/disk-backup-pending.key
fi
date > /var/flagship/registered.flag
echo "[register] done"
WRAPPER
chmod +x /usr/local/sbin/flagship-first-boot-register.sh

# Stash the variables the wrapper needs (the bootstrap has them in
# scope; systemd's ExecStart sees only the unit's Environment= block).
cat > /etc/flagship-bootstrap.env <<ENV
SERVER_DOMAIN=$SERVER_DOMAIN
USERNAME=$USERNAME
SERVER_NAME=$SERVER_NAME
REGISTRATION_URL=$REGISTRATION_URL
SERVER_IDENTITY_PRIV_HEX=$SERVER_IDENTITY_PRIV_HEX
ENV
chmod 600 /etc/flagship-bootstrap.env

# Data-services oneshot — brings up the docker stack (postgres/forgejo/
# chromium) that data-backed apps + the git/vibe BUILD path need. init.sh
# is idempotent and runs on every boot, retried on failure; the daemon picks the
# stack up once it is healthy, so this never blocks the cert/serve bring-up.
# Same unit as installer/data-services/flagship-data-services.service (a test
# pins them together).
cat > /etc/systemd/system/flagship-data-services.service <<'DSUNIT'
[Unit]
Description=Flagship data-layer (postgres/forgejo/chromium)
After=docker.service podman.socket network-online.target
Wants=network-online.target
StartLimitIntervalSec=2h
StartLimitBurst=40

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=/opt/flagship/installer/data-services
ExecStart=/opt/flagship/installer/data-services/init.sh
TimeoutStartSec=20min
Restart=on-failure
RestartSec=60s

[Install]
WantedBy=multi-user.target
DSUNIT

systemctl daemon-reload
systemctl enable flagship-daemon.service flagship-first-boot-register.service flagship-data-services.service
echo "[flagship-bootstrap] systemd units installed + enabled"

# 9. Run registration INLINE here (don't wait for systemd to pick it
#    up; systemd ordering can lag and we want demoalice's pod to
#    register as soon as the bootstrap finishes).
echo "[flagship-bootstrap] running first-boot register inline"
/usr/local/sbin/flagship-first-boot-register.sh || \\
    echo "[flagship-bootstrap] warning: first-boot register exited non-zero (continuing)"
# The wrapper writes registered.flag only on a successful POST; mirror
# that as the canonical 'registering' phase. The daemon takes over the
# canonical channel from here (pairing → live, or a terminal error).
if [ -e /var/flagship/registered.flag ]; then
    report_phase registering
else
    report_phase error "first-boot register did not complete"
fi
systemctl start flagship-daemon.service || \\
    echo "[flagship-bootstrap] warning: daemon start non-zero (continuing)"

date > /var/flagship/installed.flag
echo "[flagship-bootstrap] done"
`;
  const bootstrapB64 = b64Utf8(bootstrap);
  const irkPrivB64 = b64Utf8(args.demoUserIrkPrivHex + "\n");
  // On an admin-pinned account, also ship the admin master root priv to a
  // second tmpfs file the mint step prefers; it never persists to disk (0600,
  // /run, shredded after minting).
  const selfMint = args.selfMintEntitlements !== false;
  const adminRootWriteFile = selfMint && args.adminRootPrivHex
    ? `\n  - path: /run/flagship-demo-admin-root.hex\n    permissions: '0600'\n    owner: root:root\n    encoding: b64\n    content: ${b64Utf8(args.adminRootPrivHex + "\n")}`
    : "";
  // cloud-config YAML. We base64-encode each file so newlines + quotes
  // pass through unmolested. The demo IRK priv lands at
  // /run/flagship-demo-irk.hex (0600, tmpfs) so the bootstrap can mint
  // the entitlement bundle then shred it; it never persists to disk.
  return `#cloud-config
write_files:
  - path: /var/flagship/install-blob.json
    permissions: '0600'
    owner: root:root
    encoding: b64
    content: ${blobB64}
  - path: /usr/local/sbin/flagship-bootstrap.sh
    permissions: '0755'
    owner: root:root
    encoding: b64
    content: ${bootstrapB64}
${args.debugSshPublicKey ? `  - path: /root/.ssh/authorized_keys
    permissions: '0600'
    owner: root:root
    append: true
    encoding: b64
    content: ${b64Utf8(args.debugSshPublicKey.trim() + "\n")}
` : ""}${selfMint ? `  - path: /run/flagship-demo-irk.hex
    permissions: '0600'
    owner: root:root
    encoding: b64
    content: ${irkPrivB64}${adminRootWriteFile}
` : ""}runcmd:
  - [ /bin/bash, /usr/local/sbin/flagship-bootstrap.sh ]
`;
}

interface InstallBlobJsonShort {
  version: 2;
  serverDomain: string;
  username: string;
  serverName: string;
  phoneDelegatedPubKey: string;
  registrationUrl: string;
  authCode: {
    version: number;
    serial: string;
    username: string;
    serverName: string;
    serverDomain: string;
    delegatedPubKey: string;
    userPubKey: string;
    issuedAt: number;
    expiresAt: number;
    adminRootPubKey?: string;
  };
  authCodeUserSignature: string;
  installerGitRef: string;
  rckPubKey: string;
  /** Present iff the blob carries diskEncryption ("none") — the box reads
   *  this from the embedded recipe to decide whether to LUKS-encrypt root. */
  diskEncryption?: "luks" | "none";
}

export function installBlobJsonShortString(b: InstallBlob, _sig: Uint8Array): string {
  const json: InstallBlobJsonShort = {
    version: 2,
    serverDomain: b.serverDomain,
    username: b.username,
    serverName: b.serverName,
    phoneDelegatedPubKey: bytesToHex(b.phoneDelegatedPubKey),
    registrationUrl: b.registrationUrl,
    authCode: {
      version: 1,
      serial: b.authCode.serial,
      username: b.authCode.username,
      serverName: b.authCode.serverName,
      serverDomain: b.authCode.serverDomain,
      delegatedPubKey: bytesToHex(b.authCode.delegatedPubKey),
      userPubKey: bytesToHex(b.authCode.userPubKey),
      issuedAt: b.authCode.issuedAt,
      expiresAt: b.authCode.expiresAt,
      ...(b.authCode.adminRootPubKey !== undefined
        ? { adminRootPubKey: bytesToHex(b.authCode.adminRootPubKey) }
        : {}),
    },
    authCodeUserSignature: bytesToHex(b.authCodeUserSignature),
    installerGitRef: b.installerGitRef,
    rckPubKey: bytesToHex(b.rckPubKey),
    // Echo diskEncryption exactly as signed (present iff "none").
    ...(b.diskEncryption !== undefined ? { diskEncryption: b.diskEncryption } : {}),
  };
  return JSON.stringify(json);
}
