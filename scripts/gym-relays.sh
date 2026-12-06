#!/usr/bin/env bash
#
# gym-relays — turn the gym's Fly relays on for a run and off between runs (owner, 2026-11-16: Fly
# bills a started machine for every hour it runs, and the gym needs its relays only while a run goes).
#
#   bash scripts/gym-relays.sh on       start every machine of every gym relay app, wait until started; then give
#                                       the IPv4 app one dedicated IPv4 and publish it (below)
#   bash scripts/gym-relays.sh off      stop them, then unpublish and release that IPv4 (refused while the gym lock
#                                       is held)
#   bash scripts/gym-relays.sh status   print each machine's state and autostart, and the IPv4 app's addresses
#
# Both on and off first make sure no service of a machine has autostart on: with it on, any packet to the
# relay's address (internet scanners) starts a stopped machine again within seconds (2026-11-09). The
# fly.gym*.toml files say auto_start_machines = false too, so a deploy keeps it off. A stopped machine
# costs only its root filesystem; the apps keep their secrets, certificates and addresses.
#
# The dedicated IPv4 (owner, 2026-12-01: about $2 a month for an address idle between runs). Raw-TCP SNI passthrough on
# :443 needs a dedicated IPv4 and gym UpCloud boxes are IPv4-only, so a run needs one; between runs the gym holds none
# (its IPv6 is free and stays). `on` keeps exactly one (allocates one when there is none) and publishes it before it
# returns, failing loudly when any step fails, so no run starts against a stale address:
#   1. DNS: the A records at gym.flagship.services, *.gym.flagship.services and gym-a.tunnel.gym.flagship.services
#      (scripts/gym-relay-dns.mjs; exactly one, DNS only);
#   2. the gym Worker's SERVICES_PASSTHROUGH_IPV4 secret (zone-health, the legacy sweep, route-gc and the phones'
#      relay list read it), put only when GET /api/services/endpoints names another address, then read back;
#   3. checks: the relay echo on <ipv4>:8444 names the address (a relay profile without the echo must answer its
#      :8443 health on the address instead), and 1.1.1.1 resolves a fresh name under the wildcard to it.
# `off` removes the A records first and releases the address only once they are gone (a released address can go to
# another Fly customer; a name of ours must never point at it). The Worker's secret keeps the old value until the
# next `on`; nothing reaches it while the A records are gone.
#
# gym-refresh.sh runs `on` before its health check; gym-weekly.sh (cleanup) and gym-release-run.sh
# (exit) run `off`. After a hand-run group (shared-run.ts), run `off` yourself.
#
# Env: GYM_RELAY_APPS     the apps (default "flagship-services-gym flagship-services-gym-b"); only names
#                         starting with flagship-services-gym are accepted, so production can never be hit
#      GYM_RELAY_OPTIONAL_APPS  apps handled the same way when they exist, skipped quietly when not (default
#                         "flagship-services-gym-ohttp-community": the standing community OHTTP relay of the
#                         ohttp-community group, infra/ohttp-relay/fly.gym-community.toml)
#      GYM_RELAYS_DRY_RUN=1  print the flyctl calls instead of making them (also --dry-run)
#      GYM_LOCK_HELD=1    `off` from inside the run that holds the gym lock
#      GYM_RELAYS_SETTLE_SEC  seconds `off` waits before its second look after changing autostart (default 60)
#      FLAGSHIP_GYM_LOCK  the gym lock path (default /private/tmp/claude-501/flagship-locks/gym.lock)
#      GYM_RELAY_V4_APP   the app that holds the gym's IPv4 (default flagship-services-gym; skipped when it is not in
#                         GYM_RELAY_APPS)
#      GYM_CONTROL_URL    the gym Worker (default https://gym.flagshipserver.com)
#      GYM_WRANGLER       the wrangler command (default: the gym worktree's, else this checkout's, else npx --yes wrangler)
#      GYM_WRANGLER_DIR   where wrangler runs, holding wrangler.gym.toml (default the gym worktree's apps/com, else ours)
#      GYM_RELAY_DNS      the DNS command (default: node scripts/gym-relay-dns.mjs; it reads GYM_DNS_TOKEN)
#      GYM_RELAYS_VERIFY_TRIES  tries 5 s apart for each check (default 24)

set -euo pipefail
export PATH="$HOME/.fly/bin:$PATH"
REPO="$(cd "$(dirname "$0")/.." && pwd)"

APPS="${GYM_RELAY_APPS:-flagship-services-gym flagship-services-gym-b}"
OPTIONAL="${GYM_RELAY_OPTIONAL_APPS-flagship-services-gym-ohttp-community}"
LOCK="${FLAGSHIP_GYM_LOCK:-/private/tmp/claude-501/flagship-locks/gym.lock}"
DRY="${GYM_RELAYS_DRY_RUN:-0}"
CMD=""
for arg in "$@"; do
  case "$arg" in
    on|off|status) CMD="$arg" ;;
    --dry-run) DRY=1 ;;
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 0 ;;
    *) echo "unknown argument: $arg (see --help)" >&2; exit 2 ;;
  esac
done
[ -n "$CMD" ] || { echo "usage: gym-relays.sh on|off|status [--dry-run]" >&2; exit 2; }

for app in $APPS $OPTIONAL; do
  case "$app" in
    flagship-services-gym|flagship-services-gym-*) ;;
    *) echo "✗ gym-relays: $app is not a gym relay app (names start with flagship-services-gym)" >&2; exit 2 ;;
  esac
done

V4_APP="${GYM_RELAY_V4_APP-flagship-services-gym}"
case " $APPS " in *" $V4_APP "*) ;; *) V4_APP="" ;; esac
CONTROL="${GYM_CONTROL_URL:-https://gym.flagshipserver.com}"
TRIES="${GYM_RELAYS_VERIFY_TRIES:-24}"
GYM_WT="${GYM_WORKTREE:-$HOME/.cache/flagship/gym-worktree}"
if [ -z "${GYM_WRANGLER_DIR:-}" ]; then
  if [ -f "$GYM_WT/apps/com/wrangler.gym.toml" ] && [ -x "$GYM_WT/node_modules/.bin/wrangler" ]; then GYM_WRANGLER_DIR="$GYM_WT/apps/com"
  else GYM_WRANGLER_DIR="$REPO/apps/com"; fi
fi
if [ -z "${GYM_WRANGLER:-}" ]; then
  if [ -x "$GYM_WRANGLER_DIR/../../node_modules/.bin/wrangler" ]; then GYM_WRANGLER="$GYM_WRANGLER_DIR/../../node_modules/.bin/wrangler"
  else GYM_WRANGLER="npx --yes wrangler"; fi
fi
DNS_CMD="${GYM_RELAY_DNS:-node $REPO/scripts/gym-relay-dns.mjs}"

if [ "$CMD" = off ] && [ -e "$LOCK" ] && [ "${GYM_LOCK_HELD:-0}" != 1 ]; then
  echo "✗ gym-relays: the gym lock is held ($LOCK: $(cat "$LOCK" 2>/dev/null || echo unknown)); not stopping relays under a run" >&2
  exit 4
fi

fly() { if [ "$DRY" = 1 ]; then echo "  DRY-RUN would exec: flyctl $*"; else flyctl "$@"; fi; }

# One line per machine: "<id> <state> <autostart-on: yes|no>".
machines() {
  flyctl machines list -a "$1" --json | node -e '
    const ms = JSON.parse(require("fs").readFileSync(0, "utf8")) || [];
    for (const m of ms) {
      const on = (m.config?.services ?? []).some((s) => s.autostart !== false);
      console.log(`${m.id} ${m.state} ${on ? "yes" : "no"}`);
    }'
}

optional() { case " $OPTIONAL " in *" $1 "*) return 0 ;; esac; return 1; }

rc=0 changed=0
pass() {
for app in $APPS $OPTIONAL; do
  if [ "$DRY" = 1 ]; then
    echo "▸ $app: DRY-RUN would list machines, turn autostart off and $([ "$CMD" = on ] && echo start || echo stop) each machine"
    continue
  fi
  if ! list="$(machines "$app" 2>/dev/null)"; then
    if optional "$app"; then echo "▸ $app: not deployed (optional; skipped)"; continue; fi
    echo "✗ gym-relays: could not list $app's machines" >&2; rc=1; continue
  fi
  if [ -z "$list" ]; then
    echo "▸ $app: no machines"
    [ "$CMD" = on ] && ! optional "$app" && { echo "✗ gym-relays: $app has no machine to start (deploy it first)" >&2; rc=1; }
    continue
  fi
  while read -r id state autostart; do
    [ -n "$id" ] || continue
    if [ "$CMD" = status ]; then
      echo "  $app $id $state autostart=$autostart"
      continue
    fi
    if [ "$autostart" = yes ]; then
      # --skip-start: the update leaves the machine stopped; `on` starts it below.
      fly machine update "$id" -a "$app" --autostart=false --skip-start --yes >/dev/null
      echo "  $app $id: autostart off"
      state=stopped changed=1
    fi
    if [ "$CMD" = on ]; then
      if [ "$state" != started ]; then fly machine start "$id" -a "$app" >/dev/null; fi
      fly machine wait "$id" -a "$app" --state started --wait-timeout 2m >/dev/null \
        || { echo "✗ gym-relays: $app $id did not start" >&2; rc=1; continue; }
      echo "  $app $id: started"
    else
      if [ "$state" != stopped ] && [ "$state" != suspended ]; then fly machine stop "$id" -a "$app" >/dev/null; fi
      fly machine wait "$id" -a "$app" --state stopped --wait-timeout 2m >/dev/null \
        || { echo "✗ gym-relays: $app $id did not stop" >&2; rc=1; continue; }
      echo "  $app $id: stopped"
    fi
  done <<< "$list"
done
}
# The IPv4 app's dedicated IPv4 addresses, one per line.
v4_addrs() {
  flyctl ips list -a "$V4_APP" --json | node -e '
    const ips = JSON.parse(require("fs").readFileSync(0, "utf8") || "[]") || [];
    for (const x of ips) if (String(x.Type ?? x.type ?? "").toLowerCase() === "v4") console.log(x.Address ?? x.address);'
}

# The address GET /api/services/endpoints names (the gym Worker's SERVICES_PASSTHROUGH_IPV4), or nothing.
worker_v4() {
  curl -fsS --max-time 15 "$CONTROL/api/services/endpoints?t=$(date +%s)$RANDOM" 2>/dev/null \
    | node -e 'try { process.stdout.write(String(JSON.parse(require("fs").readFileSync(0, "utf8")).passthroughIPv4 ?? "")) } catch {}' || true
}

# A probe that never closes (a relay holding the connection) must not stall a run: openssl has no timeout of its own.
TIMEOUT_CMD="$(command -v timeout || command -v gtimeout || true)"

# 0 when <addr> reaches this relay: the :8444 echo names it, or (a profile without the echo) :8443 health answers.
relay_answers_on() {
  local addr="$1" host="$V4_APP.fly.dev" echo_out
  echo_out="$(printf 'GET /echo HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$host" \
    | ${TIMEOUT_CMD:+$TIMEOUT_CMD 15} openssl s_client -quiet -connect "$addr:8444" -servername "$host" 2>/dev/null | tr -d '\r' | tail -3 || true)"
  if [ -n "$echo_out" ]; then
    if printf '%s' "$echo_out" | grep -qF "$addr"; then echo "  relay echo on $addr:8444 names $addr"; return 0; fi
    echo "  relay echo on $addr:8444 answered without the address: $(printf '%s' "$echo_out" | tr '\n' ' ' | cut -c1-160)" >&2
    return 1
  fi
  if curl -fsS --max-time 10 --resolve "$host:8443:$addr" "https://$host:8443/api/health" >/dev/null 2>&1; then
    echo "  no :8444 echo in this relay profile; its :8443 health answers on $addr"
    return 0
  fi
  return 1
}

retry() { local i; for i in $(seq 1 "$TRIES"); do if "$@"; then return 0; fi; [ "$i" -lt "$TRIES" ] && sleep 5; done; return 1; }
worker_names() { [ "$(worker_v4)" = "$1" ]; }
wildcard_resolves() { dig +short +time=3 +tries=1 A "check-$(date +%s)$RANDOM.${GYM_LIVE_SERVICES_APEX:-gym.flagship.services}" @1.1.1.1 2>/dev/null | grep -qxF "$1"; }

ipv4_on() {
  [ -n "$V4_APP" ] || return 0
  if [ "$DRY" = 1 ]; then
    echo "▸ $V4_APP IPv4: DRY-RUN would keep one dedicated IPv4 (flyctl ips allocate-v4 -a $V4_APP --yes when none), publish it (DNS A records, the gym Worker's SERVICES_PASSTHROUGH_IPV4) and check the relay echo"
    return 0
  fi
  local addrs addr extra
  addrs="$(v4_addrs)" || { echo "✗ gym-relays: could not list $V4_APP's addresses" >&2; return 1; }
  if [ -z "$addrs" ]; then
    flyctl ips allocate-v4 -a "$V4_APP" --yes >/dev/null || { echo "✗ gym-relays: could not allocate a dedicated IPv4 to $V4_APP" >&2; return 1; }
    addrs="$(v4_addrs)" || { echo "✗ gym-relays: could not list $V4_APP's addresses" >&2; return 1; }
    [ -n "$addrs" ] || { echo "✗ gym-relays: $V4_APP shows no IPv4 after the allocation" >&2; return 1; }
    echo "  $V4_APP: allocated IPv4 $(echo "$addrs" | head -1)"
  fi
  addr="$(echo "$addrs" | head -1)"
  echo "▸ $V4_APP IPv4 $addr: publishing"
  if ! $DNS_CMD publish "$addr" | sed 's/^/  /'; then echo "✗ gym-relays: could not publish $addr in DNS" >&2; return 1; fi
  if [ "$(worker_v4)" = "$addr" ]; then
    echo "  the gym Worker already names $addr"
  else
    (cd "$GYM_WRANGLER_DIR" && printf '%s' "$addr" | $GYM_WRANGLER secret put SERVICES_PASSTHROUGH_IPV4 --config wrangler.gym.toml >/dev/null) \
      || { echo "✗ gym-relays: could not set SERVICES_PASSTHROUGH_IPV4 on the gym Worker (a deploy whose wrangler.gym.toml still sets it as a var blocks the secret: deploy the gym Worker first)" >&2; return 1; }
    retry worker_names "$addr" || { echo "✗ gym-relays: $CONTROL/api/services/endpoints still does not name $addr" >&2; return 1; }
    echo "  the gym Worker names $addr"
  fi
  retry relay_answers_on "$addr" || { echo "✗ gym-relays: the relay does not answer on $addr (echo :8444, health :8443)" >&2; return 1; }
  retry wildcard_resolves "$addr" || { echo "✗ gym-relays: 1.1.1.1 does not resolve the gym wildcard to $addr" >&2; return 1; }
  echo "  DNS (1.1.1.1) resolves the gym wildcard to $addr"
  for extra in $(echo "$addrs" | tail -n +2); do
    flyctl ips release "$extra" -a "$V4_APP" >/dev/null || { echo "✗ gym-relays: could not release the extra IPv4 $extra" >&2; return 1; }
    echo "  released the extra IPv4 $extra"
  done
}

ipv4_off() {
  [ -n "$V4_APP" ] || return 0
  if [ "$DRY" = 1 ]; then
    echo "▸ $V4_APP IPv4: DRY-RUN would remove the gym A records, then flyctl ips release <each v4> -a $V4_APP"
    return 0
  fi
  local addrs a
  addrs="$(v4_addrs)" || { echo "✗ gym-relays: could not list $V4_APP's addresses" >&2; return 1; }
  # The A records go even when no address is held (a run that died halfway); the address only once they are gone.
  if ! $DNS_CMD unpublish | sed 's/^/  /'; then
    echo "✗ gym-relays: could not remove the gym A records; keeping the IPv4 so no name points at a released address" >&2
    return 1
  fi
  if [ -z "$addrs" ]; then echo "▸ $V4_APP: no IPv4 held"; return 0; fi
  for a in $addrs; do
    flyctl ips release "$a" -a "$V4_APP" >/dev/null || { echo "✗ gym-relays: could not release $a" >&2; return 1; }
    echo "▸ $V4_APP: released IPv4 $a"
  done
}

pass
# Fly's proxy takes some seconds to learn a machine's new autostart (2026-11-16: a request 15 s after the
# update still started it), so an `off` that changed it looks again once the proxy has caught up.
if [ "$CMD" = off ] && [ "$changed" = 1 ] && [ "$DRY" != 1 ]; then
  echo "▸ autostart changed: checking again in ${GYM_RELAYS_SETTLE_SEC:-60} s"
  sleep "${GYM_RELAYS_SETTLE_SEC:-60}"
  pass
fi
case "$CMD" in
  on) ipv4_on || rc=1 ;;
  off) ipv4_off || rc=1 ;;
  status) if [ -n "$V4_APP" ]; then echo "  $V4_APP IPv4: $(v4_addrs | paste -sd' ' - || true)"; fi ;;
esac
exit "$rc"
