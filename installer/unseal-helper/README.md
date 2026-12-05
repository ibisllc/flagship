# flagship-unseal

A small static Go binary for **one** job: the **pre-unlock LUKS unseal** in the initramfs, where `/opt/flagship`
(node + `@flagship/protocol`) sits on the still-encrypted root. It is the box side of unlock v3
(`docs/architecture-v2/pq-suites.md` §30.3-§30.9; TS reference `packages/protocol/src/bootUnlockV3.ts`), with the
Rust boot client (`rust/crates/flagship-boot`) as its twin.

Every check is exact agreement with the STK-signed `/boot` projection (`flagship-unlock-authority`), verified under
`flagship-stk-hybrid.pub` and not below its floor (the floor file, or `--tpm-floor` from the TPM counter), and every
expiry is read at bootNow = max(clock, `flagship-time-floor`, CA time).

**Clock assumption.** CA time is `.com`'s `POST /api/time` answer to a fresh nonce (`--signed-time` +
`--time-nonce`), checked by `internal/catime` the way the daemon checks it: the ca-track mandates from the baked pin,
CA leases with their PQ companion (gated at the answer's time), the CA key's hybrid statement, and both halves of the
signature (`/boot/flagship-ca-trust.json` is the daemon's copy of `.maintainers/`). It is advanced by the uptime since
it arrived (`--signed-time-uptime-ms`, against `/proc/uptime`). It is a lower bound on the true time, so it only
makes expired things stay expired. When there is no answer, or it fails any check, the helper uses the clock raised to
the time floor, which an attacker who sets the RTC back can push down only to the last time the daemon recorded:
leases and requests that expired after that moment would still read as live. Blocking the network gets an attacker
that weaker reading, never a wrong CA time.

## CLI

```
flagship-unseal projection --boot-dir /boot [--tpm-floor N]
# every command that reads an expiry also takes [--signed-time <file> --time-nonce <64> [--signed-time-uptime-ms N]]
flagship-unseal request    --boot-dir /boot --run-dir /run/flagship-boot --nonce-hex <64> --server-domain <fqdn>
flagship-unseal expire     --run-dir /run/flagship-boot --nonce-hex <64>
flagship-unseal reply      --boot-dir /boot --run-dir /run/flagship-boot --nonce-hex <64> --response-json <file|->
flagship-unseal lease      --boot-dir /boot --lease-json <file|-> [--lease-kem-key <file|->]
```

- `projection` prints `{version, stateHash, shareGen, unlockMode}` (the TPM custody picks K_boot by `shareGen`).
- `request` signs the §30.4 request with the boot key (`flagship-boot-key.pem` + `flagship-boot-mldsa.key`), bound to
  the projection, and writes the one-time reply key to `<run-dir>/<nonce>.key` (0600) beside `<nonce>.req`.
- `expire` erases that key once the request's 6 h are up (prints `expired` or `live`); the premount then makes a
  fresh request.
- `reply` runs §30.5 steps 1-8 against the public reply key, then claims the request
  (`rename(<nonce>.key, <nonce>.claimed.<pid>)`, §30.8: a second helper gets `request-claimed`, a used nonce
  `replayed`), reads and erases the key, marks `<nonce>.used` and opens: P = S xor K_boot, or P for `restore`. A
  reply that fails the checks does not spend the request.
- `lease` runs §30.9 in order; the use is written to `flagship-lease-uses/<leaseId>` and fsynced before the seal is
  opened.

K_boot comes from `flagship-boot-share.key` (software custody) or `--k-boot-file` (`-` for stdin, the TPM's). With
`--raw` P is written as bytes for `cryptsetup luksOpen --key-file -`. On a refusal the code (as in the vectors)
goes to stderr and the exit status is non-zero.

## Build (reproducible, static linux/amd64)

```
make build               # -> dist/flagship-unseal (CGO-free static ELF, ~2.5 MB)
make verify-reproducible # builds twice and cmp-asserts byte-identical output
make test                # go test ./...
make vet                 # go vet ./...
```

The shipped build is:

```
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -buildvcs=false -ldflags '-s -w' -o dist/flagship-unseal .
```

`-trimpath` + `-buildvcs=false` + `-s -w` make two clean builds on the same Go
toolchain byte-identical. The prebuilt binary is **not** committed
(`dist/` is gitignored). Its dependencies (`golang.org/x/crypto`, `filippo.io/edwards25519`,
`github.com/cloudflare/circl`) are pinned in `go.mod` / `go.sum`.

### Wave 4 decision: build-at-install (no committed binary)

The Builder's opt-in LUKS path (`UserDataOptions.encryptRoot`) **builds the helper
at install time from the cloned source** — auditable, no committed binary. The
first-boot bootstrap (`packages/flagship-builder/src/userdata.ts` /
`apps/builder-mac/.../UserData.swift`, the `encryptRoot` branch) runs, in curtin's
in-target chroot:

```
apt-get install -y --no-install-recommends golang-go
( cd /opt/flagship/installer/unseal-helper && \
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -buildvcs=false -ldflags '-s -w' -o /boot/flagship-unseal . )
```

so the helper lands at **`/boot/flagship-unseal`** (mode 755, on the unencrypted
`/boot`) before the root is sealed — exactly where the initramfs hook expects it. The default (unencrypted) Builder path does not
build or ship the helper at all.

## The gate

`internal/bootv3` runs every case of `packages/protocol/test-vectors/boot-unlock-v3` and signs request-ok byte for
byte; `tools/unseal-crosscheck` builds this binary and drives its CLI with replies, leases and projections made by
the real `@flagship/protocol` from fresh keys, and verifies the request the binary signs in TS:

```
cd installer/unseal-helper && go test ./...
npx vitest run tools/unseal-crosscheck   # from the repo root
```

## OHTTP mode (boxes with an outbound proxy)

`flagship-unseal ohttp-seal` and `ohttp-open` seal one boot-unlock call for
the private relay (Oblivious HTTP, RFC 9458) and open its answer, so a box
behind an outbound proxy can unlock without showing `boot.flagshipserver.com`
its address (docs/outbound-proxy.md). Networking stays in the initramfs's
curl. `internal/ohttp` reproduces RFC 9458 Appendix A like the TS port, and
`packages/control-plane/tests/ohttpGoInterop.test.ts` runs this binary
against `.com`'s TS gateway. Not yet called by the initramfs script (design
only).
