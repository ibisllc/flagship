# Changing the account key (account master-key rotation)

Status: protocol, `.com`, box and client sides (iOS, Android, webapp) built on `release/0.5` (2026-11-27); admins by
grant, the admin-signed recovery/re-pair/admit forms, the later admin-root pin and old backups under retired keys
added 2026-11-28 (D1 **0165**, webapp shell v265); the per-server re-keys ("Servers" below) added the same day (no
migration, webapp shell v266); the disk keyslot change, resending lost re-keys and peer backups under retired keys
added the same day (no migration, webapp shell v267); other owners' servers (identity rollovers) added the same day (no
migration, webapp shell v268); a co-manager's start-up copy following their key move (no migration, webapp shell v269)
and recovering the admin key after its device is lost (D1 **0166**, webapp shell v270) added the same day. Not
deployed; not run on real devices or boxes yet.

An admin device can replace the account's master key (UMK) with a new one, for example after a device was lost or
given away. The IRK and the AID, both derived from the UMK, change with it. Kept devices receive the new key; servers
follow without being paired again.

## The hop

One envelope moves the account from key epoch N to N+1:

```
flagship/account-key-rotation/v1|<username>|<fromEpoch>|<toEpoch>|<oldIrk>|<newIrk>|<newIrkScheme>|<oldAid>|<newAid>|
  <adminRoot>|<removedDeviceIds|none>|<keptDevicesDigest>|<recoveryRecordDigest|none>|<nonce>|<issuedAt>
```

- Authorised by the admin root the account pins, and only by it: not by the IRK, not by an admin device's own key.
- Signed by the new IRK and the new AID over the same bytes (proof of possession).
- `keptDevicesDigest` is SHA-256 of the sorted lines `<deviceId>:<devicePubHex>\n`.
- `recoveryRecordDigest` is the digest of the replacement cloud-recovery record (`recoveryRecordDigest` of its v2
  claim, signed by the new IRK), or `none` when the old record is deleted.
- Under strict assurance it carries its hybrid companion (`flagship/account-key-rotation/v2`) and the new IRK's
  `account-irk` binding. Outside strict a companion that is sent must verify.

Each kept device gets `flagship/umk-rotation-delivery/v1` (admin-root-signed), sealed with X-Wing to its receive key
(`flagship/device-receive-key/v1`, signed by its identity key). Outside strict, a device without a receive key may get
a classical seal to its identity key; under strict it is added again instead.

## `.com`

| Route | Auth | What |
|---|---|---|
| `POST /api/users/:u/account-key-rotation` | the hop's admin-root signature | apply one hop |
| `GET /api/users/:u/account-key-rotations` | account read token | the lane |
| `GET /api/accounts/:u/devices/:id/umk-rotation` | device-signed | that device's deliveries and the lane |
| `POST /api/accounts/:u/devices/:id/umk-rotation/ack` | device-signed | `{ toEpoch }` |
| `PUT /api/accounts/:u/devices/:id/receive-key` | device-signed | `{ receiveKey, signatureHex }` |
| `POST /api/accounts/:u/devices/:id/key` | new key + admin root | `flagship/device-key-rotate/v1`, with a grant for the new key |
| `PUT /api/users/:u/admin-root-attestation` | account key + admin root | `flagship/admin-root-attestation/v1` (below); `/api/username/:u` serves it as `adminRootAttestation` |

The apply body is `{ rotation, signatures, pq?, kept, deliveries?, grants?, recovery?, accountProfile?,
managedProfiles?, adminRootRotation? }`. `.com` checks the hop against its own state (IRK, AID, epoch, pinned admin
root) and every part of the body, then applies it in one storage transaction: the IRK/AID swap and epoch, the lane
entry, the revocation of every device not kept (identity, grants, push tokens), replacement grants for kept devices
whose grant the old IRK signed, a pending re-pair marked objected, the recovery record replaced or deleted,
re-encrypted profiles (self profiles and directory key grants are dropped), the deliveries and an audit row. If the
account changed meanwhile nothing is applied (409). The same hop again answers 200 `applied: false`.

The lane lists admin-root rotations and account-key hops in replay order: a hop comes right after the admin-root
rotation that pinned the root which signed it. `keyEpoch` is on `/api/username/:u`, `/pods`, `/stream` and the box
doorbell (with a stamp of the lane).

## Boxes

A box that pins an admin root replays the lane itself from its pin (`account-key-pin.json`), with
`verifyAccountKeyRotationChain`. On a verified hop it adopts the new IRK and AID, re-anchors app membership, rewrites
the owner key on `/boot`, ends every owner and companion session (browsers approve again), discards unused
pre-deposited backup keys and flags the per-server re-keys as due, notes `account.key.rotated` in Activity and
restarts. A pin that cannot be read is rebuilt from the box's own key; until then, and whenever `.com` reports a
higher epoch than the box verified, the box refuses requests signed with the account key (orders, SWK/CGK and pairing
deliveries). `GET /api/screens/account-key/status` reports the epoch the box verified and its capability
(`account-key-rotation/v1`); clients offer the rotation only when every server reports it.

### Servers: the keys they hold from the old account key

A removed device that held the old UMK can still compute every key derived from it. What a server holds or relies on:

| Key | From the UMK | After a change |
|---|---|---|
| CGK (gossip and access-sync MACs, app-copy env key) | `deriveCGK(UMK)` | replaced (`cgk`) |
| SWK (sealed state, backup chunks, peer-backup key and manifests, LLM wire, app secrets, TLS at rest) | `deriveSWK(UMK, server)` | replaced (`swk`) |
| Disk key's copy on `.com` | sealed to the IRK | sealed again to the new IRK |
| Disk keyslot (the passphrase itself) | a removed device may have kept it | replaced (`disk`): a fresh passphrase in a new keyslot, every other keyslot killed |
| Paired sessions | IRK-signed orders | ended at the hop; each kept device pairs again |
| Backup KEK pool | `deriveServerArchiveKey(UMK, id)` | unused keys discarded at the hop; an admin device refills it (Backups) |
| Root entitlement | admin-root-signed | unchanged unless the admin root rotated; then the box asks for a new one at start-up |
| BAK, pod binding, RCK | | nothing to do: the daemon reads no BAK, the sibling pod binding is not used in production, the RCK is random |

`rekeyDue` lists `cgk`, `swk` and `disk` (only those that apply: an org box's CGK comes from the org ring, a box with
no SWK gets one by deposit, `disk` only when `/` is on a LUKS mapping). The admin device that changed the key sends, per
server, the re-keys derived from the new UMK, and for a server with a disk-key copy on `.com` the passphrase the disk
opens with now:

```
flagship/cgk-rekey/v1|<serverDomain>|<toEpoch>|<sealedHex>|<issuedAt>                       (admin root)
flagship/swk-rekey/v1|<serverDomain>|<toEpoch>|<oldSwkCommitHex>|<sealedHex>|<issuedAt>     (admin root)
flagship/disk-rekey/v1|<serverDomain>|<toEpoch>|<sealedHex>|<issuedAt>                      (admin root, and the new IRK in confirmHex)
swkCommit = SHA-256( UTF-8("flagship/swk-commit/v1|") || SWK )
disk-rekey sealed plaintext = UTF-8 "flagship/disk-rekey-key/v1|<serverDomain>|<toEpoch>|<diskKeyHex>"
```

sealed to the box identity and signed by the admin root the boxes pin after the change (the new one when it rotated),
with its hybrid half (`pqSignature`) when the device holds one; a strict box takes a re-key only with it. The carrier
`{ kind, rekey, signatureHex, pqSignature? }` goes to `POST /api/server/:host/rekey-deposit` (`.com` keeps what the
account's admin root signed for its current epoch, 90 days); the box reads every waiting one with its own read token
(`GET`, doorbell lane `rekey`). Vectors: `test-vectors/server-rekey` (`tools/server-rekey-vectors.ts`).

On the box (`serverRekeyConsumer.ts`) a re-key applies when it names the box, its epoch is the one the box verified,
the family is still due, and the bare admin root signed it. Verified re-keys are written to
`server-rekey-pending.json` before any key moves; a family leaves `rekeyDue` only after its key moved; one for an epoch
the box has not verified yet waits; a stale one is dropped. A box that was off finds them on `.com`; a re-key that
failed halfway is applied from the box's own copy, and one that already happened answers "already". The box restarts
under the new keys. Under keyd the box hands keyd the lane (`owner.rotate`: keyd replays admin-root rotations and hops
under the root it pins, and moves its account key and root, `owner-key.json`) and each re-key (`rekey.cgk`,
`rekey.swk`): keyd checks the admin-root signature, the epoch and the SWK commitment itself. A replaced SWK is kept
(`swk-retired.key`, or `/var/flagship/swk-retired.hex` in-process) to open what it sealed; nothing new is sealed with
it, and app member ids and TLS-at-rest keep deriving from the box's first SWK.

The disk key's copy: the device opens `.com`'s copy with the old account key and seals it again to the new one, posting
`{ confirm, sealedKey, signatureHex, replacesDigestHex }` to `POST /api/server/:host/sealed-luks-key/rekey`, where
`confirm` is `flagship/luks-rekey-confirm/v1|<serverDomain>|<toEpoch>|<sha256(sealedKey)>|<issuedAt>` signed by the new
account key; `.com` takes it only for its current epoch, and only over the copy the device opened (`replacesDigestHex`
= SHA-256 of that blob, else 409), so it never seals an older passphrase over one the box replaced. No box is involved,
so a server that is off is covered.

The disk's keyslot (`diskRekey.ts`): a removed device that once opened the copy may have kept the passphrase, so the
box moves to a fresh one. The `disk-rekey` carrier is checked like the others and also needs `confirmHex`, the new
IRK's signature over the same bytes (`.com` checks both at intake too). keyd opens its seal only under the purpose
`disk-rekey-key` and only in that plaintext shape, and the box takes the passphrase only for its own name and the
epoch the carrier names. The box then makes a fresh 64-byte passphrase and runs, journaled in
`<dataDir>/disk-rekey.key` (0600, on the volume it protects; the broker never reads `*.key`) so a crash resumes:

1. `started`: the new passphrase is chosen and journaled.
2. `added`: `privd host diskkey add` (`DISK_REKEY_SCRIPT`, TS and Rust broker byte for byte; the keys are read from
   `/run/flagship-daemon/disk-rekey/`, never argv): the current passphrase authorizes `cryptsetup luksAddKey`, and the
   new one must then open the volume. Both open it now.
3. `deposited`: the box replaces `.com`'s copy with the new passphrase sealed to the new IRK
   (`POST /api/server/:host/sealed-luks-key`, box-signed as at install).
4. done: `diskkey kill` runs `cryptsetup luksKillSlot` on every keyslot but the new one, authorized by the new
   passphrase and only once it opens the volume, then proves the burn-time rule (`docs/luks-burn-passphrase-removal.md`):
   the old passphrase no longer opens it, the new one does, exactly one keyslot is left.

Rollback (`diskkey drop-new`) only before `.com`'s copy could have changed: a failed add or a deposit `.com` refused.
A deposit with no answer stays `added` and is sent again (either copy opens the disk meanwhile); a failed kill stays
`deposited` and runs again. A journal left from an earlier change is finished first when `.com` holds its key, else
rolled back. The family clears only when the kill proved one keyslot; the box does not restart for it. An auto-unlock
lease holds the old passphrase, so an auto-unlock server asks the phone at its next start until a new lease is made.
Tested with a stub `cryptsetup` (the real script under dash) and a fake volume; the test suite has no real loop-device
LUKS test, so a real volume and real hardware remain a drill (not run yet).

Sessions: the hop ends every paired session on a box and opens its pairing lane for a week; each kept device deposits
an `add-paired-session` order under the new account key, with the session token it already holds, for each server it
had a session on.

The clients keep re-keys in an outbox until `.com` took them and retry a disk-key reseal with the retired account key
at the next unlock. The progress card counts a server once it verified the new epoch and its `rekeyDue` is empty.

Lost re-keys: a device that crashes after `.com` applied the change but before its outbox held the re-keys loses them,
and `.com` consumes a deposit once, so a box that crashed between reading and journaling one loses it too. The box keeps
reporting the family in `rekeyDue`, so an admin device (the bare admin root signs) rebuilds what each server reports due
for the current epoch (CGK from the new UMK; SWK commitment from the newest retired UMK; disk passphrase from `.com`'s
copy, opened with the new account key or a retired one) when nothing for that server waits in its outbox: on Retry on
the progress card and at the next unlock while the change is finishing (webapp `resendDueRekeys` while the progress
card is up; iOS `ServerRekeys.resendDue` while it is up and the session holds the admin root, Retry asks for it;
Android `AccountKeyService.resendDue` at each unlock for the 90 days `.com` keeps re-keys, until every server answered
with nothing due). A duplicate is harmless: the box drops a re-key whose family is no longer due.

## Other owners' servers

The account is known on servers other people run by keys derived from the UMK: a member key on each server shared
with it (`flagship/server-share-member/v1|<shareId>`) and an id for each app it joined
(`flagship/app-aid/v2|<accountZone>|<appRef>`). A removed device still derives the old ones. After a change every device
moves each relationship it knows of, one at a time (`packages/protocol/src/identityRollover.ts`, vectors
`test-vectors/identity-rollover`, `tools/identity-rollover-vectors.ts`; TS, Rust (signatures), webapp, Swift, Kotlin):

```
flagship/server-share-member-rollover/v1|<serverDomain>|<shareId>|<oldMemberPubHex>|<newMemberPubHex>|<rolloverKeyPubHex>|<issuedAt>
flagship/app-aid-rollover/v1|<accountZone>|<appRef>|<oldAidPubHex>|<newAidPubHex>|<rolloverKeyPubHex>|<issuedAt>
rollover key = Ed25519 seed HKDF(newUMK, "flagship/identity-rollover-key/v1|share|<serverDomain>|<shareId>")
                                    or "flagship/identity-rollover-key/v1|app|<accountZone>|<appRef>"
flagship/rollover-key-attestation-request/v1|<username>|<deviceId>|<keyPubHex>|<issuedAt>     (the device key)
```

Each statement is signed over the same bytes by the old key, the new key and the rollover key, and carries `.com`'s
CA attestation of the rollover key (`flagship/account-key-attestation/v1`, keyKind `rollover`, 7 days). `.com` issues
it at `POST /api/accounts/:u/devices/:id/rollover-key-attestation` only to a device that is active after a change
(directory headers plus the request signed by the same device key; a removed device gets `403 device-removed`, an
account that never changed its key `409 no-key-change`; rate budget `rollover-key-attestation`). A removed device holds
the old key but cannot get a key of its own attested, so it cannot move a relationship to itself. Nothing links two
moves: each names one relationship, its rollover key is fresh, and `.com` sees only rollover keys, never the
relationship. (Residual: a device that is removed later could have had a rollover key attested while it was still
current and race the real move within the attestation's 7 days; the box keeps whichever move came first and refuses
the other, so the real device's move fails visibly.)

- **Shares** (`POST /api/shares/rollover` on the shared box, `{ rollover }`): the box (`ShareStore.rollover`) takes it
  when it names this box and a share it holds, moves the share's current key, and the signatures and attestation hold;
  the move is kept with the share (`rollovers`, re-verified at every load, TS and the Rust access authority), the old
  key's share sessions end, and from then on sessions, leaves, update orders, signed access lists and database writes
  take only the new key. The same move again answers `applied: false`; a second move from a key that already moved is
  `409 already-moved`; one from a key the share never held `403 not-this-share`. The owner's later grants may name
  any key the share held. The app journals' `share` entries carry the moves (from the key the grant names), so the
  apps' other servers follow the co-manager's key (`coManagers[].former`); their siblings check each move's attestation
  at the move's own time. Invites the co-manager made before the change stop letting new people in (their creator key
  moved); whoever joined stays; the co-manager can still withdraw them (the box takes the share's key now or the key they were
made with; `.com` hears of the withdraw only when it is signed with the key they were made with).
- **Apps** (`POST /api/service-access/aid-rollover` on the app's box, `{ rollover }`): the box checks the zone is its
  own account's, the app is installed, the old id is a member, then moves the member's place, grants, redemptions, role
  and every order naming them to the new id (`rollAid`, TS and Rust); `roles.rolled` remembers the move, so a join or
  order that names the old id later lands on the new one in any order, the old id joins nothing new itself, and its
  browser sessions end. The move is an `aid-rollover` journal entry for the app's other servers.
- **"Shared with me"** is sealed under the account key: the device copies every entry a retired key opens into the
  new key's list, then deletes the old entry.

The clients (webapp `lib/identityRollover.js`, Android `IdentityRollover.kt` + `AccountKeyService.moveOtherPeoplesPlaces`,
iOS `IdentityRollover.swift` + `IdentityRollovers.swift`) run after a change the device made or took, then at each
unlock (webapp: each upkeep pass and Retry on the progress card) until every relationship moved, trying the old key of
each earlier change in turn when a server knew an older one; a server that is off waits for the next pass. The apps a
device joined come from its own record of redeemed invites (the webapp's invite-owner book; Android and iOS record them
from this release on, so apps joined on a phone before it are not moved from that phone). The progress card on all
three counts the moves ("Shared servers and apps of other people on the new key: n of m"; Android `otherPlacesProgress`,
iOS `IdentityRollovers.progress`), and the change is finished only once they are all moved.

The co-manager's start-up copy: `.com` keeps the disk key sealed to the member key the owner named
(`flagship/server-share-unlock/v1`), and the co-manager's start-up notices only for that key. The owner's box lists each
share's moves (`rollovers` on `GET /api/screens/shares`) and `.com` the key the copy is sealed to (`unlockMemberPubHex`
on the owner's share list). When the owner's app opens the server's sharing section and the two keys differ, it checks
that the moves link them (each signed by its old, new and rollover key) and seals the copy again to the key the share
holds now, sending the moves with it (webapp `resealMovedShares`, Android `ServerShareClient.resealMoved`, iOS
`ServerShareOwnerFlow.resealMoved`; a phone asks for the admin key's unlock once). `.com` re-points the start-up push
registrations made under the old key when the moves it gets link the old copy's key to the new one (`movePushKey`;
without them they stop matching and the co-manager turns notices on again). A leave signed with the moved key is taken
while the copy still names the old one when it carries the moves. Per-share admin keys only signed the acceptance and
need nothing.

## Clients

**Device keys.** A device's account key is random and never derived from the UMK: the UMK yields only the IRK and the
AID. New accounts, account renames and the webapp make a random key before `.com` sees it. A device that still has a
key derived from the UMK and holds the admin root replaces it once, after an unlock it already asked for
(`flagship/device-key-rotate/v1` with an admin-root grant for the new key, same scopes). A non-admin device with a
derived key cannot do that and is removed and added again at the next rotation. Every device publishes an X-Wing
receive key (`flagship/device-receive-key/v1`), kept under the same protection as its UMK.

**Admins by grant.** Add a device promotes an admin with an admin-root-signed grant (scope `admin`) to the new
device's own key; the join bundle carries the admin root's public key (`adminRootPubHex`) and no longer the root
itself, so the bare root stays on the device that holds it and in the recovery escrow. Member grants from a
root-holding device are admin-root-signed too. Join still accepts a bundle with the sealed root from an older app.
The joining device pins the admin root named by its bundle (the bundle is authenticated by the pairing code) and
replays account-key changes from it; a device with no pin cannot take a new key and is added again (see "Pinning the
admin root later" for devices that joined before bundles named it).

A device holding an admin grant is an admin everywhere the admin root is accepted: `.com`'s gate
(`authorizeSensitiveComOp`) and the box's (`authorizeSensitiveOrder`, which reads the device book's admin grants) take
a signature by the device key of a valid, unrevoked, unexpired admin-root-signed grant with the `admin` scope, and so
do account and managed profiles, recovery vetoes and grant revokes. Under strict, an order that reaches the box over
the PQ channel is carried by that device (`TransportAuthority`); a `.com`-deposited one from a grant admin carries the
hybrid half of that device's own ML-DSA key (`device` binding; Android and iOS). A browser holds an ML-DSA half only
for the admin root (under its passkey, `lib/keyCustody.js`), none for its own device key, so a `.com`-deposited order
from a browser that is an admin by grant (decommission, migration) has no hybrid half and a strict server refuses it.
The webapp reads the server's installation policy from `.com` first and, when it is strict and enforced, stops with
"This server is under quantum-safe protection and takes this only signed quantum-safe, which a browser can't do with
its own key. Use an admin phone, or a browser that holds the admin key." (`signDepositedOrder`, `lib/adminSigning.js`;
a delete stops before the name is released). A browser that holds the admin root sends the hybrid half with those
orders. Each client keeps its admin grant only after the grant verified under the admin root it pins
(webapp `lib/adminByGrant.js`, Android `Keystore.hasAdminGrant`, iOS `Keystore.hasAdminGrant`), refreshed from the
account directory at unlock and foreground, and signs admin orders with that key (`adminSigningKey`, the webapp's
sensitive signer). An admin by grant adds member devices: the admit is signed by its device key (named in the bundle as
`admitSignerPubHex`) and the member grant by the account key.

### Bare admin root only

These stay with a device that holds the bare admin root (the founding device, or one that restored it from the
passkey escrow); `.com` and the boxes refuse an admin grant for them:

- changing the account key (the hop and its deliveries, and the device-key rotate that grants the new key);
- rotating the admin root itself, and moving it to another account in a transfer (`flagship/admin-root-transfer`);
- minting or revoking a grant that carries `admin` (promoting or demoting an admin), and Reset account keys
  (wipe-restart's `adminRootSignature`);
- publishing the admin-root attestation (it proves possession of the root);
- the account's voi.ci page (visitors check it under the admin root) and accepting a shared server (`.com` attests
  the admin root to the sharing box);
- the account's quantum-safe policy chain on the phones (signed with the admin root's PQ half), and the admin root's
  recovery escrow.

### Recovery writes, re-pair and device admit

Every device can derive the account key, so on an account that pins an admin root (not a demo account) it no longer
authorizes these alone:

- a cloud-recovery write or delete also carries `adminSignature` over the same record (403 `admin-key-required`
  without it);
- a re-pair initiate counts `adminSignature` over the initiate bytes as the registered-key credential (it keeps the
  account's grace window and is not held by an earlier veto); the account key's `oldIrkSignature` is no credential
  there, so a recovery without an admin needs TOTP, a recovery code or the cloud-recovery passkey;
- a device admit is vouched for by an admin (403 `add-device-admin-only` when the account key signed it); the joining
  device checks the admit under the bundle's `admitSignerPubHex`, its admin root or the account key.

The re-pair completion stays signed by the recovering device's new key. Accounts with no admin root keep the
account-key form.

### Admin key in cloud recovery

The recovery record escrows the admin root under the passkey's PRF output. Neither side may fail silently:

- **Setup.** When the device holds the admin root but the escrow can't be made (on iOS the unlock right after the
  passkey sheet can be refused while the sheet closes), it is tried once more; if it still fails the record goes up
  with the account key only, and the device says "Your admin key isn't backed up" (Cloud recovery, Home, Account
  security) with **Back up admin key**: the recovery passphrase and the existing passkey re-wrap the root
  (`AdminRootReEscrow` / `reEscrowAdminRoot`). A new passkey is never made for it, since that would orphan the escrow.
- **Recovery.** When the record holds the admin root but it can't be put on the device, the import is tried once
  more, then the device says "Your admin key wasn't restored" with **Restore admin key from cloud recovery**: the
  passphrase, the existing passkey (the gated fetch), and the import, refused if the escrowed key is not the one `.com`
  pins (an older key after a rotation). The flags live on the device per account and clear once fixed.

### Pinning the admin root later

`flagship/admin-root-attestation/v1|<username>|<keyEpoch>|<irkPubHex>|<adminRootPubHex>|<issuedAt>`, signed by the
account key of that epoch and by the admin root it names (vectors in `test-vectors/account-key-rotation`,
`adminRootAttestation`). A device holding the root publishes it at unlock when `/api/username/:u` serves none for
the current keys (at most once a day); `.com` keeps it only while the account key, admin root and epoch still match
(D1 0165). A device with no pin checks the served statement under the account key it derives itself and pins that
root, so the next account-key change reaches it. `.com` alone cannot make one: it would need the account key.

**Removing a device.** An admin device asks "Could someone else unlock this device?". "No" removes it as before.
"Yes, or I'm not sure" shows what changing the account key does and runs the rotation:

1. If the removed device's grant carries `admin`, the admin root rotates in the same request.
2. A new UMK is kept in a pending slot with the request.
3. The kept set is exactly the devices that get a delivery, plus the rotating device. A device that cannot receive one
   (a derived key, no receive key under strict) is revoked in the hop and named in the summary with the reason.
4. Kept devices whose grant the old IRK signed get an admin-root grant; account and managed names are re-encrypted.
5. The old cloud-recovery record is deleted in the hop; the app then offers recovery setup with a new passkey and
   warns until it is done.
6. The new UMK becomes current on `200`, or on the next start when `.com`'s IRK is the one it derives. The old UMK is
   kept in a retired slot per epoch.

The browser signs no hybrid companion, so under strict it does not rotate and points to the phone apps.

**Kept devices.** On the `account-key-rotated` push, on unlock and on foreground a device fetches its delivery,
replays the lane from the admin root it pinned, checks it is in the kept list, opens the seal, checks that the new UMK
gives the hop's IRK and AID, installs it (IRK in the rotator's scheme, version 1), keeps the old one retired,
publishes its own profile again and acknowledges. A progress card on admin devices counts devices back in the
directory and servers whose verified epoch reached the new one.

## Lost the device that held the admin key

The bare admin root lives only on the founding device (or one that restored it) and, wrapped under the cloud-recovery
passkey, on `.com` (`webauthn_recovery_records.wrapped_admin_root_b64`). Admins by grant can do almost everything, but
not the bare-root-only acts above, and by design none of them can make a new admin root. So when the device holding
the root is lost or stolen:

1. **Ask.** On any device of the account (a remaining one, or a new one that recovered the account key), Settings,
   "Lost the device with the admin key?" runs the cloud-recovery passphrase and passkey once (the gated fetch, which
   on an account that pins an admin root no longer returns `wrappedAdminRoot` but `adminRootHeldBack: true`). The
   device makes a fresh request key and asks `.com` (`POST /api/users/:u/admin-root-recovery`, signed
   `flagship/admin-root-recovery/v1|<u>|<requestPubHex>|<adminRootPubHex>|<issuedAt>` with the request key, carrying the
   recovery proof the passkey-checked fetch just minted). It keeps the request key and the passkey's wrap key for the
   admin root (HKDF of the PRF output under `flagship/recovery-admin-root-wrap/v1`) under the device's own protection
   until the release.
   A new phone that recovered the account key this way is no registered device yet (nothing admitted its id), so it
   registers itself first: its account-key-derived device key under a member grant the account key signs
   (`POST /api/users/:u/device-grants`), at the next unlock and again before the key change; step 4 then moves it off
   the derived key with the recovered root, as for any admin device.
2. **Wait, and veto.** The wait is the single-device re-pair wait (3 days, `ADMIN_ROOT_RECOVERY_WAIT_MS`). Every device
   of the account is pushed at the start and at a veto. Any admin (the admin root, or a device with a live admin grant)
   rejects it with `flagship/admin-root-recovery-veto/v1` (`POST .../veto`); the vetoed request key may not ask again
   for a day, another key starts a full wait. The asker can cancel (`.../cancel`). `GET` shows where it stands
   (`waiting`, `ready`, `released`, `vetoed`, `cancelled`, `expired`) for the wait card and the veto card.
3. **Release.** After the wait, within 7 days, the asker signs `flagship/admin-root-recovery-release/v1` with the same
   request key and gets the ciphertext (`.../release`), only while the account still pins the root that was asked
   for. A veto can no longer take it back once released. The device unwraps the root and checks it is the pinned one.
4. **Cut the lost device out at once.** The device then runs the account-key change with the lost device(s) removed and
   the admin root rotating in the same request (the recovered root signs `flagship/admin-root-rotation/v1` to a new
   root, the new root signs the hop). `.com` pins the new root; boxes replay the rotation chain from their pin and then
   the hop, so the old root orders nothing anywhere, and a rotation the old root signs later forks off the chain and is
   not followed (`adminKeyRecoveryBox.test.ts`). The servers' re-keys (Phase 5) and the moves on other people's servers
   (Phase 6) follow as after any change; cloud recovery is set up again with the new root.

The thief: the lost device still holds the old root until step 4 lands. Phones keep it behind the device unlock, so the
wait protects against someone who got the passphrase and passkey, not against a thief who can unlock the device and
acts first; whoever lands the rotation first holds the account.

**No escrow.** An account whose cloud recovery holds no copy of the admin root (recovery never set up on the root
device, or set up before the root was escrowed) can't get a new admin root: an admin by grant can't mint one, `.com`
can't, and nothing else holds the old one. The apps say so plainly (Settings, the same entry): the servers and apps keep
working and admins by grant keep doing everything but the bare-root-only acts; the lost device can be removed from the
account, but the admin key it holds stays valid on the servers, so whoever unlocks it could still give them orders.
The way out is to find the device, or to move the servers to a new account (back up each server and restore it into a
new account), which cuts the old key out completely. Setting up cloud recovery on the device that holds the admin key is
what makes this recoverable.

## Not covered by a rotation

Past backups stay openable: when a backup's account slot does not open with the current account key, every client
tries the retired account keys it keeps, newest first (webapp `openWithAccountKeys`, Android
`ServerBackupFormat.retiredAccountKeks`, iOS `ServerBackupFormat.openWithAccountKeys`). The box never derives the
slot key itself: the client opens the backup and hands the box the content key, so its restore path needs nothing
new. Peer backups between accounts are the same: a server backed up before the change sealed its record under the
PBK of its old SWK, so Restore from other servers derives the PBK from the current account key, then from each
retired one, and starts the restore with the one that opened the record (webapp `describePeerRoot`, iOS
`findPeerBackup`, Android `LivePeerRestoreSource`). Copies of the old key that were exported stay valid for what they already protect; other owners' servers learn the
new identities from the rollovers above.
