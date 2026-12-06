//! Server-archive keys in keyd (plan G6; Q01 P24): the bytes are @flagship/protocol's (the shared
//! `server-backup-v3` vectors), frames are sealed once each in order, the content key is random per
//! backup and leaves keyd only inside wraps, a restore envelope opens only for the command that
//! named it, and no operation returns a key.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use flagship_crypto::HybridSealSecretKey;
use flagship_keyd::archive::ArchiveKeys;
use flagship_keyd::wire::{Args, ErrorCode, decode_hex, to_hex};
use serde_json::{Value, json};

fn vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../packages/protocol/test-vectors/server-backup-v3/vectors.json"
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn case<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap()
}
fn args(v: Value) -> Args {
    v.as_object().unwrap().clone()
}
fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap().to_owned()
}
fn hex(v: &Value) -> Vec<u8> {
    decode_hex(v.as_str().unwrap()).unwrap()
}
fn gcm_open(key: &[u8], nonce: &[u8], aad: &str, ct: &[u8]) -> Vec<u8> {
    Aes256Gcm::new_from_slice(key)
        .unwrap()
        .decrypt(
            &Nonce::try_from(nonce).unwrap(),
            Payload {
                msg: ct,
                aad: aad.as_bytes(),
            },
        )
        .unwrap()
}
fn kem(seed_hex: &str) -> HybridSealSecretKey {
    let seed: [u8; 32] = decode_hex(seed_hex).unwrap().try_into().unwrap();
    HybridSealSecretKey::from_seed(&seed).unwrap()
}
fn xwing_pair(seed: u8) -> (HybridSealSecretKey, String) {
    let sk = HybridSealSecretKey::from_seed(&[seed; 32]).unwrap();
    let p = to_hex(sk.public_key().as_bytes());
    (sk, p)
}
fn run(k: &mut ArchiveKeys, op: &str, a: Value) -> flagship_keyd::wire::KeydResult<Args> {
    k.handle(op, &args(a), 0, None)
}
const SID: &str = "0b581ca569ae118a03a37bc4ae5a296714c3cc49ddbdec9cd4fa5cf3c76d0cd7";
const ACC: &str = "7913ef20e9134e139d814ca540fb508f";

#[test]
fn opens_the_vector_body_with_an_imported_key() {
    let v = vectors();
    let c = case(&v, "file-seal");
    let i = &c["input"];
    let mut k = ArchiveKeys::new();
    let h = run(
        &mut k,
        "archive.import",
        json!({"archiveId": s(i, "archiveId"), "accountId": s(i, "accountId"), "serverId": s(i, "serverId"), "key": s(i, "contentKey")}),
    )
    .unwrap();
    let handle = h["handle"].as_str().unwrap().to_owned();
    let file: Value = serde_json::from_str(c["output"]["text"].as_str().unwrap()).unwrap();
    let body = run(
        &mut k,
        "archive.openBody",
        json!({"handle": handle, "nonce": s(&file, "bodyNonceHex"), "sealed": s(&file, "bodyHex")}),
    )
    .unwrap();
    let text = String::from_utf8(decode_hex(body["body"].as_str().unwrap()).unwrap()).unwrap();
    let parsed: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(parsed["server"]["domain"], i["body"]["server"]["domain"]);
    // The same body under another archive's id does not open.
    let other = run(
        &mut k,
        "archive.import",
        json!({"archiveId": "ff".repeat(16), "accountId": s(i, "accountId"), "serverId": s(i, "serverId"), "key": s(i, "contentKey")}),
    )
    .unwrap();
    let e = run(
        &mut k,
        "archive.openBody",
        json!({"handle": other["handle"], "nonce": s(&file, "bodyNonceHex"), "sealed": s(&file, "bodyHex")}),
    )
    .unwrap_err();
    assert_eq!(
        (e.code, e.message.as_str()),
        (ErrorCode::Failed, "authentication failed")
    );
}

fn restore_args(i: &Value) -> Value {
    json!({
        "archiveId": s(i, "archiveId"), "accountId": s(i, "accountId"), "serverId": s(i, "destinationServerId"),
        "archiveDigest": s(i, "archiveDigest"), "keyEnvelopeDigest": s(i, "keyEnvelopeDigest"), "envelope": s(i, "envelopeHex"),
    })
}

#[test]
fn restore_envelopes_open_only_for_the_command_that_named_them() {
    let v = vectors();
    let mut seen_ok = false;
    for c in v["cases"].as_array().unwrap() {
        // The accepted-sender list is the daemon's check, not keyd's.
        if c["kind"] != "restore-open" || c["name"] == "restore-sender-not-accepted" {
            continue;
        }
        let i = &c["input"];
        let sk = kem(i["boxKemSeed"].as_str().unwrap());
        let mut k = ArchiveKeys::new();
        let r = k.handle("archive.restoreOpen", &args(restore_args(i)), 0, Some(&sk));
        if c["expect"] == "ok" {
            let r = r.unwrap_or_else(|e| panic!("{}: {e:?}", c["name"]));
            assert_eq!(r["senderId"], c["output"]["senderId"], "{}", c["name"]);
            // The handle holds the vector's content key: a frame sealed under it opens under an import of that key.
            let sealed = run(
                &mut k,
                "archive.sealFrame",
                json!({"handle": r["handle"], "index": 0, "last": true, "plain": to_hex(b"x")}),
            )
            .unwrap();
            let imp = run(
                &mut k,
                "archive.import",
                json!({"archiveId": s(i, "archiveId"), "accountId": s(i, "accountId"), "serverId": s(i, "destinationServerId"), "key": c["output"]["contentKey"]}),
            )
            .unwrap();
            let opened = run(
                &mut k,
                "archive.openFrame",
                json!({"handle": imp["handle"], "index": 0, "last": true, "frame": sealed["frame"]}),
            )
            .unwrap();
            assert_eq!(opened["plain"], to_hex(b"x"));
            seen_ok = true;
        } else {
            let e = r.unwrap_err();
            assert_eq!(
                (e.code, e.message.as_str()),
                (ErrorCode::Failed, "restore-mismatch"),
                "{}",
                c["name"]
            );
        }
    }
    assert!(seen_ok);
    // No receive key provisioned: refused after the arguments check.
    let i = &case(&v, "restore-open")["input"];
    let e = run(&mut ArchiveKeys::new(), "archive.restoreOpen", restore_args(i)).unwrap_err();
    assert_eq!(
        (e.code, e.message.as_str()),
        (ErrorCode::NotProvisioned, "no receive key provisioned")
    );
}

#[test]
fn a_new_archive_is_wrapped_for_each_recipient_and_frames_go_in_order() {
    let archive = "00112233445566778899aabbccddeeff";
    let (account_sk, account_pub) = xwing_pair(0x21);
    let (member_sk, member_pub) = xwing_pair(0x22);
    let account_rid = to_hex(&account_sk.public_key().key_id());
    let member_cred = "c1".repeat(32);
    let mut k = ArchiveKeys::new();
    let made = run(
        &mut k,
        "archive.create",
        json!({
            "archiveId": archive, "accountId": ACC, "serverId": SID, "issuedAt": 1_790_000_000_000_u64,
            "recipients": [
                {"role": "account", "recipientId": account_rid, "pub": account_pub},
                {"role": "credential", "recipientId": member_cred, "pub": member_pub},
            ],
        }),
    )
    .unwrap();
    let wraps = made["wraps"].as_array().unwrap();
    assert_eq!(wraps.len(), 2);
    assert_eq!(wraps[0]["kind"], "account");
    assert_eq!(wraps[1]["kind"], "credential");
    assert_eq!(wraps[1]["credId"], member_cred);
    let try_open = |sk: &HybridSealSecretKey, role: &str, rid: &str, w: &Value| {
        let ctx: [Vec<u8>; 5] = [
            decode_hex(ACC).unwrap(),
            decode_hex(SID).unwrap(),
            decode_hex(archive).unwrap(),
            role.as_bytes().to_vec(),
            decode_hex(rid).unwrap(),
        ];
        let refs: Vec<&[u8]> = ctx.iter().map(Vec::as_slice).collect();
        flagship_crypto::open(sk, "flagship/server-backup-wrap/v3", &refs, &hex(&w["sealedHex"]))
    };
    // Each recipient opens its own wrap with its own key and gets the same content key, sent by the box.
    let a = try_open(&account_sk, "account", &account_rid, &wraps[0]).unwrap();
    let m = try_open(&member_sk, "credential", &member_cred, &wraps[1]).unwrap();
    assert_eq!(a.header.sender_key_id.to_vec(), decode_hex(SID).unwrap());
    assert_eq!(*a.plaintext, *m.plaintext);
    let ck_account = a.plaintext.to_vec();
    assert_eq!(ck_account.len(), 32);
    // The member's wrap does not open under the account's role.
    assert!(try_open(&member_sk, "account", &member_cred, &wraps[1]).is_err());

    let handle = made["handle"].as_str().unwrap().to_owned();
    let seal = |k: &mut ArchiveKeys, i: u64, last: bool, plain: &[u8]| {
        run(
            k,
            "archive.sealFrame",
            json!({"handle": handle, "index": i, "last": last, "plain": to_hex(plain)}),
        )
    };
    let f0 = seal(&mut k, 0, false, b"tar part one").unwrap();
    // Out of order or again: refused, so a nonce is never used twice.
    assert_eq!(seal(&mut k, 0, false, b"again").unwrap_err().code, ErrorCode::Forbidden);
    assert_eq!(seal(&mut k, 2, false, b"skip").unwrap_err().code, ErrorCode::Forbidden);
    seal(&mut k, 1, true, b"").unwrap();
    assert_eq!(
        seal(&mut k, 2, false, b"after the last").unwrap_err().code,
        ErrorCode::Forbidden
    );
    // The frame opens under the data key derived from the content key the wraps hold.
    let mut data_key = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(b"flagship/server-backup-data/v3"), &ck_account)
        .expand(&decode_hex(archive).unwrap(), &mut data_key)
        .unwrap();
    let plain = gcm_open(
        &data_key,
        &[0u8; 12],
        &format!("flagship/server-backup-data/v3|{archive}|0"),
        &hex(&f0["frame"]),
    );
    assert_eq!(plain, b"tar part one");
    // And keyd opens it too, but not as the last frame.
    let o = run(
        &mut k,
        "archive.openFrame",
        json!({"handle": handle, "index": 0, "last": false, "frame": f0["frame"]}),
    )
    .unwrap();
    assert_eq!(o["plain"], to_hex(b"tar part one"));
    assert!(
        run(
            &mut k,
            "archive.openFrame",
            json!({"handle": handle, "index": 0, "last": true, "frame": f0["frame"]})
        )
        .is_err()
    );
    // The passcode slot wraps the same content key under Argon2id of the passcode.
    let slot = run(
        &mut k,
        "archive.passcodeSlot",
        json!({"handle": handle, "passcode": "k7qm-2xhd-9twp-4frn-6cyb"}),
    )
    .unwrap()["slot"]
        .clone();
    assert_eq!(slot["kind"], "passcode");
    assert_eq!(slot["kdf"]["algo"], "argon2id");
    let kdf = &slot["kdf"];
    let mut kek = [0u8; 32];
    let params = argon2::Params::new(
        u32::try_from(kdf["m"].as_u64().unwrap()).unwrap(),
        u32::try_from(kdf["t"].as_u64().unwrap()).unwrap(),
        u32::try_from(kdf["p"].as_u64().unwrap()).unwrap(),
        Some(32),
    )
    .unwrap();
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(b"k7qm-2xhd-9twp-4frn-6cyb", &hex(&kdf["saltHex"]), &mut kek)
        .unwrap();
    let aad = format!(
        "flagship/server-backup-slot/v3|passcode|{archive}|argon2id|m={}|t={}|p={}|{}",
        kdf["m"],
        kdf["t"],
        kdf["p"],
        kdf["saltHex"].as_str().unwrap()
    );
    assert_eq!(
        gcm_open(&kek, &hex(&slot["nonceHex"]), &aad, &hex(&slot["wrappedHex"])),
        ck_account
    );
    // A passcode that needs Unicode normalization is refused rather than stretched wrongly.
    assert_eq!(
        run(
            &mut k,
            "archive.passcodeSlot",
            json!({"handle": handle, "passcode": "caf\u{e9} caf\u{e9} caf\u{e9} caf\u{e9}"})
        )
        .unwrap_err()
        .code,
        ErrorCode::BadRequest
    );
    // Closed: the handle is gone.
    assert_eq!(run(&mut k, "archive.close", json!({"handle": handle})).unwrap()["closed"], true);
    assert_eq!(seal(&mut k, 2, false, b"x").unwrap_err().code, ErrorCode::NotProvisioned);
}

#[test]
fn a_backup_needs_exactly_one_account_recipient_and_valid_keys() {
    let (sk, p) = xwing_pair(0x23);
    let rid = to_hex(&sk.public_key().key_id());
    let create = |k: &mut ArchiveKeys, recipients: Value| {
        run(
            k,
            "archive.create",
            json!({"archiveId": "00".repeat(16), "accountId": ACC, "serverId": SID, "issuedAt": 1, "recipients": recipients}),
        )
        .unwrap_err()
    };
    let mut k = ArchiveKeys::new();
    assert_eq!(
        create(&mut k, json!([{"role": "credential", "recipientId": rid, "pub": p}])).message,
        "exactly one account recipient is required"
    );
    assert_eq!(
        create(
            &mut k,
            json!([{"role": "account", "recipientId": rid, "pub": p}, {"role": "account", "recipientId": rid, "pub": p}])
        )
        .message,
        "exactly one account recipient is required"
    );
    let bad = create(
        &mut k,
        json!([{"role": "account", "recipientId": rid, "pub": "00".repeat(1216)}]),
    );
    assert_eq!(bad.code, ErrorCode::BadRequest);
    assert_eq!(bad.message, "a recipient was refused: bad-public-key");
    assert_eq!(
        create(&mut k, json!([{"role": "admin", "recipientId": rid, "pub": p}])).message,
        "role must be account or credential"
    );
    assert_eq!(
        create(&mut k, json!([])).message,
        "recipients must be a list of backup recipients"
    );
    // The refused creates left no open handle behind: all eight slots are still free.
    for i in 0..8 {
        run(
            &mut k,
            "archive.import",
            json!({"archiveId": format!("{i:032x}"), "accountId": ACC, "serverId": SID, "key": "11".repeat(32)}),
        )
        .unwrap();
    }
}

#[test]
fn handles_are_bounded_and_expire() {
    let mut k = ArchiveKeys::new();
    let key = "11".repeat(32);
    let imp = |id: String| args(json!({"archiveId": id, "accountId": ACC, "serverId": SID, "key": key}));
    let mut first = String::new();
    for i in 0..8 {
        let h = k.handle("archive.import", &imp(format!("{i:032x}")), 0, None).unwrap();
        if i == 0 {
            first = h["handle"].as_str().unwrap().to_owned();
        }
    }
    let e = k.handle("archive.import", &imp("aa".repeat(16)), 1, None).unwrap_err();
    assert_eq!(e.code, ErrorCode::RateLimited);
    // Two idle hours later they are gone and new ones open.
    let later = 2 * 60 * 60_000 + 10;
    assert!(k.handle("archive.import", &imp("aa".repeat(16)), later, None).is_ok());
    assert_eq!(
        k.handle("archive.sealBody", &args(json!({"handle": first, "body": "00"})), later, None)
            .unwrap_err()
            .code,
        ErrorCode::NotProvisioned
    );
}

#[test]
fn bad_arguments_get_the_ts_messages() {
    let mut k = ArchiveKeys::new();
    let import_err = |k: &mut ArchiveKeys, a: Value| run(k, "archive.import", a).unwrap_err().message;
    assert_eq!(
        import_err(&mut k, json!({"archiveId": "XY", "accountId": ACC, "serverId": SID, "key": "00"})),
        "archiveId must be 16 bytes of lowercase hex"
    );
    assert_eq!(
        import_err(&mut k, json!({"archiveId": "00".repeat(16), "accountId": "zz", "serverId": SID, "key": "00"})),
        "accountId must be 16 bytes of lowercase hex"
    );
    assert_eq!(
        import_err(&mut k, json!({"archiveId": "00".repeat(16), "accountId": ACC, "serverId": "00", "key": "00"})),
        "serverId must be 32 bytes of lowercase hex"
    );
    assert_eq!(
        import_err(&mut k, json!({"archiveId": "00".repeat(16), "accountId": ACC, "serverId": SID, "key": "00"})),
        "key must be 32 bytes"
    );
    // The deposited-key pool is gone.
    assert_eq!(
        run(&mut k, "archive.pool.add", json!({"keys": []})).unwrap_err().code,
        ErrorCode::UnknownOp
    );
    let e = run(
        &mut k,
        "archive.sealFrame",
        json!({"handle": "nope", "index": 0, "last": true, "plain": ""}),
    )
    .unwrap_err();
    assert_eq!(
        (e.code, e.message.as_str()),
        (ErrorCode::NotProvisioned, "no such archive key")
    );
    let h = run(
        &mut k,
        "archive.import",
        json!({"archiveId": "00".repeat(16), "accountId": ACC, "serverId": SID, "key": "22".repeat(32)}),
    )
    .unwrap();
    let e = run(
        &mut k,
        "archive.sealFrame",
        json!({"handle": h["handle"], "index": -1, "last": true, "plain": ""}),
    )
    .unwrap_err();
    assert_eq!(e.message, "index must be a non-negative integer");
    let e = run(
        &mut k,
        "archive.sealFrame",
        json!({"handle": h["handle"], "index": 0, "last": 1, "plain": ""}),
    )
    .unwrap_err();
    assert_eq!(e.message, "last must be true or false");
}
