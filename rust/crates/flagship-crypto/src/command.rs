//! `flagship/command/v1` verification, the Rust twin of `packages/protocol/src/command.ts`
//! (docs/architecture-v2/pq-suites.md §29). It checks a command in the §29.3 order (steps 1-9) against the
//! verifier's accepted head; step 10, execute-once, belongs to the stateful holder. Clean cutover (§26.1): one
//! version, no legacy forms. Shared vectors: `packages/protocol/test-vectors/command-v1/vectors.json`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::credential::{self, Refusal};

pub const TAG_COMMAND_V1: &str = "flagship/command/v1";
pub const SKEW_MS: u64 = 300_000;
pub const WINDOW_R: u64 = 600_000;
pub const WINDOW_D: u64 = 1_209_600_000;
const SEVEN_DAYS: u64 = 604_800_000;
const MAX_SAFE: u64 = 9_007_199_254_740_991;

/// Stable refusal codes (§26.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandRefusal {
    UnsupportedVersion,
    BadEncoding,
    WrongServer,
    SignerStaleState,
    AuthStateUnknown,
    AuthStateFork,
    SignatureMissing,
    SignerUnknown,
    BadSignature,
    MixedCredential,
    BadPublicKey,
    PermissionDenied,
    AuthStateStale,
    NotYetValid,
    BadWindow,
    Expired,
}

impl CommandRefusal {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnsupportedVersion => "unsupported-version",
            Self::BadEncoding => "bad-encoding",
            Self::WrongServer => "wrong-server",
            Self::SignerStaleState => "signer-stale-state",
            Self::AuthStateUnknown => "auth-state-unknown",
            Self::AuthStateFork => "auth-state-fork",
            Self::SignatureMissing => "signature-missing",
            Self::SignerUnknown => "signer-unknown",
            Self::BadSignature => "bad-signature",
            Self::MixedCredential => "mixed-credential",
            Self::BadPublicKey => "bad-public-key",
            Self::PermissionDenied => "permission-denied",
            Self::AuthStateStale => "auth-state-stale",
            Self::NotYetValid => "not-yet-valid",
            Self::BadWindow => "bad-window",
            Self::Expired => "expired",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Server,
    Account,
    Com,
}

impl Target {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Account => "account",
            Self::Com => "com",
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Field {
    Sid,
    Ref,
    H32,
    Id16,
    Commit,
    Uint,
    Bool,
    DnsLabel,
    Hex32b,
    Hosts,
    Sids,
    Object,
    EnvName,
    Enum(&'static [&'static str]),
    Str(usize),
}

/// One row of the §29.5 op table.
#[derive(Debug, Clone, Copy)]
pub struct OpSpec {
    pub op: &'static str,
    pub target: Target,
    /// The permission column (documentation; the checks are in [`required_permissions`]).
    pub permission: &'static str,
    pub window: u64,
    pub sensitive: bool,
    fields: &'static [(&'static str, Field, bool)],
}

/// Ops a share credential never sends (§28.4 "co-manage, never destroy").
const SHARE_DENIED: [&str; 6] = [
    "server.decommission",
    "server.migrate",
    "server.self-delete",
    "server.order",
    "server.rescue",
    "server.restore",
];

impl OpSpec {
    #[must_use]
    pub fn has_op_id(&self) -> bool {
        self.fields.iter().any(|(k, _, _)| *k == "opId")
    }

    /// §29.5 "Share credentials": a share credential may send it (on a covered server).
    #[must_use]
    pub fn share(&self) -> bool {
        if SHARE_DENIED.contains(&self.op) {
            return false;
        }
        ["order:apps", "order:members", "order:lifecycle"]
            .iter()
            .any(|p| self.permission.starts_with(p))
            || self.op == "com.read-token"
    }

    /// The signer must pass [`can_cancel_recovery`] (§28.4).
    #[must_use]
    pub fn can_cancel_recovery_rule(&self) -> bool {
        self.op == "recovery.cancel"
    }
}

use Field::{
    Bool, Commit, DnsLabel, EnvName, H32, Hex32b, Hosts, Id16, Object, Ref, Sid, Sids, Str, Uint,
};
const RANKS: &[&str] = &["member", "manager", "master"];
const RANKS_R: &[&str] = &["member", "manager", "master", "refused"];
const UPDATE: &[(&str, Field, bool)] = &[
    ("release", Commit, false),
    ("from", Commit, false),
    ("endorsementDigest", H32, false),
];

macro_rules! op {
    ($op:literal, $t:ident, $perm:literal, $w:expr, $sens:literal, $fields:expr) => {
        OpSpec {
            op: $op,
            target: Target::$t,
            permission: $perm,
            window: $w,
            sensitive: $sens,
            fields: $fields,
        }
    };
}

/// §29.5, the normative op table.
pub const OPS: &[OpSpec] = &[
    op!(
        "server.update",
        Server,
        "order:lifecycle",
        WINDOW_D,
        true,
        UPDATE
    ),
    op!(
        "server.decommission",
        Server,
        "order:lifecycle",
        WINDOW_D,
        true,
        &[
            ("mode", Field::Enum(&["wipe-now", "after-migrate"]), false),
            ("successor", Sid, true)
        ]
    ),
    op!(
        "server.migrate",
        Server,
        "order:lifecycle",
        WINDOW_D,
        true,
        &[("target", Sid, false), ("opId", Id16, false)]
    ),
    op!(
        "server.self-delete",
        Account,
        "order:lifecycle",
        WINDOW_D,
        true,
        &[("reason", Field::Enum(&["account-delete"]), false)]
    ),
    op!(
        "server.order",
        Account,
        "order:lifecycle",
        WINDOW_D,
        true,
        &[("order", Sids, false)]
    ),
    op!(
        "server.power",
        Server,
        "order:lifecycle",
        WINDOW_R,
        true,
        &[(
            "action",
            Field::Enum(&["restart", "power-off", "shut-down"]),
            false
        )]
    ),
    op!(
        "server.backup-policy",
        Server,
        "order:lifecycle",
        WINDOW_R,
        true,
        &[
            ("policy", Field::Enum(&["phone", "peer", "none"]), false),
            ("limitBytes", Uint, false)
        ]
    ),
    op!(
        "server.backup-now",
        Server,
        "order:lifecycle",
        WINDOW_R,
        false,
        &[("opId", Id16, false)]
    ),
    op!(
        "server.restore",
        Server,
        "restore-to:<this sid>",
        WINDOW_R,
        true,
        &[
            ("archiveId", Id16, false),
            ("archiveDigest", H32, false),
            ("opId", Id16, false)
        ]
    ),
    op!(
        "server.rescue",
        Server,
        "order:lifecycle",
        WINDOW_R,
        true,
        &[("rescueKeyId", H32, false)]
    ),
    op!(
        "debug.grant",
        Server,
        "order:debug",
        WINDOW_R,
        true,
        &[
            ("sshPublicKey", Str(1024), false),
            ("endsAt", Uint, false),
            ("opId", Id16, false)
        ]
    ),
    op!(
        "debug.revoke",
        Server,
        "order:debug",
        WINDOW_R,
        true,
        &[("grantId", Id16, false)]
    ),
    op!(
        "app.install",
        Server,
        "order:apps",
        WINDOW_R,
        false,
        &[
            ("ref", Ref, false),
            ("manifestDigest", H32, false),
            ("opId", Id16, false)
        ]
    ),
    op!(
        "app.uninstall",
        Server,
        "order:apps",
        WINDOW_R,
        false,
        &[("ref", Ref, false)]
    ),
    op!(
        "app.env",
        Server,
        "order:apps",
        WINDOW_R,
        false,
        &[
            ("ref", Ref, false),
            ("name", EnvName, false),
            ("change", Field::Enum(&["set", "unset"]), false),
            ("valueHash", H32, true)
        ]
    ),
    op!(
        "app.copy",
        Server,
        "order:apps",
        WINDOW_R,
        false,
        &[
            ("ref", Ref, false),
            ("source", Sid, false),
            ("opId", Id16, false)
        ]
    ),
    op!(
        "app.egress",
        Server,
        "order:apps",
        WINDOW_R,
        false,
        &[
            ("ref", Ref, false),
            ("allow", Hosts, false),
            ("deny", Hosts, false)
        ]
    ),
    op!(
        "app.access-list",
        Server,
        "order:apps",
        WINDOW_R,
        false,
        &[
            ("ref", Ref, false),
            ("allow", Hosts, false),
            ("deny", Hosts, false)
        ]
    ),
    op!(
        "app.api-key-create",
        Server,
        "order:apps",
        WINDOW_R,
        false,
        &[
            ("ref", Ref, false),
            ("keyId", Id16, false),
            ("scope", Field::Enum(&["read", "write"]), false)
        ]
    ),
    op!(
        "app.api-key-revoke",
        Server,
        "order:apps",
        WINDOW_R,
        false,
        &[("ref", Ref, false), ("keyId", Id16, false)]
    ),
    op!(
        "app.db-write",
        Server,
        "order:apps",
        WINDOW_R,
        false,
        &[
            ("ref", Ref, false),
            ("statementDigest", H32, false),
            ("opId", Id16, false)
        ]
    ),
    op!(
        "app.chat-approval",
        Server,
        "order:apps",
        WINDOW_R,
        false,
        &[
            ("ref", Ref, false),
            ("sender", H32, false),
            (
                "decision",
                Field::Enum(&["allow", "always", "deny", "revoke"]),
                false
            )
        ]
    ),
    op!(
        "app.gpu-approval",
        Server,
        "order:apps",
        WINDOW_R,
        false,
        &[
            ("ref", Ref, false),
            ("device", Str(64), false),
            ("decision", Field::Enum(&["allow", "withdraw"]), false)
        ]
    ),
    op!(
        "members.invite",
        Com,
        "order:members (rank member) / admin (higher)",
        WINDOW_R,
        false,
        &[
            ("ref", Ref, false),
            ("server", Sid, false),
            ("inviteId", Id16, false),
            ("rank", Field::Enum(RANKS), false),
            ("bundleDigest", H32, false)
        ]
    ),
    op!(
        "members.invite-withdraw",
        Com,
        "order:members (own invites) / admin",
        WINDOW_R,
        false,
        &[("ref", Ref, false), ("inviteId", Id16, false)]
    ),
    op!(
        "members.rank",
        Server,
        "admin",
        WINDOW_R,
        true,
        &[
            ("ref", Ref, false),
            ("target", H32, false),
            ("rank", Field::Enum(RANKS_R), false)
        ]
    ),
    op!(
        "members.access-mode",
        Server,
        "admin",
        WINDOW_R,
        true,
        &[
            ("ref", Ref, false),
            ("mode", Field::Enum(&["open", "members"]), false)
        ]
    ),
    op!(
        "members.remove",
        Server,
        "admin",
        WINDOW_R,
        true,
        &[("ref", Ref, false), ("target", H32, false)]
    ),
    op!(
        "keys.swk-deliver",
        Server,
        "admin",
        WINDOW_D,
        true,
        &[("sealedDigest", H32, false), ("epoch", Uint, false)]
    ),
    op!(
        "keys.cgk-deliver",
        Account,
        "admin",
        WINDOW_D,
        true,
        &[("sealedDigest", H32, false), ("epoch", Uint, false)]
    ),
    op!(
        "share.update",
        Server,
        "order:lifecycle (share credential)",
        WINDOW_R,
        true,
        UPDATE
    ),
    op!(
        "recovery.cancel",
        Com,
        "admin",
        WINDOW_R,
        true,
        &[("proposalHash", H32, false)]
    ),
    op!(
        "com.read-token",
        Com,
        "any unexpired credential",
        WINDOW_R,
        false,
        &[("scope", Field::Enum(&["account"]), false)]
    ),
    op!(
        "com.server-create",
        Com,
        "admin",
        WINDOW_R,
        true,
        &[
            ("name", DnsLabel, false),
            ("authCodeDigest", H32, false),
            ("opId", Id16, false)
        ]
    ),
    op!(
        "com.rck-register",
        Com,
        "admin",
        WINDOW_R,
        true,
        &[("server", Sid, false), ("rckPub", Hex32b, false)]
    ),
    op!(
        "com.lock-clear",
        Com,
        "admin",
        WINDOW_R,
        true,
        &[("reason", Str(64), false)]
    ),
    op!(
        "com.voici-name",
        Com,
        "order:apps",
        WINDOW_R,
        false,
        &[
            ("name", Str(63), false),
            ("change", Field::Enum(&["claim", "release"]), false),
            ("ref", Ref, false)
        ]
    ),
    op!(
        "com.recovery-totp",
        Com,
        "admin",
        WINDOW_R,
        true,
        &[("enabled", Bool, false), ("secretDigest", H32, true)]
    ),
    op!(
        "com.assurance-connector",
        Com,
        "admin",
        WINDOW_R,
        true,
        &[("scope", Object, false)]
    ),
    op!(
        "com.lease-deposit",
        Com,
        "lease:<server>",
        WINDOW_R,
        false,
        &[
            ("server", Sid, false),
            ("leaseId", Id16, false),
            ("sealedDigest", H32, false),
            ("expiresAt", Uint, false),
            ("maxUses", Uint, false)
        ]
    ),
    op!(
        "com.unlock-wraps-read",
        Com,
        "unlock:<server>",
        WINDOW_R,
        false,
        &[("server", Sid, false)]
    ),
];

#[must_use]
pub fn op_spec(op: &str) -> Option<&'static OpSpec> {
    OPS.iter().find(|s| s.op == op)
}

/// True for an op of the §29.5 table.
#[must_use]
pub fn is_known_op(op: &str) -> bool {
    op_spec(op).is_some()
}

/// The §29.5 Sens. column: `members.invite` is sensitive above Member; an unknown op is not.
#[must_use]
pub fn is_sensitive(op: &str, payload: &Map<String, Value>) -> bool {
    if op == "members.invite" {
        return payload.get("rank").and_then(Value::as_str) != Some("member");
    }
    op_spec(op).is_some_and(|s| s.sensitive)
}

/// §28.4 `canCancelRecovery` (O-12): the entry holds `admin`, its custody is `hardware-wrapped` or `hardware`, and
/// its record says `uv: "per-use"`.
#[must_use]
pub fn can_cancel_recovery(entry: &CredentialEntry, record: Option<&RecordKeys>) -> bool {
    entry.permissions.iter().any(|p| p == "admin")
        && (entry.custody == "hardware-wrapped" || entry.custody == "hardware")
        && record.is_some_and(|r| r.uv == "per-use")
}

// ── canonical JSON (RFC 8785 subset, as webEnvelope.ts) ─────────────────────

fn json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Canonical JSON text; `None` for a float, an unsafe integer or `-0`.
#[must_use]
pub fn canonical_json(v: &Value) -> Option<String> {
    let mut out = String::new();
    write_canonical(v, &mut out)?;
    Some(out)
}

fn write_canonical(v: &Value, out: &mut String) -> Option<()> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                if u > MAX_SAFE {
                    return None;
                }
                out.push_str(&u.to_string());
            } else {
                let i = n.as_i64()?;
                if i.unsigned_abs() > MAX_SAFE {
                    return None;
                }
                out.push_str(&i.to_string());
            }
        }
        Value::String(s) => json_string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out)?;
            }
            out.push(']');
        }
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                json_string(k, out);
                out.push(':');
                write_canonical(o.get(*k)?, out)?;
            }
            out.push('}');
        }
    }
    Some(())
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(
        String::with_capacity(b.len().saturating_mul(2)),
        |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        },
    )
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let b = s.as_bytes();
    let v = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
            b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
            _ => None,
        }
    };
    b.chunks(2)
        .map(|p| match p {
            [h, l] => Some(v(*h)?.wrapping_shl(4) | v(*l)?),
            _ => None,
        })
        .collect()
}

fn lower_hex(v: &Value, bytes: usize) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == bytes.saturating_mul(2)
            && s.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

/// `SHA-256(canonicalJson(payload))`, lowercase hex.
#[must_use]
pub fn payload_hash(payload: &Value) -> Option<String> {
    Some(hex(&Sha256::digest(canonical_json(payload)?.as_bytes())))
}

/// The parsed fields of a command (wire §29.1).
#[derive(Debug, Clone)]
pub struct Command {
    pub op: String,
    pub account_id: String,
    pub server_id: String,
    pub signer: String,
    pub auth_version: u64,
    pub state_hash: String,
    pub payload: Value,
    pub nonce: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub sig_ed: Option<String>,
    pub sig_mldsa: Option<String>,
    pub has_sig: bool,
}

/// The canonical bytes as text (§29.1).
#[must_use]
pub fn command_canonical(c: &Command) -> Option<String> {
    Some(
        [
            TAG_COMMAND_V1,
            &c.op,
            &c.account_id,
            &c.server_id,
            &c.signer,
            &c.auth_version.to_string(),
            &c.state_hash,
            &payload_hash(&c.payload)?,
            &c.nonce,
            &c.issued_at.to_string(),
            &c.expires_at.to_string(),
        ]
        .join("|"),
    )
}

/// `SHA-256(canonical bytes ‖ sig.ed ‖ sig.mldsa)` (§29.4).
#[must_use]
pub fn command_hash(c: &Command) -> Option<String> {
    let mut h = Sha256::new();
    h.update(command_canonical(c)?.as_bytes());
    h.update(unhex(c.sig_ed.as_deref()?)?);
    h.update(unhex(c.sig_mldsa.as_deref()?)?);
    Some(hex(&h.finalize()))
}

fn is_ref(s: &str) -> bool {
    let b = s.as_bytes();
    let alnum = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (1..=128).contains(&b.len())
        && b.first().is_some_and(alnum)
        && b.last().is_some_and(alnum)
        && b.iter().all(|c| alnum(c) || *c == b'-')
}

fn is_label(s: &str) -> bool {
    s.len() <= 63 && is_ref(s)
}

fn is_env_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=128).contains(&b.len())
        && b.first()
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn is_host(s: &str) -> bool {
    if s.len() > 253 {
        return false;
    }
    let bare = s.strip_prefix("*.").unwrap_or(s);
    let labels: Vec<&str> = bare.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| is_label(l))
        && !bare.bytes().all(|c| c.is_ascii_digit() || c == b'.')
}

fn is_uint(v: &Value) -> bool {
    v.as_u64().is_some_and(|u| u <= MAX_SAFE)
}

fn field_ok(f: Field, v: &Value) -> bool {
    match f {
        Sid | H32 | Hex32b => lower_hex(v, 32),
        Id16 => lower_hex(v, 16),
        Commit => lower_hex(v, 20),
        Ref => v.as_str().is_some_and(is_ref),
        DnsLabel => v.as_str().is_some_and(is_label),
        EnvName => v.as_str().is_some_and(is_env_name),
        Uint => is_uint(v),
        Bool => v.is_boolean(),
        Field::Enum(opts) => v.as_str().is_some_and(|s| opts.contains(&s)),
        Str(max) => v.as_str().is_some_and(|s| s.len() <= max),
        Hosts => v.as_array().is_some_and(|a| {
            a.iter().all(|h| h.as_str().is_some_and(is_host))
                && a.windows(2)
                    .all(|w| matches!(w, [x, y] if x.as_str() < y.as_str()))
        }),
        Sids => v.as_array().is_some_and(|a| {
            !a.is_empty()
                && a.iter().all(|x| lower_hex(x, 32))
                && a.iter()
                    .filter_map(Value::as_str)
                    .collect::<BTreeSet<_>>()
                    .len()
                    == a.len()
        }),
        Object => v.is_object(),
    }
}

fn payload_ok(spec: &OpSpec, p: &Value, issued_at: u64) -> bool {
    let Some(o) = p.as_object() else { return false };
    for (k, f, optional) in spec.fields {
        match o.get(*k) {
            None if !optional => return false,
            Some(v) if !field_ok(*f, v) => return false,
            _ => {}
        }
    }
    if o.keys()
        .any(|k| !spec.fields.iter().any(|(n, _, _)| n == k))
    {
        return false;
    }
    if spec.op == "app.env"
        && (o.get("change").and_then(Value::as_str) == Some("set")) != o.contains_key("valueHash")
    {
        return false;
    }
    if spec.op == "com.recovery-totp"
        && (o.get("enabled") == Some(&Value::Bool(true))) != o.contains_key("secretDigest")
    {
        return false;
    }
    if spec.op == "debug.grant"
        && o.get("endsAt")
            .and_then(Value::as_u64)
            .is_none_or(|e| e > issued_at.saturating_add(SEVEN_DAYS))
    {
        return false;
    }
    canonical_json(p).is_some()
}

const WIRE_KEYS: [&str; 12] = [
    "v",
    "op",
    "accountId",
    "serverId",
    "signer",
    "authVersion",
    "stateHash",
    "payload",
    "nonce",
    "issuedAt",
    "expiresAt",
    "sig",
];

/// §29.3 steps 1-2.
///
/// # Errors
/// [`CommandRefusal::UnsupportedVersion`] or [`CommandRefusal::BadEncoding`].
pub fn parse_command(input: &Value) -> Result<(Command, &'static OpSpec), CommandRefusal> {
    let o: &Map<String, Value> = input.as_object().ok_or(CommandRefusal::BadEncoding)?;
    if o.get("v") != Some(&Value::from(1)) {
        return Err(CommandRefusal::UnsupportedVersion);
    }
    let spec = o
        .get("op")
        .and_then(Value::as_str)
        .and_then(op_spec)
        .ok_or(CommandRefusal::UnsupportedVersion)?;
    if o.keys().any(|k| !WIRE_KEYS.contains(&k.as_str())) {
        return Err(CommandRefusal::BadEncoding);
    }
    let get = |k: &str| o.get(k).unwrap_or(&Value::Null);
    let time = |k: &str| get(k).as_u64().filter(|t| *t <= MAX_SAFE);
    let server_id = get("serverId");
    let ok = lower_hex(get("accountId"), 16)
        && (server_id.as_str() == Some("*") || lower_hex(server_id, 32))
        && lower_hex(get("signer"), 16)
        && get("authVersion")
            .as_u64()
            .is_some_and(|v| (1..=MAX_SAFE).contains(&v))
        && lower_hex(get("stateHash"), 32)
        && lower_hex(get("nonce"), 16);
    let (Some(issued_at), Some(expires_at)) = (time("issuedAt"), time("expiresAt")) else {
        return Err(CommandRefusal::BadEncoding);
    };
    if !ok || !payload_ok(spec, get("payload"), issued_at) {
        return Err(CommandRefusal::BadEncoding);
    }
    let signer = get("signer").as_str().unwrap_or_default().to_owned();
    let (has_sig, sig_ed, sig_mldsa) = match o.get("sig") {
        None => (false, None, None),
        Some(Value::Object(s)) => {
            if s.get("cred").and_then(Value::as_str) != Some(signer.as_str())
                || s.keys()
                    .any(|k| !["cred", "ed", "mldsa"].contains(&k.as_str()))
            {
                return Err(CommandRefusal::BadEncoding);
            }
            let half = |k: &str| s.get(k).and_then(Value::as_str).map(str::to_owned);
            (true, half("ed"), half("mldsa"))
        }
        Some(_) => return Err(CommandRefusal::BadEncoding),
    };
    let text = |k: &str| get(k).as_str().unwrap_or_default().to_owned();
    Ok((
        Command {
            op: spec.op.to_owned(),
            account_id: text("accountId"),
            server_id: text("serverId"),
            signer,
            auth_version: get("authVersion").as_u64().unwrap_or_default(),
            state_hash: text("stateHash"),
            payload: get("payload").clone(),
            nonce: text("nonce"),
            issued_at,
            expires_at,
            sig_ed,
            sig_mldsa,
            has_sig,
        },
        spec,
    ))
}

/// §27.2 steps 1 and 3-5 for one command signature, through P01's [`credential::verify_signature`].
///
/// # Errors
/// `SignatureMissing`, `BadEncoding`, `BadSignature`, `MixedCredential`, `SignerUnknown` or `BadPublicKey`.
pub fn verify_credential_signature(
    ed_pub: &str,
    mldsa_pub: &str,
    purpose: &str,
    payload: &[u8],
    cred: &str,
    sig_ed: Option<&str>,
    sig_mldsa: Option<&str>,
) -> Result<(), CommandRefusal> {
    let mut sig = Map::new();
    sig.insert("cred".to_owned(), Value::from(cred));
    if let Some(e) = sig_ed {
        sig.insert("ed".to_owned(), Value::from(e));
    }
    if let Some(m) = sig_mldsa {
        sig.insert("mldsa".to_owned(), Value::from(m));
    }
    let (Some(ep), Some(mp)) = (unhex(ed_pub), unhex(mldsa_pub)) else {
        return Err(CommandRefusal::BadPublicKey);
    };
    credential::verify_signature(&ep, &mp, purpose, payload, Some(&Value::Object(sig))).map_err(
        |r| match r {
            Refusal::SignatureMissing => CommandRefusal::SignatureMissing,
            Refusal::BadPublicKey => CommandRefusal::BadPublicKey,
            Refusal::BadSignature => CommandRefusal::BadSignature,
            Refusal::MixedCredential => CommandRefusal::MixedCredential,
            Refusal::SignerUnknown => CommandRefusal::SignerUnknown,
            Refusal::UnsupportedVersion(_)
            | Refusal::BadEncoding
            | Refusal::PopBadSignature
            | Refusal::KemConfirmFailed => CommandRefusal::BadEncoding,
        },
    )
}

/// A credential entry of the head (§28.1), the fields the gate reads.
#[derive(Debug, Clone)]
pub struct CredentialEntry {
    pub id: String,
    pub kind: String,
    pub record_hash: String,
    pub permissions: Vec<String>,
    /// §27.1 custody label (signer rules).
    pub custody: String,
    /// Kind `share`: the servers the share covers (§28.1); empty otherwise.
    pub servers: Vec<String>,
    pub expires_at: Option<u64>,
}

/// The parts of a credential record the gate reads (§28.2): the signing pair and `uv`.
#[derive(Debug, Clone)]
pub struct RecordKeys {
    pub ed_pub: String,
    pub mldsa_pub: String,
    pub uv: String,
}

/// The verifier's accepted head.
#[derive(Debug, Clone)]
pub struct Head {
    pub account_id: String,
    pub version: u64,
    pub state_hash: String,
    pub credentials: Vec<CredentialEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    Fresh,
    NeedsFetch,
    Stale,
}

pub struct Context<'a> {
    pub head: &'a Head,
    /// recordHash → the record's signing pair (hex) and `uv`.
    pub records: &'a BTreeMap<String, RecordKeys>,
    /// This box's serverId; `None` for `.com`.
    pub server_id: Option<&'a str>,
    pub now: u64,
    pub freshness: &'a dyn Fn(&Command) -> Freshness,
}

impl core::fmt::Debug for Context<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Context")
            .field("head", &self.head.version)
            .field("server_id", &self.server_id)
            .field("now", &self.now)
            .finish_non_exhaustive()
    }
}

/// A command that passed §29.3 steps 1-9.
#[derive(Debug, Clone)]
pub struct Verified {
    pub command: Command,
    pub spec: &'static OpSpec,
    pub family: String,
    pub sensitive: bool,
}

fn permission_matches(granted: &[String], needed: &str) -> bool {
    if granted.iter().any(|g| g == needed) {
        return true;
    }
    match needed.split_once(':') {
        Some((p, id))
            if id.len() == 64
                && id
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) =>
        {
            granted.iter().any(|g| g == &format!("{p}:*"))
        }
        _ => false,
    }
}

fn required_permissions(spec: &OpSpec, c: &Command) -> Option<Vec<String>> {
    let server = c
        .payload
        .get("server")
        .and_then(Value::as_str)
        .unwrap_or_default();
    Some(match spec.op {
        "server.restore" => vec![format!("restore-to:{}", c.server_id)],
        "members.invite" => vec![
            if c.payload.get("rank").and_then(Value::as_str) == Some("member") {
                "order:members"
            } else {
                "admin"
            }
            .to_owned(),
        ],
        "members.invite-withdraw" => vec!["order:members".to_owned(), "admin".to_owned()],
        "share.update" => vec!["order:lifecycle".to_owned()],
        "com.read-token" => return None,
        "com.lease-deposit" => vec![format!("lease:{server}")],
        "com.unlock-wraps-read" => vec![format!("unlock:{server}")],
        _ => vec![spec.permission.to_owned()],
    })
}

fn permission_ok(
    spec: &OpSpec,
    c: &Command,
    e: &CredentialEntry,
    record: Option<&RecordKeys>,
) -> bool {
    if spec.op == "share.update" && e.kind != "share" {
        return false;
    }
    if e.kind == "share" {
        if !spec.share() {
            return false;
        }
        let covered: BTreeSet<&str> = e.servers.iter().map(String::as_str).collect();
        let server = if spec.target == Target::Server {
            Some(c.server_id.as_str())
        } else {
            c.payload.get("server").and_then(Value::as_str)
        };
        match server {
            None if spec.op != "com.read-token" => return false,
            Some(s) if !covered.contains(s) => return false,
            _ => {}
        }
    }
    if spec.can_cancel_recovery_rule() && !can_cancel_recovery(e, record) {
        return false;
    }
    required_permissions(spec, c)
        .is_none_or(|need| need.iter().any(|n| permission_matches(&e.permissions, n)))
}

/// §29.3 steps 1-9.
///
/// # Errors
/// The first refusal in the §29.3 order.
pub fn verify_command(input: &Value, ctx: &Context<'_>) -> Result<Verified, CommandRefusal> {
    let (c, spec) = parse_command(input)?;
    let head = ctx.head;
    let is_com = ctx.server_id.is_none();
    if c.account_id != head.account_id {
        return Err(if is_com {
            CommandRefusal::BadEncoding
        } else {
            CommandRefusal::WrongServer
        });
    }
    if c.auth_version < head.version {
        return Err(CommandRefusal::SignerStaleState);
    }
    if c.auth_version > head.version {
        return Err(CommandRefusal::AuthStateUnknown);
    }
    if c.state_hash != head.state_hash {
        return Err(CommandRefusal::AuthStateFork);
    }
    let present = |s: &Option<String>| s.as_deref().is_some_and(|x| !x.is_empty());
    if !c.has_sig || !present(&c.sig_ed) || !present(&c.sig_mldsa) {
        return Err(CommandRefusal::SignatureMissing);
    }
    let entry = head
        .credentials
        .iter()
        .find(|e| e.id == c.signer && e.expires_at.is_none_or(|x| ctx.now <= x))
        .ok_or(CommandRefusal::SignerUnknown)?;
    let record = ctx
        .records
        .get(&entry.record_hash)
        .ok_or(CommandRefusal::SignerUnknown)?;
    let canonical = command_canonical(&c).ok_or(CommandRefusal::BadEncoding)?;
    verify_credential_signature(
        &record.ed_pub,
        &record.mldsa_pub,
        TAG_COMMAND_V1,
        canonical.as_bytes(),
        &c.signer,
        c.sig_ed.as_deref(),
        c.sig_mldsa.as_deref(),
    )?;
    if !permission_ok(spec, &c, entry, Some(record)) {
        return Err(CommandRefusal::PermissionDenied);
    }
    if spec.target == Target::Server {
        if ctx.server_id != Some(c.server_id.as_str()) {
            return Err(CommandRefusal::WrongServer);
        }
    } else {
        if c.server_id != "*" {
            return Err(CommandRefusal::BadEncoding);
        }
        if (spec.target == Target::Com) != is_com {
            return Err(CommandRefusal::WrongServer);
        }
    }
    let sensitive = is_sensitive(spec.op, c.payload.as_object().unwrap_or(&Map::new()));
    if sensitive {
        match (ctx.freshness)(&c) {
            Freshness::Fresh => {}
            Freshness::NeedsFetch => return Err(CommandRefusal::AuthStateUnknown),
            Freshness::Stale => return Err(CommandRefusal::AuthStateStale),
        }
    }
    if c.issued_at > ctx.now.saturating_add(SKEW_MS) {
        return Err(CommandRefusal::NotYetValid);
    }
    if c.expires_at <= c.issued_at || c.expires_at.saturating_sub(c.issued_at) > spec.window {
        return Err(CommandRefusal::BadWindow);
    }
    if ctx.now > c.expires_at {
        return Err(CommandRefusal::Expired);
    }
    let family = spec
        .op
        .split_once('.')
        .map(|(f, _)| f.to_owned())
        .unwrap_or_default();
    Ok(Verified {
        command: c,
        spec,
        family,
        sensitive,
    })
}
