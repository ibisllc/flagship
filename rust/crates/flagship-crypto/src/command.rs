//! `flagship/command/v1` verification, the Rust twin of `packages/protocol/src/command.ts`
//! (docs/architecture-v2/pq-suites.md §29 R2). It checks a command in the §29.3 order (steps 1-9) against the
//! verifier's effective head, step 8 for column F only; step 10, operation-level execute-once, belongs to the stateful
//! holder ([`op_binding`] and [`op_id_expired`] are its pure parts). Clean cutover (§26.1): one version, no legacy
//! forms. Shared vectors: `packages/protocol/test-vectors/command-v1/vectors.json`.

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
    Equivocation,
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
            Self::Equivocation => "equivocation",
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

/// §29.5 column F: `F` needs a fresh head receipt for the verifier's effective head (§26.7.3); `-` (routine) runs on
/// the last effective head; `com` is verified at `.com` against its own current head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fresh {
    F,
    Routine,
    Com,
}

impl Fresh {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::F => "F",
            Self::Routine => "-",
            Self::Com => "com",
        }
    }
}

/// One row of the §29.5 op table.
#[derive(Debug, Clone, Copy)]
pub struct OpSpec {
    pub op: &'static str,
    pub target: Target,
    /// The permission column (documentation; the checks are in [`required_permissions`]).
    pub permission: &'static str,
    pub window: u64,
    /// Column F.
    pub fresh: Fresh,
    /// §28.4 R2: every `F` op, and the `com` ops judged as sensitive on `.com`'s head.
    pub sensitive: bool,
    /// A payload-conditional row: with `payload[field]` one of the values the op is routine and not sensitive.
    pub routine_when: Option<(&'static str, &'static [&'static str])>,
    fields: &'static [(&'static str, Field, bool)],
}

/// Ops a share credential never sends (§28.4 "co-manage, never destroy").
const SHARE_DENIED: [&str; 8] = [
    "server.decommission",
    "server.migrate",
    "server.self-delete",
    "server.order",
    "server.rescue",
    "server.offline-control",
    "server.restore",
    "com.migration-control",
];

impl OpSpec {
    /// R2: every op carries `opId` (§29.4).
    #[must_use]
    pub const fn has_op_id(&self) -> bool {
        true
    }

    fn routine(&self, payload: &Map<String, Value>) -> bool {
        self.routine_when.is_some_and(|(field, values)| {
            payload
                .get(field)
                .and_then(Value::as_str)
                .is_some_and(|v| values.contains(&v))
        })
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
            || self.op == "com.unlock-wraps-read"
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

/// The families whose operations each verifier keeps (§29.4): the box's (targets `server`, `account`) and `.com`'s.
pub const BOX_FAMILIES: &[&str] = &["app", "debug", "keys", "members", "server", "share"];
pub const COM_FAMILIES: &[&str] = &["com", "members", "wallet"];
/// §29.4 R2: an admin's signed acknowledgement of one `unknown` operation, never a re-run.
const BOX_OP_ACK: &[(&str, Field, bool)] = &[
    ("family", Field::Enum(BOX_FAMILIES), false),
    ("ackOpId", Id16, false),
    ("ackBinding", H32, false),
];
const COM_OP_ACK: &[(&str, Field, bool)] = &[
    ("family", Field::Enum(COM_FAMILIES), false),
    ("ackOpId", Id16, false),
    ("ackBinding", H32, false),
];

const HOST_LISTS: &[(&str, Field, bool)] = &[
    ("ref", Ref, false),
    ("allow", Hosts, false),
    ("deny", Hosts, false),
];

/// §29.5 R2, the normative op table. Every op also carries `opId` (§29.4), checked by [`parse_command`].
pub const OPS: &[OpSpec] = &[
    OpSpec {
        op: "server.update",
        target: Target::Server,
        permission: "order:lifecycle",
        window: WINDOW_D,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: UPDATE,
    },
    OpSpec {
        op: "server.decommission",
        target: Target::Server,
        permission: "order:lifecycle",
        window: WINDOW_D,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[
            ("mode", Field::Enum(&["wipe-now", "after-migrate"]), false),
            ("successor", Sid, true),
        ],
    },
    OpSpec {
        op: "server.migrate",
        target: Target::Server,
        permission: "order:lifecycle",
        window: WINDOW_D,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[("target", Sid, false)],
    },
    OpSpec {
        op: "server.self-delete",
        target: Target::Account,
        permission: "order:lifecycle",
        window: WINDOW_D,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[("reason", Field::Enum(&["account-delete"]), false)],
    },
    OpSpec {
        op: "server.order",
        target: Target::Account,
        permission: "order:lifecycle",
        window: WINDOW_D,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[("order", Sids, false)],
    },
    OpSpec {
        op: "server.power",
        target: Target::Server,
        permission: "order:lifecycle",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[(
            "action",
            Field::Enum(&["restart", "power-off", "shut-down"]),
            false,
        )],
    },
    OpSpec {
        op: "server.backup-policy",
        target: Target::Server,
        permission: "order:lifecycle",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[
            (
                "policy",
                Field::Enum(&["phone", "peer", "cluster", "none"]),
                false,
            ),
            ("limitBytes", Uint, false),
            ("vault", Bool, false),
        ],
    },
    OpSpec {
        op: "server.backup-now",
        target: Target::Server,
        permission: "order:lifecycle",
        window: WINDOW_R,
        fresh: Fresh::Routine,
        sensitive: false,
        routine_when: None,
        fields: &[],
    },
    OpSpec {
        op: "server.restore",
        target: Target::Server,
        permission: "restore-to:<this sid>",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[
            ("archiveId", Id16, false),
            ("archiveDigest", H32, false),
            ("bytes", Uint, false),
            ("keyEnvelopeDigest", H32, false),
            (
                "into",
                Field::Enum(&["new-server", "running-server"]),
                false,
            ),
        ],
    },
    // §29.5 R2 (P29c, owner 2026-12-05): rescue runs on the box's last confirmed head with no fresh receipt, from an
    // admin device; `helloDigest` binds it to one box hello.
    OpSpec {
        op: "server.rescue",
        target: Target::Server,
        permission: "admin",
        window: WINDOW_R,
        fresh: Fresh::Routine,
        sensitive: true,
        routine_when: None,
        fields: &[("helloDigest", H32, false)],
    },
    OpSpec {
        op: "server.offline-control",
        target: Target::Server,
        permission: "admin",
        window: WINDOW_R,
        fresh: Fresh::Routine,
        sensitive: true,
        routine_when: None,
        fields: &[
            ("helloDigest", H32, false),
            (
                "action",
                Field::Enum(&[
                    "app-start",
                    "app-stop",
                    "app-restart",
                    "server-restart",
                    "server-shutdown",
                ]),
                false,
            ),
            ("target", Str(253), false),
        ],
    },
    OpSpec {
        op: "server.disk-backup-verified",
        target: Target::Server,
        permission: "admin or restore-unlock",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[("keyslotGen", Uint, false), ("manifestDigest", H32, false)],
    },
    OpSpec {
        op: "server.umk-migrate",
        target: Target::Server,
        permission: "admin",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[
            ("migrationId", Id16, false),
            ("toEpoch", Uint, false),
            ("compromise", Bool, false),
            ("keyDigest", H32, false),
        ],
    },
    OpSpec {
        op: "server.reencrypt",
        target: Target::Server,
        permission: "admin",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[
            ("migrationId", Id16, false),
            ("action", Field::Enum(&["start", "decline"]), false),
        ],
    },
    OpSpec {
        op: "debug.grant",
        target: Target::Server,
        permission: "order:debug",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[("sshPublicKey", Str(1024), false), ("endsAt", Uint, false)],
    },
    OpSpec {
        op: "debug.revoke",
        target: Target::Server,
        permission: "order:debug",
        window: WINDOW_R,
        fresh: Fresh::Routine,
        sensitive: false,
        routine_when: None,
        fields: &[("grantId", Id16, false)],
    },
    OpSpec {
        op: "app.install",
        target: Target::Server,
        permission: "order:apps",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[("ref", Ref, false), ("manifestDigest", H32, false)],
    },
    OpSpec {
        op: "app.uninstall",
        target: Target::Server,
        permission: "order:apps",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[("ref", Ref, false)],
    },
    OpSpec {
        op: "app.env",
        target: Target::Server,
        permission: "order:apps",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[
            ("ref", Ref, false),
            ("name", EnvName, false),
            ("change", Field::Enum(&["set", "unset"]), false),
            ("valueHash", H32, true),
        ],
    },
    OpSpec {
        op: "app.copy",
        target: Target::Server,
        permission: "order:apps",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[("ref", Ref, false), ("source", Sid, false)],
    },
    OpSpec {
        op: "app.egress",
        target: Target::Server,
        permission: "order:apps",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: HOST_LISTS,
    },
    OpSpec {
        op: "app.access-list",
        target: Target::Server,
        permission: "order:apps",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[
            ("ref", Ref, false),
            ("allow", Hosts, false),
            ("deny", Hosts, false),
            ("listDigest", H32, true),
        ],
    },
    OpSpec {
        op: "app.api-key-create",
        target: Target::Server,
        permission: "order:apps",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[
            ("ref", Ref, false),
            ("keyId", Id16, false),
            ("scope", Field::Enum(&["read", "write"]), false),
            ("label", Str(256), true),
            ("expiresAt", Uint, true),
        ],
    },
    OpSpec {
        op: "app.api-key-revoke",
        target: Target::Server,
        permission: "order:apps",
        window: WINDOW_R,
        fresh: Fresh::Routine,
        sensitive: false,
        routine_when: None,
        fields: &[("ref", Ref, false), ("keyId", Id16, false)],
    },
    OpSpec {
        op: "app.db-write",
        target: Target::Server,
        permission: "order:apps",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[
            ("ref", Ref, false),
            ("statementDigest", H32, false),
            ("store", Str(64), false),
        ],
    },
    OpSpec {
        op: "app.chat-approval",
        target: Target::Server,
        permission: "order:apps",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: Some(("decision", &["deny", "revoke"])),
        fields: &[
            ("ref", Ref, false),
            ("sender", H32, false),
            (
                "decision",
                Field::Enum(&["allow", "always", "deny", "revoke"]),
                false,
            ),
        ],
    },
    OpSpec {
        op: "app.gpu-approval",
        target: Target::Server,
        permission: "order:apps",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: Some(("decision", &["withdraw"])),
        fields: &[
            ("ref", Ref, false),
            ("device", Str(64), false),
            ("decision", Field::Enum(&["allow", "withdraw"]), false),
        ],
    },
    OpSpec {
        op: "members.invite",
        target: Target::Com,
        permission: "order:members (rank member) / admin (higher)",
        window: WINDOW_R,
        fresh: Fresh::Com,
        sensitive: true,
        routine_when: Some(("rank", &["member"])),
        fields: &[
            ("ref", Ref, false),
            ("server", Sid, false),
            ("inviteId", Id16, false),
            ("rank", Field::Enum(RANKS), false),
            ("bundleDigest", H32, false),
        ],
    },
    OpSpec {
        op: "members.invite-withdraw",
        target: Target::Com,
        permission: "order:members (own invites) / admin",
        window: WINDOW_R,
        fresh: Fresh::Com,
        sensitive: false,
        routine_when: None,
        fields: &[("ref", Ref, false), ("inviteId", Id16, false)],
    },
    OpSpec {
        op: "members.rank",
        target: Target::Server,
        permission: "admin",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[
            ("ref", Ref, false),
            ("target", Str(200), false),
            ("rank", Field::Enum(RANKS_R), false),
        ],
    },
    OpSpec {
        op: "members.access-mode",
        target: Target::Server,
        permission: "admin",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[
            ("ref", Ref, false),
            ("mode", Field::Enum(&["open", "members"]), false),
        ],
    },
    OpSpec {
        op: "members.remove",
        target: Target::Server,
        permission: "admin",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[("ref", Ref, false), ("target", H32, false)],
    },
    OpSpec {
        op: "keys.swk-deliver",
        target: Target::Server,
        permission: "admin",
        window: WINDOW_D,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[("sealedDigest", H32, false), ("epoch", Uint, false)],
    },
    OpSpec {
        op: "keys.cgk-deliver",
        target: Target::Account,
        permission: "admin",
        window: WINDOW_D,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: &[("sealedDigest", H32, false), ("epoch", Uint, false)],
    },
    OpSpec {
        op: "share.update",
        target: Target::Server,
        permission: "order:lifecycle (share credential)",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: UPDATE,
    },
    OpSpec {
        op: "server.op-ack",
        target: Target::Server,
        permission: "admin",
        window: WINDOW_R,
        fresh: Fresh::F,
        sensitive: true,
        routine_when: None,
        fields: BOX_OP_ACK,
    },
    // §26.7.2 R2: clears one held equivocation proof; sensitive, but column `-` (a held proof refuses every `F` op).
    OpSpec {
        op: "server.equivocation-ack",
        target: Target::Server,
        permission: "admin",
        window: WINDOW_R,
        fresh: Fresh::Routine,
        sensitive: true,
        routine_when: None,
        fields: &[
            ("proofId", H32, false),
            ("headVersion", Uint, false),
            ("headHash", H32, false),
        ],
    },
    // P29c: the two admin controls of a migration session at `.com`.
    OpSpec {
        op: "com.migration-control",
        target: Target::Com,
        permission: "order:lifecycle",
        window: WINDOW_R,
        fresh: Fresh::Com,
        sensitive: true,
        routine_when: None,
        fields: &[
            ("server", Sid, false),
            ("action", Field::Enum(&["confirm-ready", "abort"]), false),
        ],
    },
    OpSpec {
        op: "com.read-token",
        target: Target::Com,
        permission: "any unexpired credential",
        window: WINDOW_R,
        fresh: Fresh::Com,
        sensitive: false,
        routine_when: None,
        fields: &[("scope", Field::Enum(&["account"]), false)],
    },
    OpSpec {
        op: "com.server-create",
        target: Target::Com,
        permission: "admin",
        window: WINDOW_R,
        fresh: Fresh::Com,
        sensitive: true,
        routine_when: None,
        fields: &[("name", DnsLabel, false), ("authCodeDigest", H32, false)],
    },
    OpSpec {
        op: "com.rck-register",
        target: Target::Com,
        permission: "admin",
        window: WINDOW_R,
        fresh: Fresh::Com,
        sensitive: true,
        routine_when: None,
        fields: &[("server", Sid, false), ("rckPub", Hex32b, false)],
    },
    OpSpec {
        op: "com.lock-clear",
        target: Target::Com,
        permission: "admin",
        window: WINDOW_R,
        fresh: Fresh::Com,
        sensitive: true,
        routine_when: None,
        fields: &[("reason", Str(64), false)],
    },
    OpSpec {
        op: "com.voici-name",
        target: Target::Com,
        permission: "order:apps",
        window: WINDOW_R,
        fresh: Fresh::Com,
        sensitive: false,
        routine_when: None,
        fields: &[
            ("name", Str(63), false),
            (
                "change",
                Field::Enum(&["claim", "release", "dibs-start", "dibs-verify"]),
                false,
            ),
            ("claimNonce", H32, true),
            ("ref", Ref, false),
        ],
    },
    OpSpec {
        op: "com.recovery-totp",
        target: Target::Com,
        permission: "admin",
        window: WINDOW_R,
        fresh: Fresh::Com,
        sensitive: true,
        routine_when: None,
        fields: &[("enabled", Bool, false), ("secretDigest", H32, true)],
    },
    OpSpec {
        op: "com.assurance-connector",
        target: Target::Com,
        permission: "admin",
        window: WINDOW_R,
        fresh: Fresh::Com,
        sensitive: true,
        routine_when: None,
        fields: &[("scope", Object, false)],
    },
    OpSpec {
        op: "com.lease-deposit",
        target: Target::Com,
        permission: "lease:<server>",
        window: WINDOW_R,
        fresh: Fresh::Com,
        sensitive: false,
        routine_when: None,
        fields: &[
            ("server", Sid, false),
            ("leaseId", Id16, false),
            ("sealedDigest", H32, false),
            ("expiresAt", Uint, false),
            ("maxUses", Uint, false),
        ],
    },
    OpSpec {
        op: "com.unlock-wraps-read",
        target: Target::Com,
        permission: "unlock:<server> or lease:<server>",
        window: WINDOW_R,
        fresh: Fresh::Com,
        sensitive: false,
        routine_when: None,
        fields: &[("server", Sid, false)],
    },
    OpSpec {
        op: "com.account-rename",
        target: Target::Com,
        permission: "order:lifecycle",
        window: WINDOW_R,
        fresh: Fresh::Com,
        sensitive: true,
        routine_when: None,
        fields: &[("from", Str(63), false), ("to", Str(63), false)],
    },
    OpSpec {
        op: "wallet.reissue",
        target: Target::Com,
        permission: "wallet",
        window: WINDOW_R,
        fresh: Fresh::Com,
        sensitive: false,
        routine_when: None,
        fields: &[
            ("nullifierSetDigest", H32, false),
            ("blindedDigest", H32, false),
        ],
    },
    OpSpec {
        op: "com.profile-write",
        target: Target::Com,
        permission: "order:lifecycle",
        window: WINDOW_R,
        fresh: Fresh::Com,
        sensitive: true,
        routine_when: None,
        fields: &[
            ("revision", Uint, false),
            ("keyVersion", Uint, false),
            ("profileDigest", H32, false),
        ],
    },
    OpSpec {
        op: "com.device-label",
        target: Target::Com,
        permission: "use:directory",
        window: WINDOW_R,
        fresh: Fresh::Com,
        sensitive: false,
        routine_when: None,
        fields: &[("labelDigest", H32, false)],
    },
    OpSpec {
        op: "com.push-token",
        target: Target::Com,
        permission: "any unexpired credential",
        window: WINDOW_R,
        fresh: Fresh::Com,
        sensitive: false,
        routine_when: None,
        fields: &[
            ("change", Field::Enum(&["register", "revoke"]), false),
            (
                "platform",
                Field::Enum(&["apns", "fcm", "webpush", "unifiedpush"]),
                false,
            ),
            ("tokenDigest", H32, false),
            ("pushKey", Hex32b, true),
        ],
    },
    OpSpec {
        op: "com.op-ack",
        target: Target::Com,
        permission: "admin",
        window: WINDOW_R,
        fresh: Fresh::Com,
        sensitive: true,
        routine_when: None,
        fields: COM_OP_ACK,
    },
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

/// §28.4 R2 "Sensitive operation": column F (payload rows applied), or a `com` op judged as sensitive on `.com`'s
/// head (`members.invite` above Member, `com.account-rename`, …); an unknown op is not.
#[must_use]
pub fn is_sensitive(op: &str, payload: &Map<String, Value>) -> bool {
    op_spec(op).is_some_and(|s| s.sensitive && !s.routine(payload))
}

/// Column F for this op and payload (the payload-conditional rows applied); an unknown op is routine.
#[must_use]
pub fn fresh_class(op: &str, payload: &Map<String, Value>) -> Fresh {
    match op_spec(op) {
        Some(s) if s.fresh == Fresh::F && s.routine(payload) => Fresh::Routine,
        Some(s) => s.fresh,
        None => Fresh::Routine,
    }
}

/// The intent time an `opId` carries (its first 8 bytes, §26.2); `None` when it is not 32 lowercase hex.
#[must_use]
pub fn op_id_intent_at(op_id: &str) -> Option<u64> {
    let b = unhex(op_id).filter(|b| b.len() == 16)?;
    let mut t = [0u8; 8];
    t.copy_from_slice(b.get(..8)?);
    Some(u64::from_be_bytes(t))
}

/// §29.4 rule 1: an `opId` intended more than the op's window ago, or more than SKEW ahead, is `op-expired`.
#[must_use]
pub fn op_id_expired(op_id: &str, spec: &OpSpec, now: u64) -> bool {
    op_id_intent_at(op_id)
        .is_none_or(|t| t < now.saturating_sub(spec.window) || t > now.saturating_add(SKEW_MS))
}

/// `opBinding = SHA-256(lp8("flagship/op-binding/v1") ‖ accountId(16) ‖ utf8(serverId or "*") ‖ utf8(op) ‖
/// payloadHash(32))` (§29.4).
#[must_use]
pub fn op_binding(c: &Command) -> Option<String> {
    const TAG: &str = "flagship/op-binding/v1";
    let mut h = Sha256::new();
    h.update([u8::try_from(TAG.len()).ok()?]);
    h.update(TAG.as_bytes());
    h.update(unhex(&c.account_id).filter(|b| b.len() == 16)?);
    h.update(c.server_id.as_bytes());
    h.update(c.op.as_bytes());
    h.update(unhex(&payload_hash(&c.payload)?)?);
    Some(hex(&h.finalize()))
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
    if !o.get("opId").is_some_and(|v| lower_hex(v, 16)) {
        return false;
    }
    for (k, f, optional) in spec.fields {
        match o.get(*k) {
            None if !optional => return false,
            Some(v) if !field_ok(*f, v) => return false,
            _ => {}
        }
    }
    if o.keys()
        .any(|k| k != "opId" && !spec.fields.iter().any(|(n, _, _)| n == k))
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
    if spec.op == "com.lease-deposit"
        && o.get("maxUses")
            .and_then(Value::as_u64)
            .is_none_or(|m| !(1..=16).contains(&m))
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
        && lower_hex(get("signer"), 32)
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
    /// §27.1 custody label (disclosure only, R2: no rule reads it).
    pub custody: String,
    /// Kind `share`: the servers the share covers (§28.1); empty otherwise.
    pub servers: Vec<String>,
    pub expires_at: Option<u64>,
}

/// The parts of a credential record the gate reads (§28.2): the signing pair.
#[derive(Debug, Clone)]
pub struct RecordKeys {
    pub ed_pub: String,
    pub mldsa_pub: String,
}

/// The verifier's accepted head.
#[derive(Debug, Clone)]
pub struct Head {
    pub account_id: String,
    pub version: u64,
    pub state_hash: String,
    pub credentials: Vec<CredentialEntry>,
    /// The account's servers (§28.1); a server an op's payload names must be one of them (§29.3 step 6 R2).
    pub servers: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    Fresh,
    NeedsFetch,
    Stale,
    /// The holder holds an equivocation proof (§26.7.2).
    Equivocation,
}

pub struct Context<'a> {
    pub head: &'a Head,
    /// recordHash → the record's signing pair (hex).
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
    pub fresh: Fresh,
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
        "com.read-token" | "com.push-token" => return None,
        "com.lease-deposit" => vec![format!("lease:{server}")],
        "com.unlock-wraps-read" => vec![format!("unlock:{server}"), format!("lease:{server}")],
        "server.disk-backup-verified" => vec!["admin".to_owned(), "restore-unlock".to_owned()],
        _ => vec![spec.permission.to_owned()],
    })
}

/// The servers an op's payload names besides its target (§29.3 step 6 R2). `com.rck-register` is not listed: it names
/// the server being registered, which joins the state only afterwards.
#[must_use]
pub fn payload_servers(op: &str, payload: &Value) -> Vec<String> {
    let one = |k: &str| {
        payload
            .get(k)
            .and_then(Value::as_str)
            .map(|x| vec![x.to_owned()])
            .unwrap_or_default()
    };
    match op {
        "app.copy" => one("source"),
        "server.decommission" => one("successor"),
        "server.migrate" => one("target"),
        "com.migration-control" => one("server"),
        "server.order" => payload
            .get("order")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        "members.invite" | "com.lease-deposit" | "com.unlock-wraps-read" => one("server"),
        _ => Vec::new(),
    }
}

fn permission_ok(spec: &OpSpec, c: &Command, e: &CredentialEntry, head: &Head) -> bool {
    if !payload_servers(spec.op, &c.payload)
        .iter()
        .all(|s| head.servers.contains(s))
    {
        return false;
    }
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
        // §29.3 step 6 R2: a copy also needs the share's coverage of the source server.
        if spec.op == "app.copy"
            && !c
                .payload
                .get("source")
                .and_then(Value::as_str)
                .is_some_and(|s| covered.contains(s))
        {
            return false;
        }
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
    if !permission_ok(spec, &c, entry, head) {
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
    let empty = Map::new();
    let payload = c.payload.as_object().unwrap_or(&empty);
    let sensitive = is_sensitive(spec.op, payload);
    let fresh = fresh_class(spec.op, payload);
    if fresh == Fresh::F {
        match (ctx.freshness)(&c) {
            Freshness::Fresh => {}
            Freshness::NeedsFetch => return Err(CommandRefusal::AuthStateUnknown),
            Freshness::Equivocation => return Err(CommandRefusal::Equivocation),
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
        fresh,
    })
}
