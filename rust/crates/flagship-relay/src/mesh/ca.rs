//! The CA keys a mesh relay trusts now (TS `relayMeshCaKeys(chain, now)`): the minimum of `@ibisllc/maintainers` the
//! relay needs, ported. The ca-track mandates are verified FORWARD from the baked pin (`verifyMandateChainFromPin`), the
//! authority at `now` is the newest valid mandate whose window holds `now` (`currentAuthority`), and the operational CA
//! keys are those of every `CaEndorsement` lease signed by that holder and live at `now` ± 5 min (`authorizedCaKeys`).
//! An empty answer fails every CA-signed artifact closed (blessings, the directory), never a fall-back.
//!
//! Shared vectors: `packages/protocol/test-vectors/maintainer-ca/vectors.json` (`npx tsx tools/maintainer-ca-vectors.ts`,
//! produced by the TypeScript library over the committed `.maintainers/` snapshot and tampered copies).
//!
//! Differences from the TypeScript, none reachable from a ceremony-written file: timestamps must be the
//! `Date.prototype.toISOString()` form (`YYYY-MM-DDTHH:MM:SS[.sss]Z`), and hex must be lowercase.

use std::path::Path;

pub use flagship_crypto::maintainer_ca::{
    CA_LEASE_SKEW_MS, MAINTAINER_PINNED_MANDATE_HASH, authorized_ca_keys, ca_endorsement_canonical,
    current_authority, mandate_canonical, mandate_pin_hash, parse_iso_ms,
    verify_mandate_chain_from_pin,
};
use serde_json::Value;

/// Where a relay gets the CA keys authorized at `now`, lowercase hex.
pub trait CaKeySource: Send + Sync + 'static {
    fn keys(&self, now: u64) -> Vec<String>;
}

/// A fixed set (tests, and a harness that mints its own CA).
#[derive(Debug, Clone)]
pub struct StaticCaKeys(pub Vec<String>);

impl CaKeySource for StaticCaKeys {
    fn keys(&self, _now: u64) -> Vec<String> {
        self.0.clone()
    }
}

/// A `.maintainers/` snapshot: `tracks/ca/mandates/*.json` (filename order) and `ca-endorsements/*.json` (every file
/// but `bundle.json`), verified forward from `pin`.
#[derive(Debug, Clone)]
pub struct MaintainersCa {
    chain: Vec<Value>,
    endorsements: Vec<Value>,
}

impl MaintainersCa {
    #[must_use]
    pub fn new(pin: &str, mandates: &[Value], endorsements: Vec<Value>) -> Self {
        Self {
            chain: verify_mandate_chain_from_pin(pin, mandates),
            endorsements,
        }
    }

    /// # Errors
    /// The folder cannot be read.
    pub fn load(dir: &Path, pin: &str) -> Result<Self, String> {
        let read = |sub: &Path, skip_bundle: bool| -> Result<Vec<Value>, String> {
            let mut names: Vec<std::path::PathBuf> = std::fs::read_dir(sub)
                .map_err(|e| format!("{}: {e}", sub.display()))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|x| x == "json"))
                .filter(|p| !(skip_bundle && p.file_name().is_some_and(|f| f == "bundle.json")))
                .collect();
            names.sort();
            Ok(names
                .iter()
                .filter_map(|p| std::fs::read_to_string(p).ok())
                .filter_map(|t| serde_json::from_str(&t).ok())
                .collect())
        };
        let mandates = read(&dir.join("tracks/ca/mandates"), false)?;
        let endorsements = read(&dir.join("ca-endorsements"), true)?;
        Ok(Self::new(pin, &mandates, endorsements))
    }

    #[must_use]
    pub fn chain_len(&self) -> usize {
        self.chain.len()
    }
}

impl CaKeySource for MaintainersCa {
    fn keys(&self, now: u64) -> Vec<String> {
        authorized_ca_keys(
            &self.endorsements,
            &self.chain,
            i64::try_from(now).unwrap_or(i64::MAX),
        )
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;

    const VECTORS: &str =
        include_str!("../../../../../packages/protocol/test-vectors/maintainer-ca/vectors.json");

    #[test]
    fn iso_dates_parse_like_date_parse() {
        assert_eq!(parse_iso_ms("1970-01-01T00:00:00.000Z"), Some(0));
        assert_eq!(
            parse_iso_ms("2026-10-19T01:36:06.489Z"),
            Some(1_792_373_766_489)
        );
        assert_eq!(parse_iso_ms("2000-02-29T12:00:00Z"), Some(951_825_600_000));
        for bad in [
            "",
            "2026-10-19",
            "2026-13-01T00:00:00Z",
            "2026-10-19T01:36:06.48Z",
            "x026-10-19T01:36:06Z",
        ] {
            assert_eq!(parse_iso_ms(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_typescript_library_and_this_port_agree() {
        let v: Value = serde_json::from_str(VECTORS).unwrap();
        for c in v["pinHashes"].as_array().unwrap() {
            assert_eq!(
                mandate_pin_hash(&c["mandate"]),
                c["pinHash"].as_str().map(str::to_owned),
                "{}",
                c["name"]
            );
        }
        for c in v["cases"].as_array().unwrap() {
            let mandates = c["mandates"].as_array().unwrap().clone();
            let endorsements = c["endorsements"].as_array().unwrap().clone();
            let ca = MaintainersCa::new(c["pin"].as_str().unwrap(), &mandates, endorsements);
            assert_eq!(
                ca.chain_len() as u64,
                c["chainLength"].as_u64().unwrap(),
                "{}",
                c["name"]
            );
            for at in c["at"].as_array().unwrap() {
                let want: Vec<String> = at["keys"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|k| k.as_str().unwrap().to_owned())
                    .collect();
                assert_eq!(
                    ca.keys(at["now"].as_u64().unwrap()),
                    want,
                    "{} at {}",
                    c["name"],
                    at["now"]
                );
            }
        }
    }

    #[test]
    fn the_committed_snapshot_authorizes_the_live_ca_key() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../.maintainers");
        let ca = MaintainersCa::load(&dir, MAINTAINER_PINNED_MANDATE_HASH).unwrap();
        assert!(ca.chain_len() >= 1);
        let keys = ca.keys(1_793_491_200_000);
        assert_eq!(
            keys,
            vec!["230ad9ed20e56d79e836690e351cb5538fb4aca9e509d9adc9755da81cd235cc".to_owned()]
        );
        assert!(
            MaintainersCa::load(&dir, &"00".repeat(32))
                .unwrap()
                .keys(1_793_491_200_000)
                .is_empty()
        );
    }
}
