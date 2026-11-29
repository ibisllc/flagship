//! The outer QUIC identity: an ephemeral P-256 certificate made at start-up. Its key is never the STK; the STK vouches
//! for it (`flagship/overlay-quic-key/v1` names the SHA-256 of its SubjectPublicKeyInfo), so a peer that pinned the
//! box's STK and dialed the overlay address that STK derives checks this certificate before the inner TLS starts.

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};

#[derive(Debug)]
pub struct OuterIdentity {
    pub cert: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
    /// SHA-256 of the certificate's SubjectPublicKeyInfo, lowercase hex.
    pub spki_sha256: String,
}

/// # Errors
/// The key or certificate couldn't be made.
pub fn generate() -> Result<OuterIdentity, String> {
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    let params = rcgen::CertificateParams::new(vec!["flagship-overlay".to_owned()])
        .map_err(|e| e.to_string())?;
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    let der = cert.der().clone();
    let spki_sha256 = hex(&Sha256::digest(
        spki_of(der.as_ref()).ok_or("the new certificate has no readable key")?,
    ));
    Ok(OuterIdentity {
        cert: der,
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        spki_sha256,
    })
}

#[must_use]
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One DER element at `at`: (tag, header length, content length).
fn element(der: &[u8], at: usize) -> Option<(u8, usize, usize)> {
    let tag = *der.get(at)?;
    let first = *der.get(at.checked_add(1)?)?;
    if first < 0x80 {
        return Some((tag, 2, usize::from(first)));
    }
    let n = usize::from(first & 0x7f);
    if n == 0 || n > 4 {
        return None;
    }
    let mut len = 0usize;
    for i in 0..n {
        len = len
            .checked_mul(256)?
            .checked_add(usize::from(*der.get(at.checked_add(2)?.checked_add(i)?)?))?;
    }
    Some((tag, n.checked_add(2)?, len))
}

/// The SubjectPublicKeyInfo (its whole DER) of an X.509 certificate: the field after subject in tbsCertificate. The same walk runs on the phones; the SHA-256 of these bytes is what a binding names.
#[must_use]
pub fn spki_of(cert: &[u8]) -> Option<&[u8]> {
    let (t, h, _) = element(cert, 0)?;
    if t != 0x30 {
        return None;
    }
    let tbs = h;
    let (t, h, _) = element(cert, tbs)?;
    if t != 0x30 {
        return None;
    }
    let mut at = tbs.checked_add(h)?;
    let (t, h, l) = element(cert, at)?;
    if t == 0xa0 {
        at = at.checked_add(h)?.checked_add(l)?;
    }
    // serialNumber, signature, issuer, validity, subject
    for _ in 0..5 {
        let (_, h, l) = element(cert, at)?;
        at = at.checked_add(h)?.checked_add(l)?;
    }
    let (t, h, l) = element(cert, at)?;
    if t != 0x30 {
        return None;
    }
    cert.get(at..at.checked_add(h)?.checked_add(l)?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn the_spki_hash_is_the_keys() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["x".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        assert_eq!(
            spki_of(cert.der().as_ref()).unwrap(),
            rcgen::PublicKeyData::subject_public_key_info(&key).as_slice()
        );
        let id = generate().unwrap();
        assert_eq!(id.spki_sha256.len(), 64);
        assert!(spki_of(b"\x30\x03\x02\x01\x00").is_none());
        assert!(spki_of(b"").is_none());
    }
}
