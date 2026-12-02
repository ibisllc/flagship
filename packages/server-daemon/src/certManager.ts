import { X509Certificate } from "node:crypto";
import { createSecureContext, type SecureContext } from "node:tls";
import type { AlpnChallengeServer } from "./acme/letsEncryptIssuer.js";

/**
 * Holds the live TLS cert + private key used by the daemon's local TLS
 * server, plus a temporary slot for TLS-ALPN-01 challenge certs that
 * Let's Encrypt's validator hits during issuance.
 *
 * The cert store on disk is `EncryptedCertStore` (see acme.ts); this class
 * is the in-memory presentation surface. We keep them separate so the
 * disk format and the SNI/ALPN serving plane evolve independently.
 *
 * SNICallback fires before ALPN selection, so during the (~5-second)
 * challenge window we cannot tell yet whether the connecting client is
 * the LE validator or a real browser. We resolve this in the same way
 * hello-daemon did: while a challenge cert is queued for an SNI, present
 * it. Real browser traffic during the challenge window also gets the
 * challenge cert and is rejected — fine, because we don't advertise the
 * server publicly until the cert is installed for the first time, and
 * subsequent renewals overlap by ~30 days so a brief mismatch on the
 * tail end is tolerable.
 */
export interface CertMaterial {
  certPem: string;
  privateKeyPem: string;
}

export class CertManager implements AlpnChallengeServer {
  private real: CertMaterial | null = null;
  private realX509: X509Certificate | null = null;
  private alpn = new Map<string, CertMaterial>();
  private notAfterMs = 0;
  /**
   * Per-SNI certs for custom (external) domains (#79B / C4.1c). Kept
   * separate from `real` (the box's flagship.services wildcard): a
   * custom FQDN is not covered by that wildcard, so it needs its own
   * cert keyed by exact SNI. Populated either by the lead pod's ACME
   * run or by a sibling-sync replicated bundle — never peerBackup.
   */
  private customReal = new Map<string, { cert: CertMaterial; notAfterMs: number }>();
  /** The box's control certificate (exactly its own name, plan H9); `real` is then its app certificate. */
  private control: { name: string; cert: CertMaterial; notAfterMs: number } | null = null;

  /** Install (or replace) the live cert. */
  install(cert: CertMaterial, notAfterMs: number): void {
    this.real = cert;
    this.notAfterMs = notAfterMs;
    try {
      this.realX509 = new X509Certificate(cert.certPem);
    } catch {
      this.realX509 = null;
    }
  }

  /** Stop serving the app certificate (the CA revoked it): its names get no certificate until a new one is in. */
  dropReal(): void {
    this.real = null;
    this.realX509 = null;
    this.notAfterMs = 0;
  }

  /** Stop serving the control certificate (the CA revoked it). */
  dropControl(): void {
    this.control = null;
  }

  /** Install (or replace) the certificate served for exactly `name`, the box's control name. */
  installControl(name: string, cert: CertMaterial, notAfterMs: number): void {
    this.control = { name: name.toLowerCase(), cert, notAfterMs };
  }

  /** Install (or replace) the live cert for a specific custom FQDN. */
  installCustom(fqdn: string, cert: CertMaterial, notAfterMs: number): void {
    this.customReal.set(fqdn.toLowerCase(), { cert, notAfterMs });
  }

  /** True if there is no custom cert for `fqdn` or it has < windowMs left. */
  customNeedsRenewal(
    fqdn: string,
    windowMs = 60 * 24 * 60 * 60 * 1000,
    now = Date.now(),
  ): boolean {
    const e = this.customReal.get(fqdn.toLowerCase());
    if (!e) return true;
    return e.notAfterMs - now < windowMs;
  }

  /** The installed custom cert for `fqdn` (to hand it to the app's other servers), or null. */
  customCert(fqdn: string): { cert: CertMaterial; notAfterMs: number } | null {
    return this.customReal.get(fqdn.toLowerCase()) ?? null;
  }

  /** notAfter (ms epoch) of the installed custom cert, or 0 if none. */
  customNotAfter(fqdn: string): number {
    return this.customReal.get(fqdn.toLowerCase())?.notAfterMs ?? 0;
  }

  /** Implements AlpnChallengeServer. Returns a disposer to remove the slot. */
  present(sni: string, cert: CertMaterial): () => void {
    const key = sni.toLowerCase();
    this.alpn.set(key, cert);
    return () => {
      this.alpn.delete(key);
    };
  }

  /** Returns null if no cert is loaded for this SNI, or none covers it. */
  contextFor(sni: string): SecureContext | null {
    const key = sni.toLowerCase();
    // ALPN challenge cert wins during the (~5s) TLS-ALPN-01 window —
    // even for a custom FQDN, the LE validator must see the challenge
    // cert, not the real one.
    const slot = this.alpn.get(key);
    if (slot) {
      return createSecureContext({ cert: slot.certPem, key: slot.privateKeyPem });
    }
    if (this.control && this.control.name === key) {
      return createSecureContext({ cert: this.control.cert.certPem, key: this.control.cert.privateKeyPem });
    }
    // A custom FQDN is served by its own cert (not the wildcard).
    const custom = this.customReal.get(key);
    if (custom) {
      return createSecureContext({
        cert: custom.cert.certPem,
        key: custom.cert.privateKeyPem,
      });
    }
    // Only for a name the certificate covers: a stranger on the LAN who sends any other SNI must not learn the
    // box's account and server names from it.
    if (!this.real || !this.realX509 || this.realX509.checkHost(key) === undefined) return null;
    return createSecureContext({ cert: this.real.certPem, key: this.real.privateKeyPem });
  }

  hasReal(): boolean {
    return this.real !== null || this.control !== null;
  }

  /**
   * The currently-installed live (non-custom) leaf cert PEM, or null if
   * none is loaded. Used by the theft-response path to feed the cert to
   * ACME revocation (RFC 8555 §7.6).
   */
  currentCertPem(): string | null {
    return this.real?.certPem ?? this.control?.cert.certPem ?? null;
  }

  /** Time until the live cert expires, in ms. Returns 0 if no cert is loaded. */
  msUntilExpiry(now = Date.now()): number {
    if (!this.real) return 0;
    return Math.max(0, this.notAfterMs - now);
  }

  /**
   * True if the cert is missing or has less than `windowMs` left until
   * expiry. Default window: 60 days. LE issues 90-day certs, so a
   * 60-day-remaining gate means "renew once the cert is ~30 days old".
   * Wide on purpose to tolerate daemons that sleep, travel, or sit
   * behind flaky residential ISPs for weeks at a time.
   */
  needsRenewal(windowMs = 60 * 24 * 60 * 60 * 1000, now = Date.now()): boolean {
    if (!this.real) return true;
    return this.notAfterMs - now < windowMs;
  }
}
