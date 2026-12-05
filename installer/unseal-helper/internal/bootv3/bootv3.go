// Package bootv3 is the box side of unlock v3 (docs/architecture-v2/pq-suites.md §30.3-§30.9), ported from
// packages/protocol/src/bootUnlockV3.ts: the request the premount signs with the boot hybrid key, the interactive
// reply opened in §30.5's order and the lease opened only through §30.9's verifier, both checked by exact agreement
// with the verified /boot projection read at bootNow. Vectors: packages/protocol/test-vectors/boot-unlock-v3.
package bootv3

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/flagship/installer/unseal-helper/internal/authstate"
	"github.com/flagship/installer/unseal-helper/internal/credential"
	"github.com/flagship/installer/unseal-helper/internal/unseal"
)

const (
	TagSecretRequest     = "flagship/secret-request/v2"
	TagBootReplyV3       = "flagship/boot-reply/v3"
	TagAutoUnlockLeaseV4 = "flagship/auto-unlock-lease/v4"
	// RequestLifetimeMs is §30.8's 6 hours.
	RequestLifetimeMs = 6 * 3_600_000
	// LeaseMaxUses is §30.9 step 7.
	LeaseMaxUses  = 16
	BootSecretLen = 64
	// AuthSkewMs is AUTH_SKEW_MS in authState.ts.
	AuthSkewMs = 300_000
	kemPkLen   = 1216
	maxSafe    = 9007199254740991
	raPrefix   = "recovery-authority:"
)

// Error is a refusal; Code is the vectors' `expect`.
type Error struct{ Code string }

func (e *Error) Error() string { return "boot-unlock-v3: " + e.Code }

func fail(code string) error { return &Error{Code: code} }

// Code returns the refusal code of err, or "" when err is not one.
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// KemKeyID is the X-Wing key id (suite 0x0001) the statements name.
func KemKeyID(pk []byte) string {
	return hex.EncodeToString(unseal.PqKeyID(unseal.SuiteHybridSeal, pk))
}

// SigKeyID is the hybrid signature key id (suite 0x0002): bootKeyId of a boot key, serverId of an STK.
func SigKeyID(pk []byte) string { return hex.EncodeToString(unseal.PqKeyID(unseal.SuiteHybridSig, pk)) }

// BootNow is §30.3 R2: max(RTC, the /boot floor, a CA-signed time the box checked); pass 0 for an absent input.
func BootNow(rtcMs, floorMs, caTimeMs uint64) uint64 {
	n := rtcMs
	if floorMs > n {
		n = floorMs
	}
	if caTimeMs > n {
		n = caTimeMs
	}
	return n
}

func lowerHex(s string, n int) bool {
	if len(s)%2 != 0 || (n >= 0 && len(s) != 2*n) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func u64be(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

func mustHex(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ── wire decoding ───────────────────────────────────────────────────────────

type obj map[string]json.RawMessage

func decodeObj(b []byte) (obj, error) {
	if credential.HasDuplicateMember(b) {
		return nil, fail("bad-encoding")
	}
	var o obj
	if json.Unmarshal(b, &o) != nil || o == nil {
		return nil, fail("bad-encoding")
	}
	return o, nil
}

func (o obj) exact(keys ...string) bool {
	if len(o) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := o[k]; !ok {
			return false
		}
	}
	return true
}

func (o obj) str(k string) (string, bool) {
	raw, ok := o[k]
	if !ok {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

func (o obj) hex(k string, n int) (string, bool) {
	s, ok := o.str(k)
	return s, ok && lowerHex(s, n)
}

func (o obj) int(k string, min uint64) (uint64, bool) {
	raw, ok := o[k]
	if !ok {
		return 0, false
	}
	u, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	return u, err == nil && u <= maxSafe && u >= min
}

// version reads `v` as the TS ports do: anything other than the expected number is unsupported-version.
func (o obj) version(want string) error {
	if raw, ok := o["v"]; !ok || strings.TrimSpace(string(raw)) != want {
		return fail("unsupported-version")
	}
	return nil
}

// ── the request (§30.4) ─────────────────────────────────────────────────────

// Request is what the box asks for: the projection it will check the answer against and its own lifetime.
type Request struct {
	ServerDomain string `json:"serverDomain"`
	BootPubHex   string `json:"bootPubHex"`
	BootKeyID    string `json:"bootKeyId"`
	Nonce        string `json:"nonce"`
	ReplyKemPub  string `json:"replyKemPub"`
	IssuedAt     uint64 `json:"issuedAt"`
	ExpiresAt    uint64 `json:"expiresAt"`
	ProjVersion  uint64 `json:"projVersion"`
	ProjHash     string `json:"projHash"`
	ShareGen     uint64 `json:"shareGen"`
}

// RequestWire is the body the premount posts; field order follows the TS wire.
type RequestWire struct {
	V            int    `json:"v"`
	Purpose      string `json:"purpose"`
	ServerDomain string `json:"serverDomain"`
	BootPubHex   string `json:"bootPubHex"`
	BootKeyID    string `json:"bootKeyId"`
	Nonce        string `json:"nonce"`
	ReplyKemPub  string `json:"replyKemPub"`
	IssuedAt     uint64 `json:"issuedAt"`
	ExpiresAt    uint64 `json:"expiresAt"`
	ProjVersion  uint64 `json:"projVersion"`
	ProjHash     string `json:"projHash"`
	ShareGen     uint64 `json:"shareGen"`
	Sig          string `json:"sig"`
}

var domainRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

func checkRequest(r *Request) error {
	if len(r.ServerDomain) > 253 || !domainRe.MatchString(r.ServerDomain) || !lowerHex(r.BootPubHex, 32) || !lowerHex(r.BootKeyID, 32) || !lowerHex(r.Nonce, 32) {
		return fail("bad-encoding")
	}
	if !lowerHex(r.ReplyKemPub, kemPkLen) || !lowerHex(r.ProjHash, 32) || r.ProjVersion < 1 || r.ProjVersion > maxSafe || r.ShareGen < 1 || r.ShareGen > maxSafe {
		return fail("bad-encoding")
	}
	if r.IssuedAt > maxSafe || r.ExpiresAt != r.IssuedAt+RequestLifetimeMs {
		return fail("bad-encoding")
	}
	return nil
}

// CanonicalRequest is flagship/secret-request/v2|<domain>|<bootPubHex>|unlock-key|<nonce>|<replyKemKeyId>|
// <issuedAt>|<expiresAt>|<projVersion>|<projHash>|<shareGen>.
func CanonicalRequest(r *Request) ([]byte, error) {
	if err := checkRequest(r); err != nil {
		return nil, err
	}
	f := func(n uint64) string { return strconv.FormatUint(n, 10) }
	return []byte(strings.Join([]string{TagSecretRequest, r.ServerDomain, r.BootPubHex, "unlock-key", r.Nonce, KemKeyID(mustHex(r.ReplyKemPub)),
		f(r.IssuedAt), f(r.ExpiresAt), f(r.ProjVersion), r.ProjHash, f(r.ShareGen)}, "|")), nil
}

// SignRequest signs r with the boot key's two seeds; deterministic is for the vectors only.
func SignRequest(r *Request, bootEdSeed, bootMldsaSeed []byte, deterministic bool) (*RequestWire, error) {
	stmt, err := CanonicalRequest(r)
	if err != nil {
		return nil, err
	}
	pk := unseal.HybridPublicKey(bootEdSeed, bootMldsaSeed)
	if hex.EncodeToString(pk[:32]) != r.BootPubHex || SigKeyID(pk) != r.BootKeyID {
		return nil, fail("wrong-server")
	}
	sig, err := unseal.HybridSign(bootEdSeed, bootMldsaSeed, TagSecretRequest, stmt, deterministic)
	if err != nil {
		return nil, err
	}
	return &RequestWire{3, "unlock-key", r.ServerDomain, r.BootPubHex, r.BootKeyID, r.Nonce, r.ReplyKemPub, r.IssuedAt, r.ExpiresAt, r.ProjVersion, r.ProjHash, r.ShareGen, hex.EncodeToString(sig)}, nil
}

// ── the signer of a reply or lease ──────────────────────────────────────────

type keys struct{ ed, ml string }

func credCode(err error) error {
	switch c := credential.Code(err); c {
	case "pop-bad-signature", "kem-confirm-failed":
		return fail("bad-signature")
	case "":
		return fail("bad-signature")
	default:
		return fail(c)
	}
}

// verifyBootSig is §27.2 against k; a recovery authority (ra != "") signs with {role, person, ed, mldsa}.
func verifyBootSig(k keys, purpose string, payload []byte, sig json.RawMessage, ra string) error {
	var o obj
	if json.Unmarshal(sig, &o) != nil || o == nil {
		return fail("signature-missing")
	}
	s := sig
	if ra != "" {
		role, _ := o.str("role")
		person, _ := o.str("person")
		if _, hasCred := o["cred"]; role != "recovery-authority" || person != ra || hasCred {
			return fail("bad-encoding")
		}
		re := map[string]json.RawMessage{}
		cred, _ := json.Marshal(authstate.CredentialID(mustHex(k.ed), mustHex(k.ml)))
		re["cred"] = cred
		for _, h := range []string{"ed", "mldsa"} {
			if v, ok := o[h]; ok {
				re[h] = v
			}
		}
		s, _ = json.Marshal(re)
	} else if _, hasRole := o["role"]; hasRole {
		return fail("bad-encoding")
	}
	if err := credential.VerifySignature(mustHex(k.ed), mustHex(k.ml), purpose, payload, s); err != nil {
		return credCode(err)
	}
	return nil
}

// signerRow is §30.5 step 4 / §30.9 step 4 over the rows unexpired at bootNow.
func signerRow(p *authstate.Projection, signer, perm string, bootNow uint64) (keys, error) {
	found := false
	for _, u := range p.ActiveUnlockers(bootNow) {
		if u.ID != signer {
			continue
		}
		found = true
		if u.Perm == perm {
			return keys{u.EdPub, u.MldsaPub}, nil
		}
	}
	if !found {
		return keys{}, fail("signer-unknown")
	}
	return keys{}, fail("permission-denied")
}

// VerifyProjection is §30.3: the projection under the STK, not below the floor (the caller folds the TPM counter
// into floor).
func VerifyProjection(file, stkPub []byte, floor uint64) (*authstate.Projection, error) {
	p, err := authstate.VerifyUnlockProjection(file, stkPub, floor)
	if err != nil {
		if c := authstate.Code(err); c != "" {
			return nil, fail(c)
		}
		return nil, fail("bad-encoding")
	}
	return p, nil
}

func claimedAccount(file []byte) string {
	var f struct {
		Body struct {
			AccountID any `json:"accountId"`
		} `json:"body"`
	}
	if json.Unmarshal(file, &f) != nil {
		return ""
	}
	s, _ := f.Body.AccountID.(string)
	return s
}

// ── the reply (§30.5) ──────────────────────────────────────────────────────

// Reply is a parsed reply wire.
type Reply struct {
	Kind, AccountID, ServerID, Signer string
	AuthVersion, ShareGen, IssuedAt   uint64
	Sealed                            []byte
	Sig                               json.RawMessage
}

func isSigner(s, kind string) bool {
	if len(s) == 64 && lowerHex(s, 32) {
		return true
	}
	return kind == "restore" && strings.HasPrefix(s, raPrefix) && lowerHex(s[len(raPrefix):], 16)
}

// ParseReply is §30.5 step 1.
func ParseReply(b []byte) (*Reply, error) {
	o, err := decodeObj(b)
	if err != nil {
		return nil, err
	}
	if err := o.version("3"); err != nil {
		return nil, err
	}
	kind, _ := o.str("kind")
	if kind != "unlock" && kind != "restore" {
		return nil, fail("unsupported-version")
	}
	if !o.exact("v", "kind", "accountId", "serverId", "signer", "authVersion", "shareGen", "issuedAt", "sealed", "sig") {
		return nil, fail("bad-encoding")
	}
	r := &Reply{Kind: kind, Sig: o["sig"]}
	var ok [7]bool
	r.AccountID, ok[0] = o.hex("accountId", 16)
	r.ServerID, ok[1] = o.hex("serverId", 32)
	r.Signer, ok[2] = o.str("signer")
	r.AuthVersion, ok[3] = o.int("authVersion", 1)
	r.ShareGen, ok[4] = o.int("shareGen", 1)
	r.IssuedAt, ok[5] = o.int("issuedAt", 0)
	sealed, isStr := o.hex("sealed", -1)
	ok[6] = isStr && sealed != ""
	for _, v := range ok {
		if !v {
			return nil, fail("bad-encoding")
		}
	}
	if !isSigner(r.Signer, kind) {
		return nil, fail("bad-encoding")
	}
	r.Sealed = mustHex(sealed)
	return r, nil
}

// CanonicalReply is the §30.5 statement.
func CanonicalReply(kind, accountID, serverID, bootKeyID, nonce, replyKemKeyID, signer string, authVersion uint64, projHash string, shareGen uint64, sealed []byte, issuedAt uint64) []byte {
	d := sha256.Sum256(sealed)
	f := func(n uint64) string { return strconv.FormatUint(n, 10) }
	return []byte(strings.Join([]string{TagBootReplyV3, kind, accountID, serverID, bootKeyID, nonce, replyKemKeyID, signer, f(authVersion), projHash, f(shareGen), hex.EncodeToString(d[:]), f(issuedAt)}, "|"))
}

func replyContext(kind, accountID, serverID, nonce string, shareGen uint64) [][]byte {
	return [][]byte{mustHex(accountID), mustHex(serverID), []byte(kind), mustHex(nonce), u64be(shareGen)}
}

// LiveRequest is what the premount holds for the request it waits on.
type LiveRequest struct {
	Nonce, BootKeyID string
	ReplyKemSeed     []byte
}

// ReplyInput is everything §30.5 checks a reply against.
type ReplyInput struct {
	Reply, Projection, StkPub []byte
	Floor, BootNow            uint64
	Request                   LiveRequest
	// KBoot is the boot share of the projection's generation; required for kind unlock.
	KBoot []byte
}

// ReplyCheck is §30.5 steps 1-8's input: the live request's public reply key, not its seed, so a reply that fails
// them never touches (or claims) the key.
type ReplyCheck struct {
	Reply, Projection, StkPub []byte
	Floor, BootNow            uint64
	Nonce, BootKeyID          string
	ReplyKemPub               []byte
}

// CheckedReply passed §30.5 steps 1-8; only Open, with the reply key, remains.
type CheckedReply struct {
	Reply      *Reply
	nonce      string
	replyKemID string
}

// OpenReply is §30.5 steps 1-9 (step 10, erasing the reply key before luksOpen, is the caller's). It returns P:
// S xor K_boot for unlock, the secret itself for restore.
func OpenReply(in ReplyInput) ([]byte, *Reply, error) {
	if len(in.Request.ReplyKemSeed) != 32 {
		return nil, nil, fail("decrypt-failed")
	}
	c, err := CheckReply(ReplyCheck{in.Reply, in.Projection, in.StkPub, in.Floor, in.BootNow, in.Request.Nonce, in.Request.BootKeyID, unseal.KemPublicKey(in.Request.ReplyKemSeed)})
	if err != nil {
		return nil, nil, err
	}
	P, err := c.Open(in.Request.ReplyKemSeed, in.KBoot)
	if err != nil {
		return nil, nil, err
	}
	return P, c.Reply, nil
}

// CheckReply is §30.5 steps 1-8.
func CheckReply(in ReplyCheck) (*CheckedReply, error) {
	// 1. version, kind, encoding
	w, err := ParseReply(in.Reply)
	if err != nil {
		return nil, err
	}
	// 2. this box
	if w.ServerID != SigKeyID(in.StkPub) || w.AccountID != claimedAccount(in.Projection) {
		return nil, fail("wrong-server")
	}
	// 3. projection
	p, err := VerifyProjection(in.Projection, in.StkPub, in.Floor)
	if err != nil {
		return nil, err
	}
	// 4. signer and permission
	var k keys
	ra := ""
	if strings.HasPrefix(w.Signer, raPrefix) {
		ra = w.Signer[len(raPrefix):]
		found := false
		for _, a := range p.RecoveryAuthorities {
			if a.Person == ra {
				k, found = keys{a.EdPub, a.MldsaPub}, true
				break
			}
		}
		if !found {
			return nil, fail("signer-unknown")
		}
	} else {
		perm := "restore-unlock"
		if w.Kind == "unlock" {
			perm = "unlock"
		}
		if k, err = signerRow(p, w.Signer, perm, in.BootNow); err != nil {
			return nil, err
		}
	}
	// 5. exact agreement
	if w.AuthVersion != p.Version || (w.Kind == "unlock" && w.ShareGen != p.ShareGen) {
		return nil, fail("projection-mismatch")
	}
	// 6. signature (the box supplies projHash, bootKeyId, nonce and its reply key id)
	replyKemID := KemKeyID(in.ReplyKemPub)
	stmt := CanonicalReply(w.Kind, w.AccountID, w.ServerID, in.BootKeyID, in.Nonce, replyKemID, w.Signer, w.AuthVersion, p.StateHash, w.ShareGen, w.Sealed, w.IssuedAt)
	if err := verifyBootSig(k, TagBootReplyV3, stmt, w.Sig, ra); err != nil {
		return nil, err
	}
	// 7. generation
	if w.Kind == "unlock" && w.ShareGen != p.ShareGen {
		return nil, fail("share-gen-mismatch")
	}
	// 8. the request's nonce and reply key, from the envelope header
	h, err := unseal.EnvelopeHeader(w.Sealed)
	if err != nil {
		return nil, fail("decrypt-failed")
	}
	if h.SessionNonce == nil || hex.EncodeToString(h.SessionNonce) != in.Nonce {
		return nil, fail("nonce-mismatch")
	}
	if h.Recipient == nil || hex.EncodeToString(h.Recipient) != replyKemID {
		return nil, fail("reply-key-mismatch")
	}
	return &CheckedReply{Reply: w, nonce: in.Nonce, replyKemID: replyKemID}, nil
}

// Open is §30.5 step 9: open with the claimed reply key and combine with K_boot (unlock) or return P (restore).
func (c *CheckedReply) Open(replyKemSeed, kBoot []byte) ([]byte, error) {
	w := c.Reply
	if len(replyKemSeed) != 32 || KemKeyID(unseal.KemPublicKey(replyKemSeed)) != c.replyKemID {
		return nil, fail("reply-key-mismatch")
	}
	_, secret, err := unseal.HybridOpen(replyKemSeed, TagBootReplyV3, replyContext(w.Kind, w.AccountID, w.ServerID, c.nonce, w.ShareGen), w.Sealed)
	if err != nil || len(secret) != BootSecretLen {
		wipe(secret)
		return nil, fail("decrypt-failed")
	}
	if w.Kind == "restore" {
		return secret, nil
	}
	defer wipe(secret)
	P := xor(secret, kBoot)
	if P == nil {
		return nil, fail("decrypt-failed")
	}
	return P, nil
}

func xor(share, kBoot []byte) []byte {
	if len(kBoot) != BootSecretLen {
		return nil
	}
	P := make([]byte, BootSecretLen)
	for i := range P {
		P[i] = share[i] ^ kBoot[i]
	}
	return P
}

// ── the lease (§30.7, §30.9) ───────────────────────────────────────────────

// Lease is a parsed lease wire.
type Lease struct {
	AccountID, ServerID, LeaseID, CredID                string
	ShareGen, AuthVersion, IssuedAt, ExpiresAt, MaxUses uint64
	Sealed                                              []byte
	Sig                                                 json.RawMessage
}

// ParseLease is §30.9 step 1's encoding check.
func ParseLease(b []byte) (*Lease, error) {
	o, err := decodeObj(b)
	if err != nil {
		return nil, err
	}
	if err := o.version("4"); err != nil {
		return nil, err
	}
	if !o.exact("v", "accountId", "serverId", "leaseId", "shareGen", "credId", "authVersion", "issuedAt", "expiresAt", "maxUses", "sealed", "sig") {
		return nil, fail("bad-encoding")
	}
	l := &Lease{Sig: o["sig"]}
	var ok [10]bool
	l.AccountID, ok[0] = o.hex("accountId", 16)
	l.ServerID, ok[1] = o.hex("serverId", 32)
	l.LeaseID, ok[2] = o.hex("leaseId", 16)
	l.CredID, ok[3] = o.hex("credId", 32)
	l.ShareGen, ok[4] = o.int("shareGen", 1)
	l.AuthVersion, ok[5] = o.int("authVersion", 1)
	l.IssuedAt, ok[6] = o.int("issuedAt", 0)
	l.ExpiresAt, ok[7] = o.int("expiresAt", 0)
	l.MaxUses, ok[8] = o.int("maxUses", 1)
	sealed, isStr := o.hex("sealed", -1)
	ok[9] = isStr && sealed != ""
	for _, v := range ok {
		if !v {
			return nil, fail("bad-encoding")
		}
	}
	if l.ExpiresAt <= l.IssuedAt || l.MaxUses > LeaseMaxUses {
		return nil, fail("bad-encoding")
	}
	l.Sealed = mustHex(sealed)
	return l, nil
}

// CanonicalLease is the §30.7 statement.
func CanonicalLease(l *Lease, leaseKemKeyID, projHash string) []byte {
	d := sha256.Sum256(l.Sealed)
	f := func(n uint64) string { return strconv.FormatUint(n, 10) }
	return []byte(strings.Join([]string{TagAutoUnlockLeaseV4, l.AccountID, l.ServerID, leaseKemKeyID, l.LeaseID, f(l.ShareGen), l.CredID, f(l.AuthVersion), projHash,
		hex.EncodeToString(d[:]), f(l.IssuedAt), f(l.ExpiresAt), f(l.MaxUses)}, "|"))
}

// UseStore is the custody backend's monotonic per-lease use count (§30.9 step 8): Consume must be durable when it
// returns. expiresAt is the lease's own, so a backend with a few slots can tell when one is free again.
type UseStore interface {
	Uses(leaseID string, expiresAt uint64) (uint64, error)
	Consume(leaseID string, expiresAt uint64) error
}

// LeaseInput is everything §30.9 checks a lease against.
type LeaseInput struct {
	Lease, Projection, StkPub []byte
	Floor, BootNow            uint64
	LeaseKemSeed, KBoot       []byte
	Store                     UseStore
}

// OpenLease is §30.9 in order. It returns P = S xor K_boot; the use is spent, durably, before the seal is opened.
func OpenLease(in LeaseInput) ([]byte, *Lease, error) {
	// 1. encoding, this box
	l, err := ParseLease(in.Lease)
	if err != nil {
		return nil, nil, err
	}
	if l.ServerID != SigKeyID(in.StkPub) || l.AccountID != claimedAccount(in.Projection) {
		return nil, nil, fail("wrong-server")
	}
	// 2. projection, unattended consent
	p, err := VerifyProjection(in.Projection, in.StkPub, in.Floor)
	if err != nil {
		return nil, nil, err
	}
	if p.UnlockMode != "lease" {
		return nil, nil, fail("permission-denied")
	}
	// 3. recipient: this box's lease key
	if len(in.LeaseKemSeed) != 32 {
		return nil, nil, fail("wrong-server")
	}
	leaseKemID := KemKeyID(unseal.KemPublicKey(in.LeaseKemSeed))
	h, err := unseal.EnvelopeHeader(l.Sealed)
	if err != nil {
		return nil, nil, fail("bad-encoding")
	}
	if h.Recipient == nil || hex.EncodeToString(h.Recipient) != leaseKemID {
		return nil, nil, fail("wrong-server")
	}
	// 4. issuer
	k, err := signerRow(p, l.CredID, "lease", in.BootNow)
	if err != nil {
		return nil, nil, err
	}
	// 5. exact agreement
	if l.AuthVersion != p.Version || l.ShareGen != p.ShareGen {
		return nil, nil, fail("projection-mismatch")
	}
	// 6. signature
	if err := verifyBootSig(k, TagAutoUnlockLeaseV4, CanonicalLease(l, leaseKemID, p.StateHash), l.Sig, ""); err != nil {
		return nil, nil, err
	}
	// 7. validity
	if l.IssuedAt > in.BootNow+AuthSkewMs {
		return nil, nil, fail("not-yet-valid")
	}
	if in.BootNow >= l.ExpiresAt {
		return nil, nil, fail("expired")
	}
	// 8. durable consume before release
	n, err := in.Store.Uses(l.LeaseID, l.ExpiresAt)
	if err != nil {
		return nil, nil, err
	}
	if n >= l.MaxUses {
		return nil, nil, fail("lease-exhausted")
	}
	if err := in.Store.Consume(l.LeaseID, l.ExpiresAt); err != nil {
		return nil, nil, err
	}
	_, share, err := unseal.HybridOpen(in.LeaseKemSeed, TagAutoUnlockLeaseV4, [][]byte{mustHex(l.AccountID), mustHex(l.ServerID), mustHex(l.LeaseID), u64be(l.ShareGen)}, l.Sealed)
	defer wipe(share)
	if err != nil || len(share) != BootSecretLen || len(in.KBoot) != BootSecretLen {
		return nil, nil, fail("decrypt-failed")
	}
	return xor(share, in.KBoot), l, nil
}
