package catime

import (
	"bytes"
	"crypto/ed25519"
	"strconv"
	"strings"
	"unicode/utf8"

	"filippo.io/edwards25519"

	"github.com/flagship/installer/unseal-helper/internal/unseal"
)

// Key bindings and the critical-signature gate, ported from rust/crates/flagship-crypto/src/trust.rs (TS pqTrust.ts),
// with the strict Ed25519 profile of ed25519_strict.rs.

const (
	tagPqKeyBinding   = "flagship/pq-key-binding/v1"
	tagPqKeyBindingV2 = "flagship/pq-key-binding/v2"
	maxSkewMs         = 300_000
	edPkLen           = 32
	mldsaPkLen        = unseal.HybridSigPublicKeyLen - edPkLen
	maxPayloadLen     = 1 << 20
	roleReleaseKey    = "release-key"
	roleCaKey         = "ca-key"
)

var roles = map[string]bool{
	"account-irk": true, "admin-root": true, "device": true, "box-stk": true,
	"boot-key": true, roleReleaseKey: true, roleCaKey: true,
}

// L − 1, little endian: a canonical scalar, so [L]P = [L−1]P + P.
var lMinusOne = []byte{
	0xec, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
}

// strictPublicKey is ed25519_strict::parse_public: canonical, not of small order, torsion-free.
func strictPublicKey(b []byte) bool {
	if len(b) != edPkLen {
		return false
	}
	p, err := new(edwards25519.Point).SetBytes(b)
	if err != nil || !bytes.Equal(p.Bytes(), b) {
		return false
	}
	id := edwards25519.NewIdentityPoint()
	if new(edwards25519.Point).MultByCofactor(p).Equal(id) == 1 {
		return false
	}
	s, err := new(edwards25519.Scalar).SetCanonicalBytes(lMinusOne)
	if err != nil {
		return false
	}
	lp := new(edwards25519.Point).ScalarMult(s, p)
	return lp.Add(lp, p).Equal(id) == 1
}

// edVerifyStrict: under a torsion-free key, Go's cofactorless check (canonical R by byte compare, S < L) gives
// verify_strict's verdict.
func edVerifyStrict(pub, msg, sig []byte) bool {
	return len(sig) == ed25519.SignatureSize && strictPublicKey(pub) && ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func eqIgnoreASCIICase(a, b string) bool { return asciiLower(a) == asciiLower(b) }

// parseLowerHex is flagship_protocol::parse::parse_lower_hex: even length, lowercase, min..=max bytes.
func parseLowerHex(s string, minLen, maxLen int) ([]byte, bool) {
	if len(s)%2 != 0 || len(s)/2 < minLen || len(s)/2 > maxLen {
		return nil, false
	}
	out := make([]byte, len(s)/2)
	for i := 0; i < len(s); i += 2 {
		hi, lo := s[i], s[i+1]
		if !isLowerHexByte(hi) || !isLowerHexByte(lo) {
			return nil, false
		}
		out[i/2] = nibble(hi)<<4 | nibble(lo)
	}
	return out, true
}

func nibble(c byte) byte {
	if c <= '9' {
		return c - '0'
	}
	return c - 'a' + 10
}

func hexLower(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0x0f])
	}
	return string(out)
}

// ed25519VerifyHex is entitlements::verify: hex is lower-cased first, malformed input is "not verified".
func ed25519VerifyHex(canonical, sigHex, pubHex string) bool {
	sig, ok1 := parseLowerHex(asciiLower(sigHex), 64, 64)
	pk, ok2 := parseLowerHex(asciiLower(pubHex), 32, 32)
	return ok1 && ok2 && edVerifyStrict(pk, []byte(canonical), sig)
}

func validSegment(seg string) bool {
	if seg == "" || len(seg) > 48 {
		return false
	}
	if c := seg[0]; !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
		return false
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

// validatePurposeTag is validate_purpose_tag(_, TagNamespace::Flagship).
func validatePurposeTag(tag string) bool {
	if tag == "" || len(tag) > 128 {
		return false
	}
	parts := strings.Split(tag, "/")
	if parts[0] != "flagship" || len(parts) < 2 {
		return false
	}
	segments := len(parts) - 2
	if segments == 0 || segments > 6 {
		return false
	}
	for _, seg := range parts[1 : 1+segments] {
		if !validSegment(seg) {
			return false
		}
	}
	d, ok := strings.CutPrefix(parts[len(parts)-1], "v")
	if !ok || d == "" || d[0] < '1' || d[0] > '9' || len(d) > 4 {
		return false
	}
	for i := 0; i < len(d); i++ {
		if d[i] < '0' || d[i] > '9' {
			return false
		}
	}
	return true
}

// hybridVerify is HybridVerifyingKey::verify for a key whose Ed25519 half already passed strictPublicKey.
func hybridVerify(pk []byte, purpose string, payload, sig []byte) bool {
	return validatePurposeTag(purpose) && len(payload) <= maxPayloadLen && unseal.HybridVerify(pk, purpose, payload, sig)
}

func subjectOK(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if c := s[0]; !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strings.IndexByte("._:@-", c) >= 0) {
			return false
		}
	}
	return true
}

type bindingWire struct {
	version   uint64
	role      string
	subjectID string
	edHex     string
	mldsaHex  string
	issuedAt  uint64
	sigHex    string
}

type expectation struct {
	role      string
	subjectID string
	edHex     string
	now       uint64
}

type verifiedBinding struct {
	edPub     []byte
	hybridKey []byte
}

func canonicalBinding(w *bindingWire) (string, string) {
	if !roles[w.role] {
		return "", "binding-role"
	}
	if !subjectOK(w.subjectID) {
		return "", "binding-subject"
	}
	if _, ok := parseLowerHex(w.edHex, edPkLen, edPkLen); !ok {
		return "", "binding-malformed"
	}
	if _, ok := parseLowerHex(w.mldsaHex, mldsaPkLen, mldsaPkLen); !ok {
		return "", "binding-malformed"
	}
	if w.issuedAt > maxSafeInteger {
		return "", "binding-malformed"
	}
	at := strconv.FormatUint(w.issuedAt, 10)
	switch {
	case w.version == 1:
		return strings.Join([]string{tagPqKeyBinding, w.role, w.subjectID, w.edHex, w.mldsaHex, at}, "|"), ""
	case w.version == 2 && w.role == roleReleaseKey:
		return strings.Join([]string{tagPqKeyBindingV2, w.role, w.subjectID, w.edHex, at}, "|"), ""
	case w.version == 2:
		return "", "binding-role"
	}
	return "", "binding-malformed"
}

// verifyBinding is trust::verify_binding (no pinned ML-DSA key, no minimum issuedAt), in its order.
func verifyBinding(w *bindingWire, e *expectation) (*verifiedBinding, string) {
	if w.version != 1 && w.version != 2 {
		return nil, "binding-malformed"
	}
	sig, ok := parseLowerHex(w.sigHex, 0, 1<<16)
	if !ok {
		return nil, "binding-malformed"
	}
	ed, ok1 := parseLowerHex(w.edHex, edPkLen, edPkLen)
	ml, ok2 := parseLowerHex(w.mldsaHex, mldsaPkLen, mldsaPkLen)
	if !ok1 || !ok2 || w.issuedAt > maxSafeInteger {
		return nil, "binding-malformed"
	}
	if !roles[w.role] {
		return nil, "binding-role"
	}
	if w.version == 2 && w.role != roleReleaseKey {
		return nil, "binding-malformed"
	}
	if !subjectOK(w.subjectID) {
		return nil, "binding-subject"
	}
	if w.role != e.role {
		return nil, "binding-role"
	}
	if w.subjectID != e.subjectID {
		return nil, "binding-subject"
	}
	if !eqIgnoreASCIICase(w.edHex, e.edHex) {
		return nil, "binding-key-mismatch"
	}
	if w.issuedAt > e.now+maxSkewMs {
		return nil, "binding-future"
	}
	if !strictPublicKey(ed) {
		return nil, "bad-public-key"
	}
	pk := append(append([]byte{}, ed...), ml...)
	stmt, code := canonicalBinding(w)
	if code != "" {
		return nil, code
	}
	purpose := tagPqKeyBinding
	if w.version == 2 {
		purpose = tagPqKeyBindingV2
	}
	if !hybridVerify(pk, purpose, []byte(stmt), sig) {
		return nil, "bad-signature"
	}
	return &verifiedBinding{edPub: ed, hybridKey: pk}, ""
}

func messagePurpose(msg []byte) string {
	i := bytes.IndexByte(msg, '|')
	if i <= 0 || !utf8.Valid(msg[:i]) {
		return ""
	}
	return string(msg[:i])
}

// verifyCriticalSignature is trust::verify_critical_signature under RELEASE_POLICY (strict, enforced): only the
// hybrid suite over a bound key passes.
func verifyCriticalSignature(message []byte, purpose, suite, sigHex, signerHex string, b *verifiedBinding) string {
	if !validatePurposeTag(purpose) {
		return "bad-purpose"
	}
	if messagePurpose(message) != purpose {
		return "purpose-mismatch"
	}
	if suite != "ed25519/v1" && suite != hybridSuite {
		return "unknown-suite"
	}
	sig, ok := parseLowerHex(sigHex, 0, 1<<16)
	if !ok {
		return "bad-signature"
	}
	signer, ok := parseLowerHex(asciiLower(signerHex), edPkLen, edPkLen)
	if !ok {
		return "bad-public-key"
	}
	if b != nil && !bytes.Equal(b.edPub, signer) {
		return "binding-key-mismatch"
	}
	if suite != hybridSuite {
		return "strict-requires-hybrid"
	}
	if b == nil {
		return "strict-requires-binding"
	}
	if len(sig) != unseal.HybridSigLen || !hybridVerify(b.hybridKey, purpose, message, sig) {
		return "bad-signature"
	}
	return ""
}
