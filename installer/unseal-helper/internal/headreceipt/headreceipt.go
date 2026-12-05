// Package headreceipt is the boot-time verify side of head receipts (docs/architecture-v2/pq-suites.md §26.7.1,
// §26.7.2): the receipt-key certificate under a CA pin of hybrid key ids, and a head receipt under the certified
// receipt keys valid at its issuedAt. Port of verifyReceiptKeyCert, receiptKeysFrom and verifyHeadReceipt in
// packages/protocol/src/headReceipt.ts; vectors packages/protocol/test-vectors/head-receipt (kinds cert, receipt).
package headreceipt

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/flagship/installer/unseal-helper/internal/credential"
	"github.com/flagship/installer/unseal-helper/internal/unseal"
)

const (
	TagHeadReceipt    = "flagship/head-receipt/v1"
	TagHeadReceiptKey = "flagship/head-receipt-key/v1"

	ReceiptKeyMaxSpanMs = 90 * 86_400_000
	AuthSkewMs          = 300_000
	ReceiptMaxAgeMs     = 86_400_000

	suiteHybrid = 0x0002
	edPubLen    = 32
	mldsaPubLen = 1952
	edSigLen    = 64
	mldsaSigLen = 3309
	maxSafe     = 9007199254740991
	roleReceipt = "head-receipt"
)

var pendingRE = regexp.MustCompile(`^(none|[0-9a-f]{64}:(0|[1-9][0-9]{0,14}))$`)

// Error carries one of the TS HeadReceiptRefusal codes: bad-encoding, unsupported-version, receipt-bad.
type Error struct{ Code string }

func (e *Error) Error() string { return "head-receipt: " + e.Code }

func refuse(code string) error { return &Error{Code: code} }

// Code returns the refusal code of err, "ok" for nil.
func Code(err error) string {
	if err == nil {
		return "ok"
	}
	if e, ok := err.(*Error); ok {
		return e.Code
	}
	return err.Error()
}

// CaPin is the CA keys trusted to certify receipt keys: keyId(0x0002, ed ‖ mldsa) of each, hex.
type CaPin struct{ KeyIDs []string }

// ReceiptKey is a receipt key whose certificate verified.
type ReceiptKey struct {
	KeyID               string
	PublicKey           []byte
	NotBefore, NotAfter uint64
}

// HeadReceipt is a verified receipt's fields.
type HeadReceipt struct {
	AccountID string
	Version   uint64
	StateHash string
	Pending   string
	IssuedAt  uint64
}

// Decode reads wire JSON as the verifiers expect it: one value, numbers kept as json.Number, duplicate members
// refused (§26.8).
func Decode(data []byte) (any, error) {
	if credential.HasDuplicateMember(data) {
		return nil, refuse("bad-encoding")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil || d.More() {
		return nil, refuse("bad-encoding")
	}
	return v, nil
}

// KeyID is keyId(0x0002, ed ‖ mldsa), hex.
func KeyID(publicKey []byte) string {
	return hex.EncodeToString(unseal.PqKeyID(suiteHybrid, publicKey))
}

// jsNumber is the value JS would read for a JSON number, so `1.0` and `5e0` count as 1 and 5 as they do in the TS.
func jsNumber(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(n.String(), 64)
	return f, err == nil
}

func safeInt(v any, min uint64) (uint64, bool) {
	f, ok := jsNumber(v)
	if !ok || f != math.Trunc(f) || f < float64(min) || f > maxSafe {
		return 0, false
	}
	return uint64(f), true
}

func isV1(o map[string]any) bool {
	f, ok := jsNumber(o["v"])
	return ok && f == 1
}

func lowerHex(v any, n int) (string, bool) {
	s, ok := v.(string)
	if !ok || len(s) != 2*n {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", false
		}
	}
	return s, true
}

func exactKeys(o map[string]any, keys ...string) bool {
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

func cat(hexes ...string) []byte {
	var out []byte
	for _, h := range hexes {
		b, _ := hex.DecodeString(h)
		out = append(out, b...)
	}
	return out
}

// ReceiptKeyCertBytes is flagship/head-receipt-key/v1|<keyId>|<edPub>|<mldsaPub>|<notBefore>|<notAfter> (§26.7.1).
func ReceiptKeyCertBytes(keyID, edPub, mldsaPub string, notBefore, notAfter uint64) []byte {
	return []byte(strings.Join([]string{TagHeadReceiptKey, keyID, edPub, mldsaPub, strconv.FormatUint(notBefore, 10), strconv.FormatUint(notAfter, 10)}, "|"))
}

// HeadReceiptBytes is flagship/head-receipt/v1|<accountId>|<version>|<stateHash>|<pending>|<issuedAt> (§26.7.2).
func HeadReceiptBytes(r *HeadReceipt) []byte {
	return []byte(strings.Join([]string{TagHeadReceipt, r.AccountID, strconv.FormatUint(r.Version, 10), r.StateHash, r.Pending, strconv.FormatUint(r.IssuedAt, 10)}, "|"))
}

// VerifyReceiptKeyCert verifies a certificate's wire text; see VerifyReceiptKeyCertValue.
func VerifyReceiptKeyCert(data []byte, pin CaPin, now uint64) (*ReceiptKey, error) {
	v, err := Decode(data)
	if err != nil {
		return nil, err
	}
	return VerifyReceiptKeyCertValue(v, pin, now)
}

// VerifyReceiptKeyCertValue is §26.7.1: signed by a pinned CA key (both halves), keyId is the key's own id, the span is
// at most 90 days, it has started (now + skew) and receipts it covers can still be young (now ≤ notAfter + 24 h).
func VerifyReceiptKeyCertValue(v any, pin CaPin, now uint64) (*ReceiptKey, error) {
	x, ok := v.(map[string]any)
	if !ok {
		return nil, refuse("bad-encoding")
	}
	if !isV1(x) {
		return nil, refuse("unsupported-version")
	}
	if !exactKeys(x, "v", "keyId", "edPub", "mldsaPub", "notBefore", "notAfter", "ca") {
		return nil, refuse("bad-encoding")
	}
	var oks [5]bool
	var keyID, edPub, mldsaPub string
	var notBefore, notAfter uint64
	keyID, oks[0] = lowerHex(x["keyId"], 32)
	edPub, oks[1] = lowerHex(x["edPub"], edPubLen)
	mldsaPub, oks[2] = lowerHex(x["mldsaPub"], mldsaPubLen)
	notBefore, oks[3] = safeInt(x["notBefore"], 0)
	notAfter, oks[4] = safeInt(x["notAfter"], 0)
	for _, ok := range oks {
		if !ok {
			return nil, refuse("bad-encoding")
		}
	}
	ca, ok := x["ca"].(map[string]any)
	if !ok || !exactKeys(ca, "edPub", "mldsaPub", "ed", "mldsa") {
		return nil, refuse("bad-encoding")
	}
	var cas [4]string
	for i, f := range []struct {
		k string
		n int
	}{{"edPub", edPubLen}, {"mldsaPub", mldsaPubLen}, {"ed", edSigLen}, {"mldsa", mldsaSigLen}} {
		if cas[i], ok = lowerHex(ca[f.k], f.n); !ok {
			return nil, refuse("bad-encoding")
		}
	}
	caPub := cat(cas[0], cas[1])
	caID := KeyID(caPub)
	pinned := false
	for _, k := range pin.KeyIDs {
		if strings.ToLower(k) == caID {
			pinned = true
		}
	}
	if !pinned {
		return nil, refuse("receipt-bad")
	}
	pk := cat(edPub, mldsaPub)
	if KeyID(pk) != keyID {
		return nil, refuse("receipt-bad")
	}
	if notAfter <= notBefore || notAfter-notBefore > ReceiptKeyMaxSpanMs {
		return nil, refuse("receipt-bad")
	}
	if notBefore > now+AuthSkewMs || now > notAfter+ReceiptMaxAgeMs {
		return nil, refuse("receipt-bad")
	}
	if !unseal.HybridVerify(caPub, TagHeadReceiptKey, ReceiptKeyCertBytes(keyID, edPub, mldsaPub, notBefore, notAfter), cat(cas[2], cas[3])) {
		return nil, refuse("receipt-bad")
	}
	return &ReceiptKey{KeyID: keyID, PublicKey: pk, NotBefore: notBefore, NotAfter: notAfter}, nil
}

// ReceiptKeysFrom returns every certificate in certs that verifies, once per (keyId, notBefore, notAfter); the rest do
// not count.
func ReceiptKeysFrom(certs []any, pin CaPin, now uint64) []ReceiptKey {
	seen := map[string]int{}
	out := []ReceiptKey{}
	for _, c := range certs {
		k, err := VerifyReceiptKeyCertValue(c, pin, now)
		if err != nil {
			continue
		}
		id := k.KeyID + "|" + strconv.FormatUint(k.NotBefore, 10) + "|" + strconv.FormatUint(k.NotAfter, 10)
		if i, dup := seen[id]; dup {
			out[i] = *k
			continue
		}
		seen[id] = len(out)
		out = append(out, *k)
	}
	return out
}

func keyFor(keys []ReceiptKey, keyID string, at uint64) *ReceiptKey {
	for i := range keys {
		if keys[i].KeyID == keyID && keys[i].NotBefore <= at && at <= keys[i].NotAfter {
			return &keys[i]
		}
	}
	return nil
}

// VerifyHeadReceipt verifies a receipt's wire text; see VerifyHeadReceiptValue.
func VerifyHeadReceipt(data []byte, keys []ReceiptKey) (*HeadReceipt, error) {
	v, err := Decode(data)
	if err != nil {
		return nil, err
	}
	return VerifyHeadReceiptValue(v, keys)
}

// VerifyHeadReceiptValue is §26.7.2: the receipt's shape, then its signature under a receipt key certified at its
// issuedAt.
func VerifyHeadReceiptValue(v any, keys []ReceiptKey) (*HeadReceipt, error) {
	x, ok := v.(map[string]any)
	if !ok {
		return nil, refuse("bad-encoding")
	}
	if !isV1(x) {
		return nil, refuse("unsupported-version")
	}
	if !exactKeys(x, "v", "accountId", "version", "stateHash", "pending", "issuedAt", "sig") {
		return nil, refuse("bad-encoding")
	}
	r := &HeadReceipt{}
	var oks [5]bool
	r.AccountID, oks[0] = lowerHex(x["accountId"], 16)
	r.Version, oks[1] = safeInt(x["version"], 1)
	r.StateHash, oks[2] = lowerHex(x["stateHash"], 32)
	r.Pending, oks[3] = x["pending"].(string)
	r.IssuedAt, oks[4] = safeInt(x["issuedAt"], 0)
	for _, ok := range oks {
		if !ok {
			return nil, refuse("bad-encoding")
		}
	}
	if !pendingRE.MatchString(r.Pending) {
		return nil, refuse("bad-encoding")
	}
	sig, ok := x["sig"].(map[string]any)
	if !ok || !exactKeys(sig, "role", "key", "ed", "mldsa") || sig["role"] != roleReceipt {
		return nil, refuse("bad-encoding")
	}
	sigKey, ok1 := lowerHex(sig["key"], 32)
	ed, ok2 := lowerHex(sig["ed"], edSigLen)
	ml, ok3 := lowerHex(sig["mldsa"], mldsaSigLen)
	if !ok1 || !ok2 || !ok3 {
		return nil, refuse("bad-encoding")
	}
	key := keyFor(keys, sigKey, r.IssuedAt)
	if key == nil || !unseal.HybridVerify(key.PublicKey, TagHeadReceipt, HeadReceiptBytes(r), cat(ed, ml)) {
		return nil, refuse("receipt-bad")
	}
	return r, nil
}
