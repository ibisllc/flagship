// Package credential is the verify side of per-device hybrid credentials (docs/architecture-v2/pq-suites.md
// §26.2, §27): the credential id, the record and its hash, signature verification in the §27.2 refusal order and
// the enrolment proof of possession with its KEM confirmation (§27.4). Twin of packages/protocol/src/credential.ts;
// vectors packages/protocol/test-vectors/credential/vectors.json.
//
// Ed25519 uses the strict profile of §5.3 (canonical, torsion-free, non-identity A and R; S < L), so its verdicts
// match the other ports on every input, including ones a malicious key holder crafts.
package credential

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strconv"
	"strings"

	"filippo.io/edwards25519"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const (
	TagCredentialID     = "flagship/credential-id/v1"
	TagCredentialRecord = "flagship/credential-record/v1"
	TagEnrolPop         = "flagship/enrol-pop/v1"
	TagEnrolKemConfirm  = "flagship/enrol-kem-confirm/v1"
	tagHybridSig        = "flagship/hybrid-sig/ed25519-mldsa65/v1"
	suiteHybridSig      = 0x0002

	EdPubLen    = 32
	MldsaPubLen = mldsa65.PublicKeySize
	KemPubLen   = 1216
	EdSigLen    = 64
	MldsaSigLen = mldsa65.SignatureSize
	CredIDLen   = 16
	maxSafeInt  = 1<<53 - 1
)

// Kinds and CustodyOrder (weakest first) of §27.1 and §27.3.
var (
	Kinds        = []string{"phone", "watch", "browser", "key-surface", "share"}
	CustodyOrder = []string{"software", "hardware-wrapped", "hardware"}
	// UvValues is §27.1 `uv` (owner decision O-12); CheckpointKeyKinds carry a checkpoint key (O-13).
	UvValues           = []string{"per-use", "none"}
	CheckpointKeyKinds = []string{"phone", "key-surface"}
)

// Refusal is a §26.5 code; Got names the received value of an unsupported-version.
type Refusal struct {
	Code string
	Got  string
}

func (r *Refusal) Error() string { return "credential: " + r.Code }

func refuse(code string) *Refusal { return &Refusal{Code: code} }

// Code returns the refusal code of err, "ok" for nil.
func Code(err error) string {
	if err == nil {
		return "ok"
	}
	if r, ok := err.(*Refusal); ok {
		return r.Code
	}
	return err.Error()
}

// CredentialID is SHA-256("flagship/credential-id/v1" ‖ edPub ‖ mldsaPub)[0..16].
func CredentialID(edPub, mldsaPub []byte) []byte {
	h := sha256.New()
	h.Write([]byte(TagCredentialID))
	h.Write(edPub)
	h.Write(mldsaPub)
	return h.Sum(nil)[:CredIDLen]
}

// Record is a validated credential record.
type Record struct {
	Kind         string
	EdPub        []byte
	MldsaPub     []byte
	KemUnlockPub []byte
	KemBackupPub []byte // nil for "watch"
	Custody      string
	Uv           string
	// CheckpointEdPub / CheckpointMldsaPub: the no-prompt checkpoint key, nil unless the kind is phone or key-surface.
	CheckpointEdPub    []byte
	CheckpointMldsaPub []byte
	CreatedAt          int64
	CredID             []byte
	RecordHash         []byte
}

// CanonicalJSON is the record's canonical JSON (keys sorted; every value is an enum, lowercase hex, an integer or
// such an object).
func (r *Record) CanonicalJSON() string {
	var b strings.Builder
	b.WriteString(`{`)
	if r.CheckpointEdPub != nil {
		b.WriteString(`"checkpointKey":{"edPub":"` + hex.EncodeToString(r.CheckpointEdPub) + `","mldsaPub":"` + hex.EncodeToString(r.CheckpointMldsaPub) + `"},`)
	}
	b.WriteString(`"createdAt":` + strconv.FormatInt(r.CreatedAt, 10) + `,"custody":"` + r.Custody + `","edPub":"` + hex.EncodeToString(r.EdPub) + `",`)
	if r.KemBackupPub != nil {
		b.WriteString(`"kemBackupPub":"` + hex.EncodeToString(r.KemBackupPub) + `",`)
	}
	b.WriteString(`"kemUnlockPub":"` + hex.EncodeToString(r.KemUnlockPub) + `","kind":"` + r.Kind + `","mldsaPub":"` + hex.EncodeToString(r.MldsaPub) + `","uv":"` + r.Uv + `","v":1}`)
	return b.String()
}

func recordHashOf(canonical string) []byte {
	h := sha256.New()
	h.Write([]byte{byte(len(TagCredentialRecord))})
	h.Write([]byte(TagCredentialRecord))
	h.Write([]byte(canonical))
	return h.Sum(nil)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func lowerHex(raw json.RawMessage, n int) ([]byte, bool) {
	var s string
	if json.Unmarshal(raw, &s) != nil || len(s) != 2*n {
		return nil, false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return nil, false
		}
	}
	b, err := hex.DecodeString(s)
	return b, err == nil
}

func str(raw json.RawMessage) (string, bool) {
	var s string
	if raw == nil || json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

var baseKeys = []string{"createdAt", "custody", "edPub", "kemUnlockPub", "kind", "mldsaPub", "uv", "v"}

// ParseRecord parses and validates a record (§27.1): shape, v, kind, the field set, encodings, the public keys.
func ParseRecord(data []byte) (*Record, error) {
	var o map[string]json.RawMessage
	if json.Unmarshal(data, &o) != nil || o == nil {
		return nil, refuse("bad-encoding")
	}
	v, ok := o["v"]
	if !ok {
		return nil, refuse("bad-encoding")
	}
	if string(bytes.TrimSpace(v)) != "1" {
		return nil, &Refusal{Code: "unsupported-version", Got: string(bytes.TrimSpace(v))}
	}
	kind, ok := str(o["kind"])
	if !ok {
		return nil, refuse("bad-encoding")
	}
	if !contains(Kinds, kind) {
		return nil, &Refusal{Code: "unsupported-version", Got: kind}
	}
	want := append([]string{}, baseKeys...)
	if kind != "watch" {
		want = append(want, "kemBackupPub")
	}
	hasCkpt := contains(CheckpointKeyKinds, kind)
	if hasCkpt {
		want = append(want, "checkpointKey")
	}
	sort.Strings(want)
	have := make([]string, 0, len(o))
	for k := range o {
		have = append(have, k)
	}
	sort.Strings(have)
	if strings.Join(have, ",") != strings.Join(want, ",") {
		return nil, refuse("bad-encoding")
	}
	r := &Record{Kind: kind}
	if r.EdPub, ok = lowerHex(o["edPub"], EdPubLen); !ok {
		return nil, refuse("bad-encoding")
	}
	if r.MldsaPub, ok = lowerHex(o["mldsaPub"], MldsaPubLen); !ok {
		return nil, refuse("bad-encoding")
	}
	if r.KemUnlockPub, ok = lowerHex(o["kemUnlockPub"], KemPubLen); !ok {
		return nil, refuse("bad-encoding")
	}
	if kind != "watch" {
		if r.KemBackupPub, ok = lowerHex(o["kemBackupPub"], KemPubLen); !ok {
			return nil, refuse("bad-encoding")
		}
	}
	if r.Custody, ok = str(o["custody"]); !ok || !contains(CustodyOrder, r.Custody) {
		return nil, refuse("bad-encoding")
	}
	if r.Uv, ok = str(o["uv"]); !ok || !contains(UvValues, r.Uv) {
		return nil, refuse("bad-encoding")
	}
	ca := string(bytes.TrimSpace(o["createdAt"]))
	n, err := strconv.ParseInt(ca, 10, 64)
	if err != nil || n < 0 || n > maxSafeInt || strconv.FormatInt(n, 10) != ca {
		return nil, refuse("bad-encoding")
	}
	r.CreatedAt = n
	if hasCkpt {
		var ck map[string]json.RawMessage
		if json.Unmarshal(o["checkpointKey"], &ck) != nil || ck == nil || len(ck) != 2 {
			return nil, refuse("bad-encoding")
		}
		if r.CheckpointEdPub, ok = lowerHex(ck["edPub"], EdPubLen); !ok {
			return nil, refuse("bad-encoding")
		}
		if r.CheckpointMldsaPub, ok = lowerHex(ck["mldsaPub"], MldsaPubLen); !ok {
			return nil, refuse("bad-encoding")
		}
	}
	if !strictPoint(r.EdPub) || !kemKeyOK(r.KemUnlockPub) || (r.KemBackupPub != nil && !kemKeyOK(r.KemBackupPub)) {
		return nil, refuse("bad-public-key")
	}
	if hasCkpt && (!strictPoint(r.CheckpointEdPub) || bytes.Equal(r.CheckpointEdPub, r.EdPub) || bytes.Equal(r.CheckpointMldsaPub, r.MldsaPub)) {
		return nil, refuse("bad-public-key")
	}
	r.CredID = CredentialID(r.EdPub, r.MldsaPub)
	r.RecordHash = recordHashOf(r.CanonicalJSON())
	return r, nil
}

// CustodyMeets reports whether label is at least min (§27.3); unknown labels never meet anything.
func CustodyMeets(label, min string) bool {
	a, b := -1, -1
	for i, c := range CustodyOrder {
		if c == label {
			a = i
		}
		if c == min {
			b = i
		}
	}
	return a >= 0 && b >= 0 && a >= b
}

// ── keys ──────────────────────────────────────────────────────────────────

// L − 1, little endian: a canonical scalar, so [L]P = [L−1]P + P.
var lMinusOne = []byte{
	0xec, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
}

func strictPoint(b []byte) bool {
	if len(b) != 32 {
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

func edVerifyStrict(pub, msg, sig []byte) bool {
	return len(sig) == EdSigLen && strictPoint(pub) && strictPoint(sig[:32]) && ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
}

var x25519Probe = bytes.Repeat([]byte{0x5a}, 32)

func kemKeyOK(pk []byte) bool {
	if len(pk) != KemPubLen {
		return false
	}
	for i := 0; i < 1152; i += 3 {
		b0, b1, b2 := uint16(pk[i]), uint16(pk[i+1]), uint16(pk[i+2])
		if b0|(b1&0x0f)<<8 >= 3329 || (b1>>4)|b2<<4 >= 3329 {
			return false
		}
	}
	_, err := curve25519.X25519(x25519Probe, pk[1184:])
	return err == nil
}

func hybridMessage(pk []byte, purpose string, payload []byte) []byte {
	m := []byte{byte(len(tagHybridSig))}
	m = append(m, tagHybridSig...)
	m = binary.BigEndian.AppendUint16(m, suiteHybridSig)
	m = append(m, pk...)
	m = append(m, byte(len(purpose)))
	m = append(m, purpose...)
	m = binary.BigEndian.AppendUint32(m, uint32(len(payload)))
	return append(m, payload...)
}

// ── signatures (§27.2) ────────────────────────────────────────────────────

// sigShape is §27.2 step 1 plus the wire shape { cred, ed, mldsa }.
func sigShape(sig json.RawMessage) (map[string]json.RawMessage, string, error) {
	var o map[string]json.RawMessage
	if sig == nil || json.Unmarshal(sig, &o) != nil || o == nil {
		return nil, "", refuse("signature-missing")
	}
	empty := func(k string) bool {
		raw, ok := o[k]
		if !ok {
			return true
		}
		s, isStr := str(raw)
		return isStr && s == ""
	}
	if empty("ed") || empty("mldsa") {
		return nil, "", refuse("signature-missing")
	}
	if len(o) != 3 {
		return nil, "", refuse("bad-encoding")
	}
	if _, ok := lowerHex(o["cred"], CredIDLen); !ok {
		return nil, "", refuse("bad-encoding")
	}
	if _, ok := str(o["ed"]); !ok {
		return nil, "", refuse("bad-encoding")
	}
	if _, ok := str(o["mldsa"]); !ok {
		return nil, "", refuse("bad-encoding")
	}
	cred, _ := str(o["cred"])
	return o, cred, nil
}

func half(raw json.RawMessage, n int) ([]byte, error) {
	s, _ := str(raw)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return nil, refuse("bad-encoding")
		}
	}
	if len(s)%2 != 0 {
		return nil, refuse("bad-encoding")
	}
	if len(s) != 2*n {
		return nil, refuse("bad-signature")
	}
	return hex.DecodeString(s)
}

// VerifySignature is §27.2 steps 1 and 3-5 against one credential's keys; sig.cred must be these keys' id
// (else signer-unknown).
func VerifySignature(edPub, mldsaPub []byte, purpose string, payload []byte, sig json.RawMessage) error {
	o, cred, err := sigShape(sig)
	if err != nil {
		return err
	}
	if !strictPoint(edPub) || len(mldsaPub) != MldsaPubLen {
		return refuse("bad-public-key")
	}
	if cred != hex.EncodeToString(CredentialID(edPub, mldsaPub)) {
		return refuse("signer-unknown")
	}
	edSig, err := half(o["ed"], EdSigLen)
	if err != nil {
		return err
	}
	mlSig, err := half(o["mldsa"], MldsaSigLen)
	if err != nil {
		return err
	}
	pk := append(append([]byte{}, edPub...), mldsaPub...)
	m := hybridMessage(pk, purpose, payload)
	edOK := edVerifyStrict(edPub, m, edSig)
	var mpk mldsa65.PublicKey
	var raw [mldsa65.PublicKeySize]byte
	copy(raw[:], mldsaPub)
	mpk.Unpack(&raw)
	mlOK := mldsa65.Verify(&mpk, m, []byte(tagHybridSig), mlSig)
	switch {
	case edOK && mlOK:
		return nil
	case edOK || mlOK:
		return refuse("mixed-credential")
	default:
		return refuse("bad-signature")
	}
}

// VerifySignatureAmong is §27.2 in full: known are the credentials of the state used for the check.
func VerifySignatureAmong(known []*Record, purpose string, payload []byte, sig json.RawMessage) error {
	_, cred, err := sigShape(sig)
	if err != nil {
		return err
	}
	for _, r := range known {
		if hex.EncodeToString(r.CredID) == cred {
			return VerifySignature(r.EdPub, r.MldsaPub, purpose, payload, sig)
		}
	}
	return refuse("signer-unknown")
}

// VerifyCheckpointKeySignature verifies a bare { ed, mldsa } under the record's checkpoint key (§27.1, §28.7, the
// enrolment popCheckpoint); signer-unknown when the record has none.
func VerifyCheckpointKeySignature(r *Record, purpose string, payload []byte, sig json.RawMessage) error {
	if r.CheckpointEdPub == nil {
		return refuse("signer-unknown")
	}
	var o map[string]json.RawMessage
	if sig == nil || json.Unmarshal(sig, &o) != nil || o == nil {
		return refuse("signature-missing")
	}
	ed, edStr := str(o["ed"])
	ml, mlStr := str(o["mldsa"])
	if o["ed"] == nil || o["mldsa"] == nil || (edStr && ed == "") || (mlStr && ml == "") {
		return refuse("signature-missing")
	}
	if !edStr || !mlStr {
		return refuse("bad-encoding")
	}
	full, _ := json.Marshal(map[string]string{"cred": hex.EncodeToString(CredentialID(r.CheckpointEdPub, r.CheckpointMldsaPub)), "ed": ed, "mldsa": ml})
	return VerifySignature(r.CheckpointEdPub, r.CheckpointMldsaPub, purpose, payload, full)
}

// ── proof of possession (§27.4) ───────────────────────────────────────────

// PopStatement is flagship/enrol-pop/v1|<accountId>|<credId>|<recordHash>|<challenge>|<transcript or none>.
func PopStatement(accountID, credID, recordHash, challenge, transcript []byte) string {
	t := "none"
	if transcript != nil {
		t = hex.EncodeToString(transcript)
	}
	return strings.Join([]string{TagEnrolPop, hex.EncodeToString(accountID), hex.EncodeToString(credID), hex.EncodeToString(recordHash), hex.EncodeToString(challenge), t}, "|")
}

// KemConfirm is HMAC-SHA256(confKey, "flagship/enrol-kem-confirm/v1|" ‖ recordHash), confKey from HKDF-SHA256.
func KemConfirm(accountID, credID, challenge, recordHash, ssU, ssB []byte) []byte {
	ikm := append(append([]byte{}, ssU...), ssB...)
	info := append(append(append([]byte{}, accountID...), credID...), challenge...)
	confKey := make([]byte, 32)
	if _, err := hkdf.New(sha256.New, ikm, []byte(TagEnrolKemConfirm), info).Read(confKey); err != nil {
		return nil
	}
	mac := hmac.New(sha256.New, confKey)
	mac.Write([]byte(TagEnrolKemConfirm + "|"))
	mac.Write(recordHash)
	for i := range confKey {
		confKey[i] = 0
	}
	for i := range ikm {
		ikm[i] = 0
	}
	return mac.Sum(nil)
}

// VerifyEnrolmentProof is the approver's §27.4 step 3. ssB is nil when the record has no backup key; popCheckpoint
// (the checkpoint key's { ed, mldsa } over the same statement) is required exactly when the record has a checkpoint key.
func VerifyEnrolmentProof(r *Record, accountID, challenge, transcript, ssU, ssB []byte, pop, popCheckpoint json.RawMessage, confirm []byte) error {
	if (r.KemBackupPub == nil) != (ssB == nil) {
		return refuse("kem-confirm-failed")
	}
	st := PopStatement(accountID, r.CredID, r.RecordHash, challenge, transcript)
	if err := VerifySignature(r.EdPub, r.MldsaPub, TagEnrolPop, []byte(st), pop); err != nil {
		if c := Code(err); c == "signature-missing" || c == "bad-encoding" {
			return err
		}
		return refuse("pop-bad-signature")
	}
	if (r.CheckpointEdPub == nil) != (popCheckpoint == nil) {
		return refuse("pop-bad-signature")
	}
	if r.CheckpointEdPub != nil && VerifyCheckpointKeySignature(r, TagEnrolPop, []byte(st), popCheckpoint) != nil {
		return refuse("pop-bad-signature")
	}
	want := KemConfirm(accountID, r.CredID, challenge, r.RecordHash, ssU, ssB)
	if len(want) != 32 || subtle.ConstantTimeCompare(want, confirm) != 1 {
		return refuse("kem-confirm-failed")
	}
	return nil
}
