// Package authstate is the premount's reader of the /boot unlock projection
// (pq-suites.md §30.3, written by keyd from the accepted flagship/auth-state/v1
// head, §28.6): version, encoding, the STK hybrid signature, then the floor.
// Port of verifyUnlockProjection in packages/protocol/src/authState.ts; vectors
// packages/protocol/test-vectors/auth-state (kind "projection"). Clean cutover
// (§26.1): one version; any other is refused with unsupported-version.
package authstate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/flagship/installer/unseal-helper/internal/credential"
	"github.com/flagship/installer/unseal-helper/internal/unseal"
)

// TagUnlockAuthority is the STK signature purpose of the projection.
const TagUnlockAuthority = "flagship/unlock-authority/v1"

const maxSafe = 9007199254740991

// Error carries a §26.5 refusal code; Got names the version received.
type Error struct {
	Code string
	Got  string
}

func (e *Error) Error() string { return "auth-state: " + e.Code }

func refuse(code string) error { return &Error{Code: code} }

// Code returns the refusal code of err, or "" when err is not one.
func Code(err error) string {
	if e, ok := err.(*Error); ok {
		return e.Code
	}
	return ""
}

// Unlocker is one row of the projection; HasExpiry says whether ExpiresAt was present.
type Unlocker struct {
	ID, EdPub, MldsaPub, Perm string
	ExpiresAt                 uint64
	HasExpiry                 bool
}

// RecoveryAuthority is one admin person's recovery authority key (§30.3 R2).
type RecoveryAuthority struct {
	Person, ID, EdPub, MldsaPub string
}

// Projection is a verified projection body.
type Projection struct {
	AccountID, ServerID, StateHash, ShareID string
	Version, ShareGen, IssuedAt             uint64
	UnlockMode                              string
	Unlockers                               []Unlocker
	RecoveryAuthorities                     []RecoveryAuthority
}

// ActiveUnlockers is §30.3 R2 "Expiry at boot": the rows still usable at bootNow
// (a row with expiresAt <= bootNow is absent).
func (p *Projection) ActiveUnlockers(bootNow uint64) []Unlocker {
	out := []Unlocker{}
	for _, u := range p.Unlockers {
		if !u.HasExpiry || u.ExpiresAt > bootNow {
			out = append(out, u)
		}
	}
	return out
}

func decode(b []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, refuse("bad-encoding")
	}
	if d.More() {
		return nil, refuse("bad-encoding")
	}
	return v, nil
}

func lowerHex(v any, n int) (string, bool) {
	s, ok := v.(string)
	if !ok || len(s)%2 != 0 || (n >= 0 && len(s) != 2*n) {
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

func safeInt(v any, min uint64) (uint64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	u, err := strconv.ParseUint(n.String(), 10, 64)
	if err != nil || u > maxSafe || u < min {
		return 0, false
	}
	return u, true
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

func utf16Less(a, b string) bool {
	x, y := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return len(x) < len(y)
}

func jsonString(s string, out *strings.Builder) {
	out.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			out.WriteString(`\"`)
		case r == '\\':
			out.WriteString(`\\`)
		case r == '\b':
			out.WriteString(`\b`)
		case r == '\f':
			out.WriteString(`\f`)
		case r == '\n':
			out.WriteString(`\n`)
		case r == '\r':
			out.WriteString(`\r`)
		case r == '\t':
			out.WriteString(`\t`)
		case r < 0x20:
			fmt.Fprintf(out, `\u%04x`, r)
		default:
			out.WriteRune(r)
		}
	}
	out.WriteByte('"')
}

// CanonicalJSON is canonicalJson of webEnvelope.ts (§26.2) over a value decoded with UseNumber.
func CanonicalJSON(v any) (string, error) {
	var out strings.Builder
	if err := writeCanonical(v, &out); err != nil {
		return "", err
	}
	return out.String(), nil
}

func writeCanonical(v any, out *strings.Builder) error {
	switch x := v.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		if x {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case json.Number:
		i, err := strconv.ParseInt(x.String(), 10, 64)
		if err != nil || i > maxSafe || i < -maxSafe {
			return refuse("bad-encoding")
		}
		out.WriteString(strconv.FormatInt(i, 10))
	case string:
		jsonString(x, out)
	case []any:
		out.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := writeCanonical(e, out); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		out.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				out.WriteByte(',')
			}
			jsonString(k, out)
			out.WriteByte(':')
			if err := writeCanonical(x[k], out); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	default:
		return refuse("bad-encoding")
	}
	return nil
}

// CredentialID is §26.2's credId over hex keys.
func CredentialID(edPub, mldsaPub []byte) string {
	h := sha256.New()
	h.Write([]byte("flagship/credential-id/v1"))
	h.Write(edPub)
	h.Write(mldsaPub)
	return hex.EncodeToString(h.Sum(nil))
}

func hasOnly(o map[string]any, required []string, optional ...string) bool {
	for _, k := range required {
		if _, ok := o[k]; !ok {
			return false
		}
	}
	for k := range o {
		found := false
		for _, r := range required {
			found = found || r == k
		}
		for _, r := range optional {
			found = found || r == k
		}
		if !found {
			return false
		}
	}
	return true
}

// keys checks id, edPub, mldsaPub and the credId binding of a key object.
func keys(o map[string]any) (id, ed, ml string, ok bool) {
	id, ok1 := lowerHex(o["id"], 32)
	ed, ok2 := lowerHex(o["edPub"], 32)
	ml, ok3 := lowerHex(o["mldsaPub"], 1952)
	if !ok1 || !ok2 || !ok3 {
		return "", "", "", false
	}
	edb, _ := hex.DecodeString(ed)
	mlb, _ := hex.DecodeString(ml)
	if CredentialID(edb, mlb) != id {
		return "", "", "", false
	}
	return id, ed, ml, true
}

func unlockerRow(v any) (Unlocker, bool) {
	var u Unlocker
	o, ok := v.(map[string]any)
	if !ok || !hasOnly(o, []string{"id", "edPub", "mldsaPub", "perm"}, "expiresAt") {
		return u, false
	}
	u.Perm, _ = o["perm"].(string)
	if u.Perm != "unlock" && u.Perm != "restore-unlock" && u.Perm != "lease" {
		return u, false
	}
	if e, present := o["expiresAt"]; present {
		if u.ExpiresAt, ok = safeInt(e, 0); !ok {
			return u, false
		}
		u.HasExpiry = true
	}
	u.ID, u.EdPub, u.MldsaPub, ok = keys(o)
	return u, ok
}

func authorityRow(v any) (RecoveryAuthority, bool) {
	var a RecoveryAuthority
	o, ok := v.(map[string]any)
	if !ok || !exactKeys(o, "id", "edPub", "mldsaPub", "person") {
		return a, false
	}
	id, ed, ml, ok := keys(o)
	if !ok {
		return a, false
	}
	person, ok := lowerHex(o["person"], 16)
	if !ok {
		return a, false
	}
	return RecoveryAuthority{Person: person, ID: id, EdPub: ed, MldsaPub: ml}, true
}

// VerifyUnlockProjection checks /boot/flagship-unlock-authority (JSON bytes)
// under the STK hybrid public key (1984 bytes) and the floor.
func VerifyUnlockProjection(file []byte, stkPub []byte, floor uint64) (*Projection, error) {
	if credential.HasDuplicateMember(file) {
		return nil, refuse("bad-encoding")
	}
	v, err := decode(file)
	if err != nil {
		return nil, err
	}
	return VerifyUnlockProjectionValue(v, stkPub, floor)
}

// VerifyUnlockProjectionValue is VerifyUnlockProjection over a decoded value (UseNumber).
func VerifyUnlockProjectionValue(v any, stkPub []byte, floor uint64) (*Projection, error) {
	f, ok := v.(map[string]any)
	if !ok {
		return nil, refuse("bad-encoding")
	}
	b, ok := f["body"].(map[string]any)
	if !ok {
		return nil, refuse("bad-encoding")
	}
	if n, ok := b["v"].(json.Number); !ok || n.String() != "1" {
		got := "undefined"
		if b["v"] != nil {
			got = fmt.Sprint(b["v"])
		}
		return nil, &Error{Code: "unsupported-version", Got: got}
	}
	if !exactKeys(f, "body", "sig") ||
		!exactKeys(b, "v", "accountId", "serverId", "version", "stateHash", "shareGen", "shareId", "issuedAt", "unlockMode", "unlockers", "recoveryAuthorities") {
		return nil, refuse("bad-encoding")
	}
	p := &Projection{}
	var oks [7]bool
	p.AccountID, oks[0] = lowerHex(b["accountId"], 16)
	p.ServerID, oks[1] = lowerHex(b["serverId"], 32)
	p.Version, oks[2] = safeInt(b["version"], 1)
	p.StateHash, oks[3] = lowerHex(b["stateHash"], 32)
	p.ShareGen, oks[4] = safeInt(b["shareGen"], 1)
	p.ShareID, oks[5] = lowerHex(b["shareId"], 16)
	p.IssuedAt, oks[6] = safeInt(b["issuedAt"], 0)
	for _, ok := range oks {
		if !ok {
			return nil, refuse("bad-encoding")
		}
	}
	rows, ok1 := b["unlockers"].([]any)
	p.UnlockMode, _ = b["unlockMode"].(string)
	auths, ok2 := b["recoveryAuthorities"].([]any)
	if !ok1 || !ok2 || (p.UnlockMode != "approve" && p.UnlockMode != "lease") {
		return nil, refuse("bad-encoding")
	}
	p.RecoveryAuthorities = []RecoveryAuthority{}
	for i, r := range auths {
		a, ok := authorityRow(r)
		if !ok || (i > 0 && !utf16Less(p.RecoveryAuthorities[i-1].Person, a.Person)) {
			return nil, refuse("bad-encoding")
		}
		p.RecoveryAuthorities = append(p.RecoveryAuthorities, a)
	}
	prev := ""
	p.Unlockers = []Unlocker{}
	for i, r := range rows {
		u, ok := unlockerRow(r)
		if !ok {
			return nil, refuse("bad-encoding")
		}
		k := u.ID + "\x00" + u.Perm
		if i > 0 && !utf16Less(prev, k) {
			return nil, refuse("bad-encoding")
		}
		prev = k
		p.Unlockers = append(p.Unlockers, u)
	}
	sigHex, ok := lowerHex(f["sig"], 3373)
	if !ok {
		return nil, refuse("bad-signature")
	}
	payload, err := CanonicalJSON(b)
	if err != nil {
		return nil, err
	}
	sig, _ := hex.DecodeString(sigHex)
	if !unseal.HybridVerify(stkPub, TagUnlockAuthority, []byte(payload), sig) {
		return nil, refuse("bad-signature")
	}
	if p.Version < floor {
		return nil, refuse("unlock-below-floor")
	}
	return p, nil
}
