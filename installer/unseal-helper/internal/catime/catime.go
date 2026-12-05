// Package catime verifies .com's CA-signed time for the boot client (pq-suites.md §17, §30), a port of
// rust/crates/flagship-crypto/src/ca_time.rs (TS verifySignedTime over caTrustChainFromFolder, with caKeyPq.ts).
//
// The answer to POST /api/time counts only when its key is a CA key the baked maintainer pin authorizes at the
// answer's own time, through a lease whose PQ companion verifies under a ca-track key the baked CA lease pin names,
// and the CA's hybrid signature over the same bytes verifies under a CA key that holder named. The chain comes from
// /boot/flagship-ca-trust.json; the pins, not the file, are the trust root.
//
// Vectors: packages/protocol/test-vectors/boot-ca-time/vectors.json.
package catime

import (
	"crypto/sha256"
	"sort"
	"strconv"
	"strings"

	"github.com/flagship/installer/unseal-helper/internal/unseal"
)

const (
	tagSignedTime           = "flagship/signed-time/v1"
	tagCaLeaseV2            = "flagship/ca-lease/v2"
	tagCaKeyPq              = "flagship/ca-key-pq/v1"
	caLeasePqBindingSubject = "flagship-ca-track"
	caKeyBindingSubject     = "flagship-ca"
	hybridSuite             = "hybrid-ed25519-mldsa65/v1"
	// BootCaTrustFile is the daemon's copy of the ca-track snapshot on /boot:
	// {v:1, mandates, endorsements, pqBindings, pqEndorsements}.
	BootCaTrustFile = "flagship-ca-trust.json"
)

// LeasePqPin is TS CaLeasePqPin.
type LeasePqPin struct {
	KeyIDs       []string
	LegacyLeases []string
}

// BakedLeasePqPin is TS CA_LEASE_PQ_PIN (caLeasePq.ts); the vectors' bakedPins must match.
func BakedLeasePqPin() LeasePqPin {
	return LeasePqPin{
		KeyIDs: []string{"1c07f1ffe8e6e8b89d8b8c8c14544d6f065decfa67ea76ec50c30fadaadb9434"},
		LegacyLeases: []string{
			"05992604e11f53b3ede67ac98c089faa8b45e23b6f543fdba1927a08df29f57f",
			"38d5ebb0d6ebf7742416076366ce3ef50c02273f91515224b2937c56e958c278",
			"6f11e97e0ce6fc6e77edf2aa2676c08fa2d73424803b5900cc22479194f4a363",
			"a1606216cf39cccc9d02e2d22d74874037da59f137bb065e55c9f6d9937f14a4",
		},
	}
}

func (p *LeasePqPin) configured() bool { return len(p.KeyIDs) > 0 }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if eqIgnoreASCIICase(x, s) {
			return true
		}
	}
	return false
}

type caTrustBundle struct {
	mandates, endorsements, pqBindings, pqEndorsements []any
}

// bundleFromValue: anything but {v:1, …} with the four arrays is an empty snapshot, which authorizes no key.
func bundleFromValue(v any) caTrustBundle {
	if n, ok := u64Field(v, "v"); !ok || n != 1 {
		return caTrustBundle{}
	}
	m, ok1 := arrField(v, "mandates")
	e, ok2 := arrField(v, "endorsements")
	b, ok3 := arrField(v, "pqBindings")
	c, ok4 := arrField(v, "pqEndorsements")
	if !(ok1 && ok2 && ok3 && ok4) {
		return caTrustBundle{}
	}
	return caTrustBundle{m, e, b, c}
}

func (t *caTrustBundle) authorizedCaKeys(mandatePin string, pin *LeasePqPin, now uint64) []string {
	if mandatePin == "" {
		return nil
	}
	chain := verifyMandateChainFromPin(mandatePin, t.mandates)
	leases := gateCaLeasesPq(t.endorsements, t.pqBindings, t.pqEndorsements, pin, now)
	return authorizedCaKeys(leases, chain, int64(now))
}

func sigHex(s string) bool {
	if s == "" || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isLowerHexByte(s[i]) {
			return false
		}
	}
	return true
}

// bindingWireOf is TS pqKeyBindingFromWire's shape check: exactly the seven fields.
func bindingWireOf(v any) (*bindingWire, bool) {
	o, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	keys := make([]string, 0, len(o))
	for k := range o {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != "ed25519PubHex,issuedAt,mldsaPubHex,role,signature,subjectId,v" {
		return nil, false
	}
	ver, ok := asU64(o["v"])
	if !ok || (ver != 1 && ver != 2) {
		return nil, false
	}
	w := &bindingWire{version: ver}
	var oks [5]bool
	w.role, oks[0] = strOf(o["role"])
	w.subjectID, oks[1] = strOf(o["subjectId"])
	w.edHex, oks[2] = strOf(o["ed25519PubHex"])
	w.mldsaHex, oks[3] = strOf(o["mldsaPubHex"])
	w.sigHex, oks[4] = strOf(o["signature"])
	for _, b := range oks {
		if !b {
			return nil, false
		}
	}
	if w.issuedAt, ok = safeUint(o["issuedAt"], true); !ok {
		return nil, false
	}
	return w, true
}

func keyIDHex(pk []byte) string {
	return hexLower(unseal.PqKeyID(unseal.SuiteHybridSig, pk))
}

func wireKeyID(w *bindingWire) (string, bool) {
	pk, ok := parseLowerHex(w.edHex+w.mldsaHex, 0, 1<<16)
	// Rust saturates the u16 length at 0xffff where PqKeyID wraps; no such key can match a pinned id either way.
	if !ok || len(pk) > 0xffff {
		return "", false
	}
	return keyIDHex(pk), true
}

type keyedBinding struct {
	id string
	b  *verifiedBinding
}

// caTrackBindings is TS caTrackBindings: the ca-track holder's verified hybrid keys the pin names, by key id.
func caTrackBindings(wires []any, pin *LeasePqPin, now uint64) []keyedBinding {
	var out []keyedBinding
	for _, raw := range wires {
		w, ok := bindingWireOf(raw)
		if !ok {
			continue
		}
		id, ok := wireKeyID(w)
		if !ok || !contains(pin.KeyIDs, id) {
			continue
		}
		b, code := verifyBinding(w, &expectation{role: roleReleaseKey, subjectID: caLeasePqBindingSubject, edHex: w.edHex, now: now})
		if code != "" {
			continue
		}
		id = keyIDHex(b.hybridKey)
		kept := out[:0]
		for _, kb := range out {
			if kb.id != id {
				kept = append(kept, kb)
			}
		}
		out = append(kept, keyedBinding{id, b})
	}
	return out
}

func findBinding(list []keyedBinding, id string) *verifiedBinding {
	for _, kb := range list {
		if kb.id == id {
			return kb.b
		}
	}
	return nil
}

func caLeaseV1Digest(e any) (string, bool) {
	c, ok := caEndorsementCanonical(e)
	if !ok {
		return "", false
	}
	d := sha256.Sum256([]byte(c))
	return hexLower(d[:]), true
}

func companionVerifies(e any, digest string, wire any, bindings []keyedBinding) bool {
	is := func(k, want string) bool { s, ok := strField(wire, k); return ok && s == want }
	id, idOK := strField(e, "endorsementId")
	if !is("kind", "CaEndorsementPq") || !idOK || !is("endorsementId", id) || !is("v1Digest", digest) || !is("suite", hybridSuite) {
		return false
	}
	if v, ok := u64Field(wire, "version"); !ok || v != 2 {
		return false
	}
	kid, ok1 := strField(wire, "keyId")
	sigStr, ok2 := strField(wire, "signature")
	if !ok1 || !ok2 || !lowerHex(kid, 64) || !sigHex(sigStr) {
		return false
	}
	b := findBinding(bindings, kid)
	if b == nil {
		return false
	}
	signedBy, _ := strField(e, "signedBy")
	signedBy = asciiLower(signedBy)
	if hexLower(b.edPub) != signedBy {
		return false
	}
	sig, ok := parseLowerHex(sigStr, 0, 1<<16)
	if !ok {
		return false
	}
	msg := strings.Join([]string{tagCaLeaseV2, id, digest, signedBy, kid}, "|")
	return hybridVerify(b.hybridKey, tagCaLeaseV2, []byte(msg), sig)
}

// gateCaLeasesPq is TS gateCaLeasesPq(...).accepted: without a pin every lease passes; with one a lease counts only
// with a verified companion, or when its v1 digest is in legacyLeases.
func gateCaLeasesPq(leases, bindings, companions []any, pin *LeasePqPin, now uint64) []any {
	if !pin.configured() {
		return leases
	}
	verified := caTrackBindings(bindings, pin, now)
	var out []any
	for _, e := range leases {
		digest, ok := caLeaseV1Digest(e)
		if !ok {
			continue
		}
		if contains(pin.LegacyLeases, digest) {
			out = append(out, e)
			continue
		}
		id, idOK := get(e, "endorsementId")
		for _, c := range companions {
			cid, cOK := get(c, "endorsementId")
			if sameValue(cid, cOK, id, idOK) && companionVerifies(e, digest, c, verified) {
				out = append(out, e)
				break
			}
		}
	}
	return out
}

// verifyCaKeyPq is TS verifyCaKeyPq: the CA's verified hybrid key, or the refusal code.
func verifyCaKeyPq(wire any, present bool, authorized []string, holderBindings []any, now uint64, pin *LeasePqPin) (*verifiedBinding, string) {
	if !pin.configured() {
		return nil, "ca-pq-pin-unconfigured"
	}
	if !present || !isObject(wire) {
		return nil, "ca-pq-malformed"
	}
	sigStr, sigOK := strField(wire, "signature")
	kind, kindOK := strField(wire, "kind")
	ver, verOK := u64Field(wire, "version")
	if !kindOK || kind != "CaKeyPq" || !verOK || ver != 1 || !sigOK || !sigHex(sigStr) {
		return nil, "ca-pq-malformed"
	}
	caEd, ok1 := strField(wire, "caEd25519PubHex")
	caKid, ok2 := strField(wire, "caKeyId")
	holderKid, ok3 := strField(wire, "holderKeyId")
	ia, iaOK := get(wire, "issuedAt")
	issuedAt, ok4 := safeUint(ia, iaOK)
	if !(ok1 && lowerHex(caEd, 64) && ok2 && lowerHex(caKid, 64) && ok3 && lowerHex(holderKid, 64) && ok4) {
		return nil, "ca-pq-malformed"
	}
	if !containsFold(authorized, caEd) {
		return nil, "ca-pq-not-authorized"
	}
	var binding *verifiedBinding
	if raw, ok := get(wire, "binding"); ok {
		if bw, ok := bindingWireOf(raw); ok {
			b, code := verifyBinding(bw, &expectation{role: roleCaKey, subjectID: caKeyBindingSubject, edHex: caEd, now: now})
			if code == "" {
				binding = b
			}
		}
	}
	if binding == nil {
		return nil, "ca-pq-binding"
	}
	if keyIDHex(binding.hybridKey) != caKid {
		return nil, "ca-pq-key-mismatch"
	}
	holder := findBinding(caTrackBindings(holderBindings, pin, now), holderKid)
	if holder == nil {
		return nil, "ca-pq-holder-unknown"
	}
	st := strings.Join([]string{tagCaKeyPq, caEd, caKid, holderKid, strconv.FormatUint(issuedAt, 10)}, "|")
	sig, ok := parseLowerHex(sigStr, 0, 1<<16)
	if !ok || !hybridVerify(holder.hybridKey, tagCaKeyPq, []byte(st), sig) {
		return nil, "ca-pq-statement"
	}
	return binding, ""
}

// caTimePq is TS caTimePqRefusal: "" when the CA's hybrid half over message verifies under a CA key the holder named
// and that key is keyHex.
func caTimePq(pq any, present bool, message []byte, purpose, keyHex string, at uint64, authorized []string, holderBindings []any, pin *LeasePqPin) string {
	if !present || !isObject(pq) {
		return "pq-required"
	}
	sig, ok := strField(pq, "signature")
	if !ok || !sigHex(sig) {
		return "pq-required"
	}
	caPq, caPqOK := get(pq, "caPq")
	binding, code := verifyCaKeyPq(caPq, caPqOK, authorized, holderBindings, at, pin)
	if code != "" {
		return code
	}
	ed := hexLower(binding.edPub)
	if verifyCriticalSignature(message, purpose, hybridSuite, sig, ed, binding) != "" {
		return "ca-pq-signature"
	}
	if !eqIgnoreASCIICase(ed, keyHex) {
		return "ca-pq-not-authorized"
	}
	return ""
}

// VerifySignedTime is TS verifySignedTime with the chain from bundle: the authenticated time (ms) of .com's answer
// (wire, the JSON of POST /api/time) to nonceHex, or 0 and the refusal code (malformed, nonce, key-not-authorized,
// signature, pq-required, ca-pq-*). A wire that is not JSON is malformed; a bundle that is not JSON is an empty
// snapshot.
func VerifySignedTime(wire, bundle []byte, nonceHex, mandatePin string, pin LeasePqPin) (uint64, string) {
	w, ok := parseJSON(wire)
	if !ok || !isObject(w) {
		return 0, "malformed"
	}
	nonce, ok1 := strField(w, "nonce")
	t, ok2 := get(w, "timeMs")
	key, ok3 := strField(w, "keyHex")
	sig, ok4 := strField(w, "signature")
	if !(ok1 && ok2 && isNumber(t) && ok3 && ok4) {
		return 0, "malformed"
	}
	time, ok := safeUint(t, true)
	if !ok || time == 0 || !lowerHex(key, 64) || !lowerHex(sig, 128) {
		return 0, "malformed"
	}
	if nonce != nonceHex {
		return 0, "nonce"
	}
	var tb caTrustBundle
	if bv, ok := parseJSON(bundle); ok {
		tb = bundleFromValue(bv)
	}
	keys := tb.authorizedCaKeys(mandatePin, &pin, time)
	if !containsFold(keys, key) {
		return 0, "key-not-authorized"
	}
	if !lowerHex(nonceHex, 64) {
		return 0, "signature"
	}
	msg := tagSignedTime + "|" + nonceHex + "|" + strconv.FormatUint(time, 10)
	if !ed25519VerifyHex(msg, sig, key) {
		return 0, "signature"
	}
	pq, pqOK := get(w, "pq")
	if code := caTimePq(pq, pqOK, []byte(msg), tagSignedTime, key, time, keys, tb.pqBindings, &pin); code != "" {
		return 0, code
	}
	return time, ""
}
