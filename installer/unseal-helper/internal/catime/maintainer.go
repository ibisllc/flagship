package catime

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
)

// The maintainers ca-track chain and its CA leases, ported from rust/crates/flagship-crypto/src/maintainer_ca.rs
// (TS @ibisllc/maintainers verifyMandateChainFromPin, currentAuthority, authorizedCaKeys, mandatePinHash).

// BakedMandatePin is MAINTAINER_PINNED_MANDATE_HASH: the committed ca ORIGIN mandate.
const BakedMandatePin = "5016749377de07fd3296e8207539bbe52b40fb58f971d946f4cc8990c7e801ae"

const caLeaseSkewMs int64 = 5 * 60 * 1000

func floorDiv(a, b int64) int64 {
	q := a / b
	if (a%b != 0) && ((a < 0) != (b < 0)) {
		q--
	}
	return q
}

// parseIsoMs reads YYYY-MM-DDTHH:MM:SS[.sss]Z as Unix ms.
func parseIsoMs(s string) (int64, bool) {
	b := []byte(s)
	digits := func(from, n int) (int64, bool) {
		if from+n > len(b) {
			return 0, false
		}
		var v int64
		for _, c := range b[from : from+n] {
			if c < '0' || c > '9' {
				return 0, false
			}
			v = v*10 + int64(c-'0')
		}
		return v, true
	}
	sep := func(at int, c byte) bool { return at < len(b) && b[at] == c }
	if !(sep(4, '-') && sep(7, '-') && sep(10, 'T') && sep(13, ':') && sep(16, ':')) {
		return 0, false
	}
	y, ok1 := digits(0, 4)
	mo, ok2 := digits(5, 2)
	d, ok3 := digits(8, 2)
	h, ok4 := digits(11, 2)
	mi, ok5 := digits(14, 2)
	se, ok6 := digits(17, 2)
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6) {
		return 0, false
	}
	var ms int64
	switch {
	case sep(19, 'Z') && len(b) == 20:
	case sep(19, '.') && len(b) == 24 && b[23] == 'Z':
		v, ok := digits(20, 3)
		if !ok {
			return 0, false
		}
		ms = v
	default:
		return 0, false
	}
	if mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || se > 59 {
		return 0, false
	}
	if mo <= 2 {
		y--
	}
	era := floorDiv(y, 400)
	yoe := y - era*400
	mp := mo + 9
	if mo > 2 {
		mp = mo - 3
	}
	doy := (153*mp+2)/5 + d - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	days := era*146097 + doe - 719468
	return days*86400000 + h*3600000 + mi*60000 + se*1000 + ms, true
}

func isLowerHexByte(c byte) bool { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') }

func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isLowerHexByte(s[i]) {
			return false
		}
	}
	return true
}

func fieldOK(s string) bool {
	for _, c := range s {
		if c == '|' || c <= 0x1f || c == 0x7f {
			return false
		}
	}
	return true
}

func uintField(v any, k string) (string, bool) {
	x, ok := get(v, k)
	n, ok := safeUint(x, ok)
	if !ok {
		return "", false
	}
	return strconv.FormatUint(n, 10), true
}

func mandateCanonical(m any) (string, bool) {
	if k, ok := strField(m, "kind"); !ok || k != "Mandate" {
		return "", false
	}
	if v, ok := u64Field(m, "version"); !ok || v != 1 {
		return "", false
	}
	text := func(k string) (string, bool) {
		s, ok := strField(m, k)
		return s, ok && fieldOK(s)
	}
	mandateID, ok1 := text("mandateId")
	track, ok2 := text("track")
	holder, ok3 := strField(m, "holder")
	issuedAt, ok4 := text("issuedAt")
	expiresAt, ok5 := text("expiresAt")
	if !(ok1 && ok2 && ok3 && lowerHex(holder, 64) && ok4 && ok5) {
		return "", false
	}
	succ, ok := arrField(m, "successors")
	if !ok {
		return "", false
	}
	successors := make([]string, 0, len(succ))
	for _, x := range succ {
		s, ok := strOf(x)
		if !ok || !lowerHex(s, 64) {
			return "", false
		}
		successors = append(successors, s)
	}
	rule, ok := get(m, "approvalRule")
	if !ok {
		return "", false
	}
	if k, ok := strField(rule, "kind"); !ok || k != "threshold" {
		return "", false
	}
	threshold, ok1 := uintField(rule, "threshold")
	minSucc, ok2 := uintField(m, "minSuccessors")
	maxDur, ok3 := uintField(m, "maxDurationSeconds")
	defDur, ok4 := uintField(m, "defaultDurationSeconds")
	if !(ok1 && ok2 && ok3 && ok4) {
		return "", false
	}
	project, hasProject := get(m, "project")
	if project == nil {
		hasProject = false
	}
	pfield := func(k string) (string, bool) {
		if !hasProject {
			return "", true
		}
		x, ok := get(project, k)
		if !ok || x == nil {
			return "", true
		}
		s, ok := strOf(x)
		return s, ok && fieldOK(s)
	}
	var tracks []string
	if hasProject {
		if t, ok := get(project, "tracks"); ok && t != nil {
			arr, ok := t.([]any)
			if !ok {
				return "", false
			}
			for _, x := range arr {
				s, ok := strOf(x)
				if !ok || !fieldOK(s) || strings.Contains(s, ",") {
					return "", false
				}
				tracks = append(tracks, s)
			}
		}
	}
	name, ok1 := pfield("name")
	contact, ok2 := pfield("contact")
	homepage, ok3 := pfield("homepage")
	signedBy, ok4 := strField(m, "signedBy")
	if !(ok1 && ok2 && ok3 && ok4 && lowerHex(signedBy, 64)) {
		return "", false
	}
	return strings.Join([]string{
		"maintainers/mandate/v1", mandateID, track, holder, issuedAt, expiresAt,
		strings.Join(successors, ","), threshold, minSucc, maxDur, defDur,
		name, contact, homepage, strings.Join(tracks, ","), signedBy,
	}, "|"), true
}

func mandatePinHash(m any) (string, bool) {
	c, ok := mandateCanonical(m)
	if !ok {
		return "", false
	}
	d := sha256.Sum256([]byte(c))
	return hex.EncodeToString(d[:]), true
}

func caEndorsementCanonical(e any) (string, bool) {
	caPubkey, ok1 := strField(e, "caPubkey")
	signedBy, ok2 := strField(e, "signedBy")
	if !(ok1 && lowerHex(caPubkey, 64) && ok2 && lowerHex(signedBy, 64)) {
		return "", false
	}
	parts := []string{"maintainers/ca-endorsement/v1"}
	for _, k := range []string{"endorsementId", "track", "", "scope", "notBefore", "notAfter", "issuedAt"} {
		if k == "" {
			parts = append(parts, caPubkey)
			continue
		}
		s, ok := strField(e, k)
		if !ok || !fieldOK(s) {
			return "", false
		}
		parts = append(parts, s)
	}
	return strings.Join(append(parts, signedBy), "|"), true
}

type sigPair struct{ pubkey, sig string }

func sigs(v any) ([]sigPair, bool) {
	arr, ok := arrField(v, "signatures")
	if !ok {
		return nil, false
	}
	out := make([]sigPair, 0, len(arr))
	for _, s := range arr {
		p, ok1 := strField(s, "pubkey")
		g, ok2 := strField(s, "sig")
		if !ok1 || !ok2 {
			return nil, false
		}
		out = append(out, sigPair{p, g})
	}
	return out, true
}

func allSignaturesValid(m any) bool {
	b, ok1 := mandateCanonical(m)
	list, ok2 := sigs(m)
	if !ok1 || !ok2 || len(list) == 0 {
		return false
	}
	for _, s := range list {
		if !ed25519VerifyHex(b, s.sig, s.pubkey) {
			return false
		}
	}
	return true
}

func mandateShape(m any) bool {
	if k, ok := strField(m, "kind"); !ok || k != "Mandate" {
		return false
	}
	if v, ok := u64Field(m, "version"); !ok || v != 1 {
		return false
	}
	for _, k := range []string{"mandateId", "track", "holder", "issuedAt", "expiresAt", "signedBy"} {
		if _, ok := strField(m, k); !ok {
			return false
		}
	}
	x, ok := get(m, "successors")
	if !ok || !isArray(x) {
		return false
	}
	if x, ok = get(m, "approvalRule"); !ok || !isObject(x) {
		return false
	}
	if x, ok = get(m, "minSuccessors"); !ok || !isNumber(x) {
		return false
	}
	if x, ok = get(m, "maxDurationSeconds"); !ok || !isNumber(x) {
		return false
	}
	x, ok = get(m, "signatures")
	return ok && isArray(x)
}

func window(m any) (int64, int64, bool) {
	i, ok1 := strField(m, "issuedAt")
	e, ok2 := strField(m, "expiresAt")
	if !ok1 || !ok2 {
		return 0, 0, false
	}
	is, ok1 := parseIsoMs(i)
	es, ok2 := parseIsoMs(e)
	return is, es, ok1 && ok2
}

func optStr(v any, k string) *string {
	if s, ok := strField(v, k); ok {
		return &s
	}
	return nil
}

func sameOptStr(a, b *string) bool {
	return (a == nil) == (b == nil) && (a == nil || *a == *b)
}

// forwardStep returns "" when m follows pred.
func forwardStep(pred, m any) string {
	if !mandateShape(m) {
		return "envelope-shape-invalid"
	}
	if !sameOptStr(optStr(m, "track"), optStr(pred, "track")) {
		return "wrong-track"
	}
	issued, expires, ok := window(m)
	if !ok {
		return "envelope-shape-invalid"
	}
	if expires <= issued {
		return "expires-before-issuance"
	}
	predIssued := int64(1<<63 - 1)
	if pi, _, ok := window(pred); ok {
		predIssued = pi
	}
	if issued < predIssued {
		return "issued-before-predecessor"
	}
	if !allSignaturesValid(m) {
		return "signature-invalid"
	}
	list, _ := sigs(m)
	signers := make([]string, 0, len(list))
	for _, s := range list {
		signers = append(signers, s.pubkey)
	}
	signedBy := optStr(m, "signedBy")
	found := false
	for _, s := range signers {
		if signedBy != nil && s == *signedBy {
			found = true
		}
	}
	if !found {
		return "signed-by-not-in-signatures"
	}
	var successors []string
	if arr, ok := arrField(pred, "successors"); ok {
		for _, x := range arr {
			if s, ok := strOf(x); ok {
				successors = append(successors, s)
			}
		}
	}
	for _, s := range signers {
		in := false
		for _, t := range successors {
			if s == t {
				in = true
			}
		}
		if !in {
			return "signer-not-in-successor-set"
		}
	}
	distinct := append([]string(nil), signers...)
	sort.Strings(distinct)
	n := 0
	for i, s := range distinct {
		if i == 0 || s != distinct[i-1] {
			n++
		}
	}
	rule, _ := get(pred, "approvalRule")
	kind, kok := strField(rule, "kind")
	t, tok := u64Field(rule, "threshold")
	if !kok || kind != "threshold" || !tok || t < 1 || uint64(n) < t {
		return "approval-threshold-unmet"
	}
	count := 0
	if arr, ok := arrField(m, "successors"); ok {
		count = len(arr)
	}
	minSucc, ok := u64Field(pred, "minSuccessors")
	if !ok {
		minSucc = ^uint64(0)
	}
	if uint64(count) < minSucc {
		return "under-min-successors"
	}
	maxSec, ok := u64Field(pred, "maxDurationSeconds")
	if !ok || maxSec > uint64(1<<63-1)/1000 {
		return "over-max-duration"
	}
	if expires-issued <= int64(maxSec)*1000 {
		return ""
	}
	return "over-max-duration"
}

func verifyMandateChainFromPin(pin string, mandates []any) []any {
	if pin == "" {
		return nil
	}
	rootIdx := -1
	for i, m := range mandates {
		if h, ok := mandatePinHash(m); ok && mandateShape(m) && h == pin {
			rootIdx = i
			break
		}
	}
	if rootIdx < 0 {
		return nil
	}
	root := mandates[rootIdx]
	i, e, ok := window(root)
	if !ok || e <= i || !allSignaturesValid(root) {
		return nil
	}
	list, _ := sigs(root)
	rootSignedBy := optStr(root, "signedBy")
	signed := false
	for _, s := range list {
		if rootSignedBy != nil && s.pubkey == *rootSignedBy {
			signed = true
		}
	}
	if !signed {
		return nil
	}
	accepted := []any{root}
	rootID, _ := strField(root, "mandateId")
	seen := map[string]bool{rootID: true}
	rootTrack := optStr(root, "track")
	for _, m := range mandates[rootIdx+1:] {
		if !mandateShape(m) || !sameOptStr(optStr(m, "track"), rootTrack) {
			continue
		}
		id, _ := strField(m, "mandateId")
		if seen[id] {
			continue
		}
		if forwardStep(accepted[len(accepted)-1], m) == "" {
			accepted = append(accepted, m)
			seen[id] = true
		}
	}
	return accepted
}

func currentAuthority(chain []any, now int64) (string, bool) {
	for k := len(chain) - 1; k >= 0; k-- {
		i, e, ok := window(chain[k])
		if !ok || !(i <= now && now < e) {
			continue
		}
		if h, ok := strField(chain[k], "holder"); ok {
			return h, true
		}
	}
	return "", false
}

func authorizedCaKeys(endorsements, chain []any, now int64) []string {
	holder, hasHolder := currentAuthority(chain, now)
	var out []string
	for _, e := range endorsements {
		if k, ok := strField(e, "kind"); !ok || k != "CaEndorsement" {
			continue
		}
		if v, ok := u64Field(e, "version"); !ok || v != 1 {
			continue
		}
		nbs, ok1 := strField(e, "notBefore")
		nas, ok2 := strField(e, "notAfter")
		if !ok1 || !ok2 {
			continue
		}
		nb, ok1 := parseIsoMs(nbs)
		na, ok2 := parseIsoMs(nas)
		if !ok1 || !ok2 || na <= nb || now < nb-caLeaseSkewMs || now >= na+caLeaseSkewMs {
			continue
		}
		b, ok1 := caEndorsementCanonical(e)
		list, ok2 := sigs(e)
		if !ok1 || !ok2 {
			continue
		}
		valid := true
		for _, s := range list {
			if !ed25519VerifyHex(b, s.sig, s.pubkey) {
				valid = false
				break
			}
		}
		if !valid || !hasHolder {
			continue
		}
		signedBy, _ := strField(e, "signedBy")
		listed := false
		for _, s := range list {
			if s.pubkey == signedBy {
				listed = true
			}
		}
		if !listed || signedBy != holder {
			continue
		}
		key, _ := strField(e, "caPubkey")
		dup := false
		for _, k := range out {
			if k == key {
				dup = true
			}
		}
		if !dup {
			out = append(out, key)
		}
	}
	return out
}
