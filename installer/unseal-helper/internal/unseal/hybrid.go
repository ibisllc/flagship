package unseal

// The hybrid primitives the premount needs (packages/protocol/src/pqHybrid.ts, pq-suites.md §3-§5):
// opening a flagship/hybrid-seal/v1 seal (X-Wing, HKDF-SHA-512, AES-256-GCM) and the
// flagship/hybrid-sig/ed25519-mldsa65/v1 signature. Unlock v3 itself is in internal/bootv3.
//
// HybridVerify's Ed25519 half is Go's cofactorless verify. The only key it is used under is the STK
// on /boot, written by the daemon from a binding it verified, so it is torsion-free, and with a
// torsion-free key the cofactorless equation cannot hold for a torsion-carrying R: the verdict
// agrees with the strict profile. Credential signatures go through internal/credential (strict).

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/binary"
	"errors"

	"github.com/cloudflare/circl/kem/xwing"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

const (
	TagEnvelopeV2         = "flagship/envelope/v2"
	TagHybridSealV1       = "flagship/hybrid-seal/v1"
	TagHybridSig          = "flagship/hybrid-sig/ed25519-mldsa65/v1"
	TagPqKeyID            = "flagship/pq-key-id/v1"
	SuiteHybridSeal       = 0x0001
	SuiteHybridSig        = 0x0002
	HybridSigPublicKeyLen = 32 + mldsa65.PublicKeySize
	HybridSigLen          = 64 + mldsa65.SignatureSize
	KemPublicKeyLen       = xwing.PublicKeySize
	kemEncLen             = xwing.CiphertextSize
	gcmTagLen             = 16
)

// SealError is a refusal from the envelope or the seal: malformed, recipient-mismatch or decrypt-failed.
type SealError struct{ Code string }

func (e *SealError) Error() string { return "hybrid-seal: " + e.Code }

func v2err(code string) error { return &SealError{Code: code} }

// SealCode returns the code of err, or "" when it is not a SealError.
func SealCode(err error) string {
	var e *SealError
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func isEnvelope(b []byte) bool {
	return len(b) > 21 && b[0] == byte(len(TagEnvelopeV2)) && string(b[1:21]) == TagEnvelopeV2
}

func lp8(s string) []byte { return append([]byte{byte(len(s))}, s...) }

func u16(n int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(n)) }

func u32(n int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(n)) }

// PqKeyID is SHA-512(lp8(tag) || u16be(suite) || u16be(len pk) || pk)[:32].
func PqKeyID(suite int, pk []byte) []byte {
	h := sha512.New()
	h.Write(lp8(TagPqKeyID))
	h.Write(u16(suite))
	h.Write(u16(len(pk)))
	h.Write(pk)
	return h.Sum(nil)[:32]
}

func hybridMessage(pk []byte, purpose string, payload []byte) []byte {
	m := lp8(TagHybridSig)
	m = append(m, u16(SuiteHybridSig)...)
	m = append(m, pk...)
	m = append(m, lp8(purpose)...)
	m = append(m, u32(len(payload))...)
	return append(m, payload...)
}

// HybridVerify is true when BOTH halves verify over M' (pq-suites.md §5).
func HybridVerify(pk []byte, purpose string, payload, sig []byte) bool {
	if len(pk) != HybridSigPublicKeyLen || len(sig) != HybridSigLen || len(purpose) == 0 || len(purpose) > 128 {
		return false
	}
	var mpk mldsa65.PublicKey
	var raw [mldsa65.PublicKeySize]byte
	copy(raw[:], pk[32:])
	mpk.Unpack(&raw)
	m := hybridMessage(pk, purpose, payload)
	edOK := verifyEd25519(pk[:32], m, sig[:64])
	mlOK := mldsa65.Verify(&mpk, m, []byte(TagHybridSig), sig[64:])
	return edOK && mlOK
}

// HybridPublicKey is ed25519 pub || ML-DSA-65 pub for the two seeds.
func HybridPublicKey(edSeed, mldsaSeed []byte) []byte {
	edPub := ed25519.NewKeyFromSeed(edSeed).Public().(ed25519.PublicKey)
	var s [mldsa65.SeedSize]byte
	copy(s[:], mldsaSeed)
	mpk, _ := mldsa65.NewKeyFromSeed(&s)
	b, _ := mpk.MarshalBinary()
	return append(append([]byte{}, edPub...), b...)
}

// HybridSign signs with both halves; deterministic uses ML-DSA rnd = 0 (vectors only).
func HybridSign(edSeed, mldsaSeed []byte, purpose string, payload []byte, deterministic bool) ([]byte, error) {
	if len(edSeed) != 32 || len(mldsaSeed) != 32 {
		return nil, v2err("malformed")
	}
	pk := HybridPublicKey(edSeed, mldsaSeed)
	m := hybridMessage(pk, purpose, payload)
	var s [mldsa65.SeedSize]byte
	copy(s[:], mldsaSeed)
	_, msk := mldsa65.NewKeyFromSeed(&s)
	for i := range s {
		s[i] = 0
	}
	mlSig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(msk, m, []byte(TagHybridSig), !deterministic, mlSig); err != nil {
		return nil, err
	}
	edSig := ed25519.Sign(ed25519.NewKeyFromSeed(edSeed), m)
	return append(edSig, mlSig...), nil
}

// KemPublicKey derives the X-Wing public key of a 32-byte seed.
func KemPublicKey(seed []byte) []byte {
	_, pk := xwing.DeriveKeyPair(seed)
	b := make([]byte, xwing.PublicKeySize)
	pk.Pack(b)
	return b
}

// envelope header (pq-suites.md §3), decoded and checked the way both reference ports do.
type envHeader struct {
	purpose      string
	suite        int
	sender       []byte
	recipient    []byte
	sessionNonce []byte
	issuedAt     uint64
	expiresAt    *uint64
	bodyLen      int
}

var fixedLen = map[byte]int{2: 2, 3: 32, 4: 32, 5: 16, 6: 8, 7: 32, 8: 64, 9: 8, 10: 8, 11: 4}

func decodeEnvelope(b []byte) (*envHeader, []byte, []byte, error) {
	bad := v2err("malformed")
	if !isEnvelope(b) || len(b) < 23 {
		return nil, nil, nil, bad
	}
	tlvLen := int(binary.BigEndian.Uint16(b[21:23]))
	end := 23 + tlvLen
	if end > 1024 || len(b) < end {
		return nil, nil, nil, bad
	}
	h := &envHeader{}
	seen := 0
	last := -1
	for p := 23; p < end; {
		if end-p < 3 {
			return nil, nil, nil, bad
		}
		t := b[p]
		n := int(binary.BigEndian.Uint16(b[p+1 : p+3]))
		p += 3
		if end-p < n || int(t) <= last || t == 0 || t > 11 {
			return nil, nil, nil, bad
		}
		last = int(t)
		v := b[p : p+n]
		p += n
		if fl, ok := fixedLen[t]; ok && n != fl {
			return nil, nil, nil, bad
		}
		switch t {
		case 1:
			if n == 0 || n > 128 {
				return nil, nil, nil, bad
			}
			h.purpose = string(v)
		case 2:
			h.suite = int(binary.BigEndian.Uint16(v))
		case 3:
			h.sender = v
		case 4:
			h.recipient = v
		case 7:
			h.sessionNonce = v
		case 9:
			h.issuedAt = binary.BigEndian.Uint64(v)
		case 10:
			e := binary.BigEndian.Uint64(v)
			h.expiresAt = &e
		case 11:
			h.bodyLen = int(binary.BigEndian.Uint32(v))
		}
		seen |= 1 << t
	}
	need := 1<<1 | 1<<2 | 1<<3 | 1<<9 | 1<<11
	if seen&need != need || h.issuedAt > 1<<53-1 || (h.expiresAt != nil && (*h.expiresAt > 1<<53-1 || *h.expiresAt <= h.issuedAt)) {
		return nil, nil, nil, bad
	}
	if len(b)-end != h.bodyLen {
		return nil, nil, nil, bad
	}
	return h, b[:end], b[end:], nil
}

// hybridOpen opens a flagship/hybrid-seal/v1 seal (pq-suites.md §4.5).
func hybridOpen(seed []byte, purpose string, context [][]byte, sealed []byte) (*envHeader, []byte, error) {
	h, hdr, body, err := decodeEnvelope(sealed)
	if err != nil {
		return nil, nil, err
	}
	if h.suite != SuiteHybridSeal || h.purpose != purpose || h.recipient == nil {
		return nil, nil, v2err("malformed")
	}
	sk, pk := xwing.DeriveKeyPair(seed)
	pkb := make([]byte, xwing.PublicKeySize)
	pk.Pack(pkb)
	if !bytes.Equal(h.recipient, PqKeyID(SuiteHybridSeal, pkb)) {
		return nil, nil, v2err("recipient-mismatch")
	}
	if len(body) < kemEncLen+gcmTagLen {
		return nil, nil, v2err("malformed")
	}
	enc := body[:kemEncLen]
	// X-Wing as noble implements it refuses an all-zero X25519 share; so does this port.
	var xk [96]byte
	sh := sha3.NewShake256()
	sh.Write(seed)
	sh.Read(xk[:])
	if _, err := curve25519.X25519(xk[64:96], enc[kemEncLen-32:]); err != nil {
		return nil, nil, v2err("decrypt-failed")
	}
	for i := range xk {
		xk[i] = 0
	}
	ss := make([]byte, xwing.SharedKeySize)
	sk.DecapsulateTo(ss, enc)
	info := lp8(TagHybridSealV1)
	info = append(info, u16(SuiteHybridSeal)...)
	info = append(info, lp8(h.purpose)...)
	info = append(info, h.sender...)
	info = append(info, h.recipient...)
	info = append(info, u32(len(hdr))...)
	info = append(info, hdr...)
	info = append(info, byte(len(context)))
	for _, c := range context {
		info = append(info, u16(len(c))...)
		info = append(info, c...)
	}
	info = append(info, enc...)
	okm := make([]byte, 44)
	if _, err := hkdf.New(sha512.New, ss, []byte(TagHybridSealV1), info).Read(okm); err != nil {
		return nil, nil, v2err("decrypt-failed")
	}
	for i := range ss {
		ss[i] = 0
	}
	block, _ := aes.NewCipher(okm[:32])
	gcm, _ := cipher.NewGCM(block)
	aad := append(append([]byte{}, hdr...), enc...)
	pt, err := gcm.Open(nil, okm[32:44], body[kemEncLen:], aad)
	for i := range okm {
		okm[i] = 0
	}
	if err != nil {
		return nil, nil, v2err("decrypt-failed")
	}
	return h, pt, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Header is the part of an envelope header the unlock checks read before opening (pq-suites.md §3).
type Header struct {
	Purpose      string
	Recipient    []byte
	SessionNonce []byte
	IssuedAt     uint64
	ExpiresAt    *uint64
}

func (h *envHeader) export() *Header {
	return &Header{Purpose: h.purpose, Recipient: h.recipient, SessionNonce: h.sessionNonce, IssuedAt: h.issuedAt, ExpiresAt: h.expiresAt}
}

// EnvelopeHeader decodes a sealed envelope's header without opening it.
func EnvelopeHeader(sealed []byte) (*Header, error) {
	h, _, _, err := decodeEnvelope(sealed)
	if err != nil {
		return nil, err
	}
	return h.export(), nil
}

// HybridOpen opens a flagship/hybrid-seal/v1 seal to the X-Wing key of seed under purpose and context.
func HybridOpen(seed []byte, purpose string, context [][]byte, sealed []byte) (*Header, []byte, error) {
	h, pt, err := hybridOpen(seed, purpose, context, sealed)
	if err != nil {
		return nil, nil, err
	}
	return h.export(), pt, nil
}
