// Package ohttp is the client half of Oblivious HTTP (RFC 9458) with Binary
// HTTP (RFC 9292), for the boot unlock of a box with an outbound proxy
// (docs/outbound-proxy.md): the initramfs has no Node, so the unlock calls are
// sealed here and carried to the relay by curl.
//
// One suite only, matching packages/protocol/src/ohttp.ts: the X-Wing KEM
// (ML-KEM-768 + X25519; HPKE id 0x647a), HKDF-SHA256, AES-128-GCM. The
// classical DHKEM(X25519) suite is refused (pq-inventory B-14). X-Wing's
// shared secret is 32 bytes and binding, so it feeds the HPKE key schedule
// directly.
package ohttp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"github.com/cloudflare/circl/kem/xwing"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const (
	kemXWing   = 0x647a
	kdfSHA256  = 0x0001
	aeadAES128 = 0x0001
	nk         = 16
	nn         = 12
	nh         = 32
	npk        = xwing.PublicKeySize
	neseed     = 64
	secretLen  = 16 // max(Nn, Nk)
)

// EncLen is the X-Wing encapsulation; ContextLen is what ohttp-seal writes (hex) for ohttp-open: enc || response secret.
const (
	EncLen     = xwing.CiphertextSize
	ContextLen = EncLen + secretLen
)

// KeyConfig is one gateway key configuration (RFC 9458 §3).
type KeyConfig struct {
	KeyID     byte
	PublicKey []byte
}

// validatePublicKey is the X-Wing public key check of pq-suites.md section 4.2: the ML-KEM part passes the FIPS 203
// 7.2 modulus check (every 12-bit coefficient below 3329) and the X25519 part is not a small-order point.
func validatePublicKey(pk []byte) error {
	if len(pk) != npk {
		return errors.New("bad public key length")
	}
	for i := 0; i+3 <= 1152; i += 3 {
		a := int(pk[i]) | int(pk[i+1]&0x0f)<<8
		b := int(pk[i+1]>>4) | int(pk[i+2])<<4
		if a >= 3329 || b >= 3329 {
			return errors.New("bad public key")
		}
	}
	scalar := make([]byte, 32)
	scalar[0] = 8
	scalar[31] = 0x40
	if _, err := curve25519.X25519(scalar, pk[1184:]); err != nil {
		return errors.New("bad public key")
	}
	return nil
}

// ParseKeyConfig accepts a configuration only if it offers our KEM (with a valid key) and suite.
func ParseKeyConfig(b []byte) (KeyConfig, error) {
	if len(b) < 1+2+npk+2 {
		return KeyConfig{}, errors.New("key config too short")
	}
	if binary.BigEndian.Uint16(b[1:3]) != kemXWing {
		return KeyConfig{}, errors.New("unsupported KEM")
	}
	pub := append([]byte(nil), b[3:3+npk]...)
	if err := validatePublicKey(pub); err != nil {
		return KeyConfig{}, err
	}
	o := 3 + npk
	n := int(binary.BigEndian.Uint16(b[o : o+2]))
	o += 2
	if n%4 != 0 || o+n != len(b) {
		return KeyConfig{}, errors.New("malformed suites")
	}
	for i := o; i < o+n; i += 4 {
		if binary.BigEndian.Uint16(b[i:i+2]) == kdfSHA256 && binary.BigEndian.Uint16(b[i+2:i+4]) == aeadAES128 {
			return KeyConfig{KeyID: b[0], PublicKey: pub}, nil
		}
	}
	return KeyConfig{}, errors.New("no supported suite")
}

// Context is what the client keeps to open the response.
type Context struct {
	Enc    []byte
	Secret []byte
}

func u16(v int) []byte { return []byte{byte(v >> 8), byte(v)} }

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

var (
	hpkeSuite = cat([]byte("HPKE"), u16(kemXWing), u16(kdfSHA256), u16(aeadAES128))
	hpkeV1    = []byte("HPKE-v1")
)

func labeledExtract(suite, salt []byte, label string, ikm []byte) []byte {
	return hkdf.Extract(sha256.New, cat(hpkeV1, suite, []byte(label), ikm), salt)
}

func labeledExpand(suite, prk []byte, label string, info []byte, l int) []byte {
	out := make([]byte, l)
	r := hkdf.Expand(sha256.New, prk, cat(u16(l), hpkeV1, suite, []byte(label), info))
	if _, err := io.ReadFull(r, out); err != nil {
		panic(err)
	}
	return out
}

func expand(prk []byte, info string, l int) []byte {
	out := make([]byte, l)
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, prk, []byte(info)), out); err != nil {
		panic(err)
	}
	return out
}

func gcm(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return a
}

// EncapsulateRequest seals a Binary HTTP request for the gateway. A nil
// eseed (64 bytes) draws fresh randomness (the argument is a test seam).
func EncapsulateRequest(cfg KeyConfig, request, eseed []byte) ([]byte, Context, error) {
	if eseed == nil {
		eseed = make([]byte, neseed)
		if _, err := rand.Read(eseed); err != nil {
			return nil, Context{}, err
		}
	}
	if len(eseed) != neseed {
		return nil, Context{}, errors.New("eseed must be 64 bytes")
	}
	if err := validatePublicKey(cfg.PublicKey); err != nil {
		return nil, Context{}, err
	}
	shared, enc, err := xwing.Encapsulate(cfg.PublicKey, eseed)
	if err != nil {
		return nil, Context{}, err
	}

	hdr := cat([]byte{cfg.KeyID}, u16(kemXWing), u16(kdfSHA256), u16(aeadAES128))
	info := cat([]byte("message/bhttp request"), []byte{0}, hdr)
	pskIDHash := labeledExtract(hpkeSuite, nil, "psk_id_hash", nil)
	infoHash := labeledExtract(hpkeSuite, nil, "info_hash", info)
	ksc := cat([]byte{0}, pskIDHash, infoHash)
	secret := labeledExtract(hpkeSuite, shared, "secret", nil)
	key := labeledExpand(hpkeSuite, secret, "key", ksc, nk)
	nonce := labeledExpand(hpkeSuite, secret, "base_nonce", ksc, nn)
	exporter := labeledExpand(hpkeSuite, secret, "exp", ksc, nh)

	ct := gcm(key).Seal(nil, nonce, request, nil)
	respSecret := labeledExpand(hpkeSuite, exporter, "sec", []byte("message/bhttp response"), secretLen)
	return cat(hdr, enc, ct), Context{Enc: enc, Secret: respSecret}, nil
}

// DecapsulateResponse opens an Encapsulated Response.
func DecapsulateResponse(ctx Context, enc []byte) ([]byte, error) {
	if len(enc) < secretLen+16 {
		return nil, errors.New("encapsulated response too short")
	}
	prk := hkdf.Extract(sha256.New, ctx.Secret, cat(ctx.Enc, enc[:secretLen]))
	out, err := gcm(expand(prk, "key", nk)).Open(nil, expand(prk, "nonce", nn), enc[secretLen:], nil)
	if err != nil {
		return nil, errors.New("could not decrypt the response")
	}
	return out, nil
}

// ---- Binary HTTP, known-length (RFC 9292) ----

func varint(v int) []byte {
	switch {
	case v < 0x40:
		return []byte{byte(v)}
	case v < 0x4000:
		return []byte{0x40 | byte(v>>8), byte(v)}
	default:
		return []byte{0x80 | byte(v>>24), byte(v >> 16), byte(v >> 8), byte(v)}
	}
}

func lp(b []byte) []byte { return cat(varint(len(b)), b) }

// Header is one field line.
type Header struct{ Name, Value string }

// EncodeRequest builds a known-length Binary HTTP request.
func EncodeRequest(method, scheme, authority, path string, headers []Header, body []byte) []byte {
	var fields []byte
	for _, h := range headers {
		fields = append(fields, cat(lp([]byte(h.Name)), lp([]byte(h.Value)))...)
	}
	return cat(varint(0), lp([]byte(method)), lp([]byte(scheme)), lp([]byte(authority)), lp([]byte(path)), lp(fields), lp(body), varint(0))
}

type reader struct {
	b []byte
	o int
}

func (r *reader) done() bool { return r.o >= len(r.b) }

func (r *reader) varint() (int, error) {
	if r.o >= len(r.b) {
		return 0, errors.New("truncated message")
	}
	l := 1 << (r.b[r.o] >> 6)
	if l == 8 || r.o+l > len(r.b) {
		return 0, errors.New("bad varint")
	}
	v := int(r.b[r.o] & 0x3f)
	for i := 1; i < l; i++ {
		v = v<<8 | int(r.b[r.o+i])
	}
	r.o += l
	return v, nil
}

func (r *reader) bytes() ([]byte, error) {
	n, err := r.varint()
	if err != nil {
		return nil, err
	}
	if r.o+n > len(r.b) {
		return nil, errors.New("truncated message")
	}
	out := r.b[r.o : r.o+n]
	r.o += n
	return out, nil
}

// DecodeResponse returns the final status and body of a known-length Binary
// HTTP response (informational responses and fields are skipped).
func DecodeResponse(b []byte) (int, []byte, error) {
	r := &reader{b: b}
	f, err := r.varint()
	if err != nil || f != 1 {
		return 0, nil, errors.New("not a known-length response")
	}
	status, err := r.varint()
	if err != nil {
		return 0, nil, err
	}
	for status >= 100 && status < 200 {
		if _, err := r.bytes(); err != nil {
			return 0, nil, err
		}
		if status, err = r.varint(); err != nil {
			return 0, nil, err
		}
	}
	if r.done() {
		return status, nil, nil
	}
	if _, err := r.bytes(); err != nil {
		return 0, nil, err
	}
	if r.done() {
		return status, nil, nil
	}
	body, err := r.bytes()
	if err != nil {
		return 0, nil, err
	}
	return status, body, nil
}
