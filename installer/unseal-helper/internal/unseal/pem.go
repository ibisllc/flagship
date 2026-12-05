package unseal

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
)

var (
	ErrIdentityNotPKCS8  = errors.New("identity key is not an Ed25519 PKCS#8 private key")
	ErrIdentityNotPEM    = errors.New("identity key is not a PEM PRIVATE KEY block")
	pkcs8Ed25519V1Prefix = []byte{0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20}
)

// SeedFromPKCS8PEM returns the 32-byte Ed25519 seed of the PKCS#8 v1 PEM the
// install path writes (scripts/install-helper.ts pkcs8PemFromRaw).
func SeedFromPKCS8PEM(pem []byte) ([]byte, error) {
	const begin, end = "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"
	s := string(pem)
	i := strings.Index(s, begin)
	j := strings.Index(s, end)
	if i < 0 || j < i {
		return nil, ErrIdentityNotPEM
	}
	body := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, s[i+len(begin):j])
	der, err := base64.StdEncoding.DecodeString(body)
	if err != nil || len(der) != 48 || !bytes.Equal(der[:16], pkcs8Ed25519V1Prefix) {
		return nil, ErrIdentityNotPKCS8
	}
	seed := make([]byte, 32)
	copy(seed, der[16:])
	for k := range der {
		der[k] = 0
	}
	return seed, nil
}
