package ohttp

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func h(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type vcase struct {
	Name                    string `json:"name"`
	BhttpRequestHex         string `json:"bhttpRequestHex"`
	EseedHex                string `json:"eseedHex"`
	EncapsulatedRequestHex  string `json:"encapsulatedRequestHex"`
	BhttpResponseHex        string `json:"bhttpResponseHex"`
	EncapsulatedResponseHex string `json:"encapsulatedResponseHex"`
	Response                struct {
		Status   int    `json:"status"`
		BodyText string `json:"bodyText"`
	} `json:"response"`
}

type vectors struct {
	Gateway struct {
		KeyConfigHex string `json:"keyConfigHex"`
	} `json:"gateway"`
	Cases     []vcase `json:"cases"`
	Negatives struct {
		Responses []struct {
			Name                    string `json:"name"`
			EncapsulatedResponseHex string `json:"encapsulatedResponseHex"`
		} `json:"responses"`
		KeyConfigs []struct {
			Name string `json:"name"`
			Hex  string `json:"hex"`
		} `json:"keyConfigs"`
	} `json:"negatives"`
}

func load(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("../../../../packages/protocol/test-vectors/ohttp/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// The shared vectors (packages/protocol/test-vectors/ohttp): the TS reference's bytes, reproduced exactly.
func TestSharedVectors(t *testing.T) {
	v := load(t)
	cfg, err := ParseKeyConfig(h(t, v.Gateway.KeyConfigHex))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			enc, ctx, err := EncapsulateRequest(cfg, h(t, c.BhttpRequestHex), h(t, c.EseedHex))
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(enc) != c.EncapsulatedRequestHex {
				t.Fatalf("encapsulated request differs from the TS reference")
			}
			res, err := DecapsulateResponse(ctx, h(t, c.EncapsulatedResponseHex))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(res, h(t, c.BhttpResponseHex)) {
				t.Fatal("response bytes")
			}
			status, body, err := DecodeResponse(res)
			if err != nil || status != c.Response.Status || string(body) != c.Response.BodyText {
				t.Fatalf("status %d body %q err %v", status, body, err)
			}
		})
	}
}

func TestRefusals(t *testing.T) {
	v := load(t)
	cfg, _ := ParseKeyConfig(h(t, v.Gateway.KeyConfigHex))
	for _, k := range v.Negatives.KeyConfigs {
		if _, err := ParseKeyConfig(h(t, k.Hex)); err == nil {
			t.Fatalf("key configuration %s accepted", k.Name)
		}
	}
	c0 := v.Cases[0]
	_, ctx, _ := EncapsulateRequest(cfg, h(t, c0.BhttpRequestHex), h(t, c0.EseedHex))
	for _, n := range v.Negatives.Responses {
		if _, err := DecapsulateResponse(ctx, h(t, n.EncapsulatedResponseHex)); err == nil {
			t.Fatalf("response %s opened", n.Name)
		}
	}
	// A response of another request does not open under a fresh context.
	_, other, _ := EncapsulateRequest(cfg, h(t, c0.BhttpRequestHex), nil)
	if _, err := DecapsulateResponse(other, h(t, c0.EncapsulatedResponseHex)); err == nil {
		t.Fatal("a response for another request opened")
	}
	if _, _, err := EncapsulateRequest(cfg, h(t, c0.BhttpRequestHex), make([]byte, 32)); err == nil {
		t.Fatal("a 32-byte eseed accepted")
	}
}
