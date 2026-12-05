package headreceipt

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func loadVectors(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "packages", "protocol", "test-vectors", "head-receipt", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v map[string]any
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func num(t *testing.T, v any) uint64 {
	t.Helper()
	n, err := strconv.ParseUint(v.(json.Number).String(), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func pinOf(fx map[string]any) CaPin {
	var p CaPin
	for _, k := range fx["caPin"].(map[string]any)["keyIds"].([]any) {
		p.KeyIDs = append(p.KeyIDs, k.(string))
	}
	return p
}

func wire(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestHeadReceiptVectors(t *testing.T) {
	v := loadVectors(t)
	fx := v["fixtures"].(map[string]any)
	pin := pinOf(fx)
	now := num(t, v["now"])
	keys := ReceiptKeysFrom(fx["certs"].([]any), pin, now)
	if len(keys) != len(fx["certs"].([]any)) {
		t.Fatalf("fixture certs: %d of %d verified", len(keys), len(fx["certs"].([]any)))
	}
	counts := map[string]int{}
	for _, ci := range v["cases"].([]any) {
		c := ci.(map[string]any)
		kind := c["kind"].(string)
		if kind != "cert" && kind != "receipt" {
			continue
		}
		counts[kind]++
		name, expect := c["name"].(string), c["expect"].(string)
		in := c["input"].(map[string]any)
		var got map[string]any
		var err error
		switch kind {
		case "cert":
			at := now
			if n, ok := in["now"]; ok {
				at = num(t, n)
			}
			var k *ReceiptKey
			k, err = VerifyReceiptKeyCert(wire(t, in["cert"]), pin, at)
			if err == nil {
				got = map[string]any{"keyId": k.KeyID, "notBefore": k.NotBefore, "notAfter": k.NotAfter}
			}
		case "receipt":
			ks := keys
			if cs, ok := in["certs"]; ok {
				ks = ReceiptKeysFrom(cs.([]any), pin, now)
			}
			var r *HeadReceipt
			r, err = VerifyHeadReceipt(wire(t, in["receipt"]), ks)
			if err == nil {
				got = map[string]any{"accountId": r.AccountID, "version": r.Version, "stateHash": r.StateHash, "pending": r.Pending, "issuedAt": r.IssuedAt}
			}
		}
		if Code(err) != expect {
			t.Fatalf("%s: got %s, want %s", name, Code(err), expect)
		}
		if err != nil {
			continue
		}
		want := c["output"].(map[string]any)
		if len(want) != len(got) {
			t.Fatalf("%s: output has %d fields, want %d", name, len(got), len(want))
		}
		for k, w := range want {
			g := got[k]
			if n, ok := w.(json.Number); ok {
				if g != num(t, n) {
					t.Fatalf("%s: %s = %v, want %v", name, k, g, w)
				}
			} else if g != w {
				t.Fatalf("%s: %s = %v, want %v", name, k, g, w)
			}
		}
	}
	if counts["cert"] == 0 || counts["receipt"] == 0 {
		t.Fatalf("no cases run: %v", counts)
	}
	t.Logf("cert %d, receipt %d", counts["cert"], counts["receipt"])
}

func TestDuplicateMemberRefused(t *testing.T) {
	v := loadVectors(t)
	fx := v["fixtures"].(map[string]any)
	cert := wire(t, fx["certs"].([]any)[0])
	dup := append([]byte(`{"v":1,`), cert[1:]...)
	if _, err := VerifyReceiptKeyCert(dup, pinOf(fx), num(t, v["now"])); Code(err) != "bad-encoding" {
		t.Fatalf("duplicate v: got %s", Code(err))
	}
	if _, err := VerifyReceiptKeyCert(cert, pinOf(fx), num(t, v["now"])); err != nil {
		t.Fatalf("fixture cert: %v", err)
	}
}
