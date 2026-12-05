package authstate

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Runs the "projection" cases of packages/protocol/test-vectors/auth-state (pq-suites.md §30.3).
// The premount reads only the projection; hops, checkpoints and recovery are the box's and the clients'.
func TestAuthStateProjectionVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "packages", "protocol", "test-vectors", "auth-state", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v map[string]any
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ci := range v["cases"].([]any) {
		c := ci.(map[string]any)
		if c["kind"] != "projection" {
			continue
		}
		n++
		name, expect := c["name"].(string), c["expect"].(string)
		in := c["input"].(map[string]any)
		stk, _ := hex.DecodeString(in["stkPub"].(string))
		floor, _ := in["floor"].(json.Number).Int64()
		file, _ := json.Marshal(in["file"])
		p, err := VerifyUnlockProjection(file, stk, uint64(floor))
		got := "ok"
		if err != nil {
			got = Code(err)
		}
		if got != expect {
			t.Fatalf("%s: got %s, want %s", name, got, expect)
		}
		if err != nil {
			continue
		}
		want, err := CanonicalJSON(c["output"].(map[string]any)["body"])
		if err != nil {
			t.Fatal(err)
		}
		have, _ := CanonicalJSON(in["file"].(map[string]any)["body"])
		if have != want {
			t.Fatalf("%s: verified body differs from the derived one", name)
		}
		if p.Version != uint64(mustInt(t, c["output"].(map[string]any)["body"].(map[string]any)["version"])) || len(p.Unlockers) == 0 {
			t.Fatalf("%s: parsed projection", name)
		}
	}
	if n == 0 {
		t.Fatal("no projection cases")
	}
}

func mustInt(t *testing.T, v any) int64 {
	i, err := v.(json.Number).Int64()
	if err != nil {
		t.Fatal(err)
	}
	return i
}
