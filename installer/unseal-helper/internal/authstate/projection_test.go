package authstate

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Runs the "projection" cases of packages/protocol/test-vectors/auth-state (pq-suites.md §30.3).
// The premount reads only the projection; hops, recovery and freshness are the box's and the clients'.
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
		out := c["output"].(map[string]any)
		body := out["body"].(map[string]any)
		if p.Version != uint64(mustInt(t, body["version"])) || len(p.Unlockers) != len(body["unlockers"].([]any)) ||
			p.UnlockMode != body["unlockMode"] || len(p.RecoveryAuthorities) != len(body["recoveryAuthorities"].([]any)) {
			t.Fatalf("%s: parsed projection", name)
		}
		for i, a := range body["recoveryAuthorities"].([]any) {
			if p.RecoveryAuthorities[i].Person != a.(map[string]any)["person"] {
				t.Fatalf("%s: recovery authority %d", name, i)
			}
		}
		bootNow := uint64(mustInt(t, in["bootNow"]))
		active := []string{}
		for _, u := range p.ActiveUnlockers(bootNow) {
			active = append(active, u.ID+":"+u.Perm)
		}
		wantActive := []string{}
		for _, x := range out["activeAtBootNow"].([]any) {
			wantActive = append(wantActive, x.(string))
		}
		if strings.Join(active, ",") != strings.Join(wantActive, ",") {
			t.Fatalf("%s: active at boot %v, want %v", name, active, wantActive)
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
