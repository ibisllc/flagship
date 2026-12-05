package credential

// The Go reader of packages/protocol/test-vectors/credential (pq-suites.md §27).

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudflare/circl/kem/xwing"
)

type vcase struct {
	Name   string                     `json:"name"`
	Kind   string                     `json:"kind"`
	Expect string                     `json:"expect"`
	Input  map[string]json.RawMessage `json:"input"`
	Output map[string]string          `json:"output"`
}

type vfile struct {
	Fixtures struct {
		Credentials map[string]map[string]json.RawMessage `json:"credentials"`
	} `json:"fixtures"`
	Cases []vcase `json:"cases"`
}

func load(t *testing.T) vfile {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "packages", "protocol", "test-vectors", "credential", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vfile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func s(raw json.RawMessage) string {
	var x string
	_ = json.Unmarshal(raw, &x)
	return x
}

func b(raw json.RawMessage) []byte {
	out, _ := hex.DecodeString(s(raw))
	return out
}

func TestCredentialVectors(t *testing.T) {
	v := load(t)
	fixture := func(name string) *Record {
		r, err := ParseRecord(v.Fixtures.Credentials[name]["record"])
		if err != nil {
			t.Fatalf("fixture %s: %v", name, err)
		}
		return r
	}
	if len(v.Cases) < 40 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		in := c.Input
		switch c.Kind {
		case "credential-id":
			if got := hex.EncodeToString(CredentialID(b(in["edPub"]), b(in["mldsaPub"]))); got != c.Output["credId"] {
				t.Errorf("%s: credId %s", c.Name, got)
			}
			r, err := ParseRecord(in["record"])
			if err != nil || hex.EncodeToString(r.RecordHash) != c.Output["recordHash"] {
				t.Errorf("%s: recordHash %v", c.Name, err)
			}
		case "record":
			raw := in["record"]
			if in["recordJson"] != nil {
				raw = []byte(s(in["recordJson"]))
			}
			r, err := ParseRecord(raw)
			if got := Code(err); got != c.Expect {
				t.Errorf("%s: got %s, want %s", c.Name, got, c.Expect)
			}
			if err == nil && (hex.EncodeToString(r.CredID) != c.Output["credId"] || hex.EncodeToString(r.RecordHash) != c.Output["recordHash"]) {
				t.Errorf("%s: output differs", c.Name)
			}
		case "signature":
			var names []string
			_ = json.Unmarshal(in["known"], &names)
			var known []*Record
			for _, n := range names {
				known = append(known, fixture(n))
			}
			err := VerifySignatureAmong(known, s(in["purpose"]), b(in["payload"]), in["sig"])
			if got := Code(err); got != c.Expect {
				t.Errorf("%s: got %s, want %s", c.Name, got, c.Expect)
			}
		case "pop":
			r, err := ParseRecord(in["record"])
			if err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
			var transcript []byte
			if s(in["transcript"]) != "none" {
				transcript = b(in["transcript"])
			}
			var ssB, ctB []byte
			if in["ssB"] != nil {
				ssB, ctB = b(in["ssB"]), b(in["ctB"])
			}
			err = VerifyEnrolmentProof(r, b(in["accountId"]), b(in["challenge"]), transcript, b(in["ssU"]), b(in["ctU"]), ssB, ctB, in["pop"], b(in["kemConfirm"]))
			if got := Code(err); got != c.Expect {
				t.Errorf("%s: got %s, want %s", c.Name, got, c.Expect)
			}
			f := v.Fixtures.Credentials[s(in["credential"])]
			if ss := decap(t, b(f["kemUnlockSeed"]), b(in["ctU"])); hex.EncodeToString(ss) != s(in["ssU"]) {
				t.Errorf("%s: ssU differs", c.Name)
			}
			if in["ctB"] != nil {
				if ss := decap(t, b(f["kemBackupSeed"]), b(in["ctB"])); hex.EncodeToString(ss) != s(in["ssB"]) {
					t.Errorf("%s: ssB differs", c.Name)
				}
			}
			if c.Expect == "ok" {
				if PopStatement(b(in["accountId"]), r.CredID, r.RecordHash, b(in["challenge"]), transcript) != c.Output["statement"] {
					t.Errorf("%s: statement differs", c.Name)
				}
				if hex.EncodeToString(KemConfirm(b(in["accountId"]), r.CredID, b(in["challenge"]), r.RecordHash, b(in["ssU"]), b(in["ctU"]), ssB, ctB)) != c.Output["kemConfirm"] {
					t.Errorf("%s: kemConfirm differs", c.Name)
				}
			}
		default:
			t.Fatalf("unknown kind %s", c.Kind)
		}
	}
}

func decap(t *testing.T, seed, ct []byte) []byte {
	_, sk := xwing.Scheme().DeriveKeyPair(seed)
	ss, err := xwing.Scheme().Decapsulate(sk, ct)
	if err != nil {
		t.Fatal(err)
	}
	return ss
}

func TestCustodyMeets(t *testing.T) {
	if !CustodyMeets("hardware", "hardware-wrapped") || CustodyMeets("software", "hardware") || CustodyMeets("tee", "software") {
		t.Fatal("custody order")
	}
}
