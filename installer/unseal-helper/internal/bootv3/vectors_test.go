package bootv3

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type vcase struct {
	Name   string                     `json:"name"`
	Kind   string                     `json:"kind"`
	Input  map[string]json.RawMessage `json:"input"`
	Expect string                     `json:"expect"`
	Output map[string]any             `json:"output"`
}

type vfile struct {
	Fixtures struct {
		StkPub       string                                          `json:"stkPub"`
		KBoot        string                                          `json:"kBoot"`
		LeaseKemSeed string                                          `json:"leaseKemSeed"`
		Live         struct{ Nonce, BootKeyID, ReplyKemSeed string } `json:"live"`
		Projections  map[string]json.RawMessage                      `json:"projections"`
		BootSign     struct {
			EdSeed  string  `json:"edSeed"`
			MldsaXi string  `json:"mldsaXi"`
			Request Request `json:"request"`
		} `json:"bootSign"`
	} `json:"fixtures"`
	Cases []vcase `json:"cases"`
}

func load(t *testing.T) *vfile {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "packages", "protocol", "test-vectors", "boot-unlock-v3", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vfile
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func h(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func num(raw json.RawMessage) uint64 {
	var n uint64
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &n)
	}
	return n
}

type mapStore map[string]uint64

func (m mapStore) Uses(id string, _ uint64) (uint64, error) { return m[id], nil }
func (m mapStore) Consume(id string, _ uint64) error        { m[id]++; return nil }

func TestBootUnlockV3Vectors(t *testing.T) {
	v := load(t)
	F := v.Fixtures
	ran := map[string]int{}
	for _, c := range v.Cases {
		// The box signs requests (TestSignRequestMatchesVector); .com and the apps verify them.
		if c.Kind == "request" {
			continue
		}
		t.Run(c.Name, func(t *testing.T) {
			var got map[string]any
			var err error
			proj := func() []byte {
				var name string
				_ = json.Unmarshal(c.Input["projection"], &name)
				return F.Projections[name]
			}
			switch c.Kind {
			case "reply":
				ran["reply"]++
				var consumed bool
				_ = json.Unmarshal(c.Input["consumed"], &consumed)
				if consumed {
					err = fail("replayed")
					break
				}
				var P []byte
				P, _, err = OpenReply(ReplyInput{
					Reply: c.Input["reply"], Projection: proj(), StkPub: h(F.StkPub),
					Floor: num(c.Input["floor"]), BootNow: num(c.Input["bootNow"]),
					Request: LiveRequest{Nonce: F.Live.Nonce, BootKeyID: F.Live.BootKeyID, ReplyKemSeed: h(F.Live.ReplyKemSeed)},
					KBoot:   h(F.KBoot),
				})
				if err == nil {
					got = map[string]any{"P": hex.EncodeToString(P)}
				}
			case "lease":
				ran["lease"]++
				var l struct {
					LeaseID string `json:"leaseId"`
				}
				_ = json.Unmarshal(c.Input["lease"], &l)
				store := mapStore{l.LeaseID: num(c.Input["uses"])}
				var P []byte
				P, _, err = OpenLease(LeaseInput{
					Lease: c.Input["lease"], Projection: proj(), StkPub: h(F.StkPub),
					Floor: num(c.Input["floor"]), BootNow: num(c.Input["bootNow"]),
					LeaseKemSeed: h(F.LeaseKemSeed), KBoot: h(F.KBoot), Store: store,
				})
				if err == nil {
					got = map[string]any{"P": hex.EncodeToString(P), "usesAfter": float64(store[l.LeaseID])}
				}
			default:
				t.Fatalf("unknown kind %s", c.Kind)
			}
			code := "ok"
			if err != nil {
				code = Code(err)
				if code == "" {
					t.Fatalf("not a refusal: %v", err)
				}
			}
			if code != c.Expect {
				t.Fatalf("got %s (%v), want %s", code, err, c.Expect)
			}
			if c.Output != nil {
				gb, _ := json.Marshal(got)
				wb, _ := json.Marshal(c.Output)
				if string(gb) != string(wb) {
					t.Fatalf("output %s, want %s", gb, wb)
				}
			}
		})
	}
	if ran["reply"] == 0 || ran["lease"] == 0 {
		t.Fatal("no reply or lease cases")
	}
}

func TestSignRequestMatchesVector(t *testing.T) {
	v := load(t)
	B := v.Fixtures.BootSign
	w, err := SignRequest(&B.Request, h(B.EdSeed), h(B.MldsaXi), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Cases {
		if c.Name != "request-ok" {
			continue
		}
		var want, gotV any
		_ = json.Unmarshal(c.Input["wire"], &want)
		b, _ := json.Marshal(w)
		_ = json.Unmarshal(b, &gotV)
		gb, _ := json.Marshal(gotV)
		wb, _ := json.Marshal(want)
		if string(gb) != string(wb) {
			t.Fatalf("signed request differs:\n%s\n%s", gb, wb)
		}
		return
	}
	t.Fatal("no request-ok case")
}

func TestLeaseUseSpentBeforeOpen(t *testing.T) {
	v := load(t)
	F := v.Fixtures
	for _, c := range v.Cases {
		if c.Name != "lease-ok" {
			continue
		}
		dir := t.TempDir()
		st := FileUseStore{Dir: filepath.Join(dir, "uses")}
		in := LeaseInput{Lease: c.Input["lease"], Projection: F.Projections["main"], StkPub: h(F.StkPub), Floor: 7, BootNow: num(c.Input["bootNow"]), LeaseKemSeed: h(F.LeaseKemSeed), KBoot: h(F.KBoot), Store: st}
		var l struct {
			LeaseID string `json:"leaseId"`
			MaxUses uint64 `json:"maxUses"`
		}
		_ = json.Unmarshal(c.Input["lease"], &l)
		for i := uint64(0); i < l.MaxUses; i++ {
			if _, _, err := OpenLease(in); err != nil {
				t.Fatalf("use %d: %v", i+1, err)
			}
		}
		if _, _, err := OpenLease(in); Code(err) != "lease-exhausted" {
			t.Fatalf("after maxUses: %v", err)
		}
		// A wrong lease key fails at the recipient (step 3) and costs nothing; a corrupt count fails closed.
		if err := os.WriteFile(filepath.Join(dir, "uses", l.LeaseID), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := OpenLease(in); err == nil || Code(err) != "" {
			t.Fatalf("corrupt count: %v", err)
		}
		return
	}
	t.Fatal("no lease-ok case")
}
