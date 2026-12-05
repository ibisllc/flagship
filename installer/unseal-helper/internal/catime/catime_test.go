package catime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func repoPath(parts ...string) string {
	return filepath.Join(append([]string{"..", "..", "..", ".."}, parts...)...)
}

type wirePin struct {
	Version      int      `json:"version"`
	KeyIDs       []string `json:"keyIds"`
	LegacyLeases []string `json:"legacyLeases"`
}

func (w wirePin) pin(t *testing.T) LeasePqPin {
	t.Helper()
	if w.Version != 1 || w.KeyIDs == nil || w.LegacyLeases == nil {
		t.Fatalf("bad pin %+v", w)
	}
	lower := func(l []string) []string {
		out := make([]string, len(l))
		for i, s := range l {
			out[i] = strings.ToLower(s)
		}
		return out
	}
	return LeasePqPin{KeyIDs: lower(w.KeyIDs), LegacyLeases: lower(w.LegacyLeases)}
}

type bootVectors struct {
	BakedPins struct {
		Mandate   string  `json:"mandate"`
		CaLeasePq wirePin `json:"caLeasePq"`
	} `json:"bakedPins"`
	Bundle json.RawMessage `json:"bundle"`
	Cases  []struct {
		Name         string          `json:"name"`
		Wire         json.RawMessage `json:"wire"`
		Nonce        string          `json:"nonce"`
		MandatePin   string          `json:"mandatePin"`
		CaLeasePqPin wirePin         `json:"caLeasePqPin"`
		Bundle       json.RawMessage `json:"bundle"`
		Expect       struct {
			OK     bool   `json:"ok"`
			TimeMs uint64 `json:"timeMs"`
			Code   string `json:"code"`
		} `json:"expect"`
	} `json:"cases"`
}

func loadBoot(t *testing.T) *bootVectors {
	t.Helper()
	b, err := os.ReadFile(repoPath("packages", "protocol", "test-vectors", "boot-ca-time", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v bootVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func TestTheTypeScriptVerdicts(t *testing.T) {
	v := loadBoot(t)
	if len(v.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range v.Cases {
		bundle := v.Bundle
		if c.Bundle != nil {
			bundle = c.Bundle
		}
		wire := []byte(c.Wire)
		if wire == nil {
			wire = []byte("null")
		}
		got, code := VerifySignedTime(wire, bundle, c.Nonce, c.MandatePin, c.CaLeasePqPin.pin(t))
		if c.Expect.OK {
			if code != "" || got != c.Expect.TimeMs {
				t.Errorf("%s: got (%d, %q), want %d", c.Name, got, code, c.Expect.TimeMs)
			}
		} else if code != c.Expect.Code || got != 0 {
			t.Errorf("%s: got (%d, %q), want %q", c.Name, got, code, c.Expect.Code)
		}
	}
}

func TestTheBakedPinsAreTheTypeScriptOnes(t *testing.T) {
	v := loadBoot(t)
	if v.BakedPins.Mandate != BakedMandatePin {
		t.Errorf("mandate pin %s", v.BakedPins.Mandate)
	}
	if want := v.BakedPins.CaLeasePq.pin(t); !reflect.DeepEqual(want, BakedLeasePqPin()) {
		t.Errorf("lease pin %+v, want %+v", BakedLeasePqPin(), want)
	}
}

func TestABundleThatIsNotV1AuthorizesNothing(t *testing.T) {
	v := loadBoot(t)
	raw, _ := parseJSON(v.Bundle)
	if b := bundleFromValue(raw); len(b.mandates) == 0 {
		t.Fatal("the vectors' bundle is empty")
	}
	raw.(map[string]any)["v"] = json.Number("2")
	if b := bundleFromValue(raw); len(b.mandates) != 0 || len(b.endorsements) != 0 {
		t.Fatal("a v2 bundle was read")
	}
	nb, _ := json.Marshal(raw)
	c := v.Cases[0]
	if !c.Expect.OK {
		t.Fatal("case 0 is not the accepted answer")
	}
	if _, code := VerifySignedTime(c.Wire, nb, c.Nonce, c.MandatePin, c.CaLeasePqPin.pin(t)); code != "key-not-authorized" {
		t.Fatalf("got %q", code)
	}
}

func TestIsoDatesParseLikeDateParse(t *testing.T) {
	for s, want := range map[string]int64{
		"1970-01-01T00:00:00.000Z": 0,
		"2026-10-19T01:36:06.489Z": 1_792_373_766_489,
		"2000-02-29T12:00:00Z":     951_825_600_000,
		"1969-12-31T23:59:59.999Z": -1,
	} {
		if got, ok := parseIsoMs(s); !ok || got != want {
			t.Errorf("%s: %d %v", s, got, ok)
		}
	}
	for _, bad := range []string{"", "2026-10-19", "2026-13-01T00:00:00Z", "2026-10-19T01:36:06.48Z", "x026-10-19T01:36:06Z"} {
		if _, ok := parseIsoMs(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestTheMaintainerCaVectors(t *testing.T) {
	b, err := os.ReadFile(repoPath("packages", "protocol", "test-vectors", "maintainer-ca", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	doc, ok := parseJSON(b)
	if !ok {
		t.Fatal("not JSON")
	}
	for _, p := range doc.(map[string]any)["pinHashes"].([]any) {
		h, ok := mandatePinHash(p.(map[string]any)["mandate"])
		want, wantOK := p.(map[string]any)["pinHash"].(string)
		if ok != wantOK || h != want {
			t.Errorf("%v: %q %v", p.(map[string]any)["name"], h, ok)
		}
	}
	for _, raw := range doc.(map[string]any)["cases"].([]any) {
		c := raw.(map[string]any)
		chain := verifyMandateChainFromPin(c["pin"].(string), c["mandates"].([]any))
		if n, _ := asU64(c["chainLength"]); uint64(len(chain)) != n {
			t.Errorf("%v: chain %d, want %d", c["name"], len(chain), n)
		}
		for _, a := range c["at"].([]any) {
			now, _ := asU64(a.(map[string]any)["now"])
			want := []string{}
			for _, k := range a.(map[string]any)["keys"].([]any) {
				want = append(want, k.(string))
			}
			got := append([]string{}, authorizedCaKeys(c["endorsements"].([]any), chain, int64(now))...)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%v at %d: %v, want %v", c["name"], now, got, want)
			}
		}
	}
}

func readJSONDir(t *testing.T, dir string, skipBundle bool) []any {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(names)
	var out []any
	for _, n := range names {
		if skipBundle && filepath.Base(n) == "bundle.json" {
			continue
		}
		b, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		if v, ok := parseJSON(b); ok {
			out = append(out, v)
		}
	}
	return out
}

func TestTheCommittedSnapshotAuthorizesTheLiveCaKey(t *testing.T) {
	mandates := readJSONDir(t, repoPath(".maintainers", "tracks", "ca", "mandates"), false)
	endorsements := readJSONDir(t, repoPath(".maintainers", "ca-endorsements"), true)
	if len(mandates) == 0 {
		t.Fatal("no mandates")
	}
	if h, ok := mandatePinHash(mandates[0]); !ok || h != BakedMandatePin {
		t.Fatalf("origin mandate hashes to %q", h)
	}
	chain := verifyMandateChainFromPin(BakedMandatePin, mandates)
	if len(chain) < 1 {
		t.Fatal("empty chain")
	}
	want := []string{"230ad9ed20e56d79e836690e351cb5538fb4aca9e509d9adc9755da81cd235cc"}
	if got := authorizedCaKeys(endorsements, chain, 1_793_491_200_000); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if got := authorizedCaKeys(endorsements, verifyMandateChainFromPin(strings.Repeat("00", 32), mandates), 1_793_491_200_000); len(got) != 0 {
		t.Fatalf("wrong pin authorized %v", got)
	}
}

func TestStrictJSONNumbers(t *testing.T) {
	for lit, want := range map[string]bool{"1": true, "1.0": false, "-0": false, "1e0": false, "18446744073709551616": false} {
		v, _ := parseJSON([]byte(lit))
		if _, ok := asU64(v); ok != want {
			t.Errorf("as_u64(%s) = %v", lit, ok)
		}
	}
	for lit, want := range map[string]bool{"1.0": true, "-0.0": true, "9007199254740991": true, "9007199254740992": false, "1.5": false, "-1": false} {
		v, _ := parseJSON([]byte(lit))
		if _, ok := safeUint(v, true); ok != want {
			t.Errorf("safe_uint(%s) = %v", lit, ok)
		}
	}
}
