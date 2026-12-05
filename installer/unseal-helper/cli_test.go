package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/flagship/installer/unseal-helper/internal/bootv3"
)

// The CLI over a /boot built from the boot-unlock-v3 vectors' fixtures; the checks themselves are covered case by
// case in internal/bootv3.

type vectors struct {
	Now      uint64 `json:"now"`
	Fixtures struct {
		StkPub, KBoot, LeaseKemSeed string
		Live                        struct{ Nonce, BootKeyID, ReplyKemSeed string } `json:"live"`
		Projections                 map[string]json.RawMessage                      `json:"projections"`
		BootSign                    struct {
			EdSeed  string         `json:"edSeed"`
			MldsaXi string         `json:"mldsaXi"`
			Request bootv3.Request `json:"request"`
		} `json:"bootSign"`
	} `json:"fixtures"`
	Cases []struct {
		Name   string                     `json:"name"`
		Input  map[string]json.RawMessage `json:"input"`
		Output map[string]any             `json:"output"`
	} `json:"cases"`
}

func loadVectors(t *testing.T) *vectors {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "packages", "protocol", "test-vectors", "boot-unlock-v3", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func (v *vectors) input(t *testing.T, name, key string) []byte {
	for _, c := range v.Cases {
		if c.Name == name {
			return c.Input[key]
		}
	}
	t.Fatalf("no case %s", name)
	return nil
}

func (v *vectors) output(t *testing.T, name string) string {
	for _, c := range v.Cases {
		if c.Name == name {
			return c.Output["P"].(string)
		}
	}
	t.Fatalf("no case %s", name)
	return ""
}

func put(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func bootDir(t *testing.T, v *vectors) string {
	t.Helper()
	d := t.TempDir()
	F := v.Fixtures
	put(t, d, "flagship-unlock-authority", string(F.Projections["main"]))
	put(t, d, "flagship-unlock-authority.floor", "7\n")
	put(t, d, "flagship-stk-hybrid.pub", F.StkPub+"\n")
	put(t, d, "flagship-boot-share.key", `{"v":1,"shares":[{"gen":1,"key":"`+F.KBoot+`"}]}`)
	put(t, d, "flagship-lease-kem.key", F.LeaseKemSeed+"\n")
	put(t, d, "flagship-boot-mldsa.key", F.BootSign.MldsaXi+"\n")
	seed, _ := hex.DecodeString(F.BootSign.EdSeed)
	der := append([]byte{0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20}, seed...)
	put(t, d, "flagship-boot-key.pem", "-----BEGIN PRIVATE KEY-----\n"+base64.StdEncoding.EncodeToString(der)+"\n-----END PRIVATE KEY-----\n")
	return d
}

func cli(args ...string) (string, error) {
	var out bytes.Buffer
	err := run(args, strings.NewReader(""), &out)
	return strings.TrimSpace(out.String()), err
}

func TestCLIProjection(t *testing.T) {
	v := loadVectors(t)
	d := bootDir(t, v)
	out, err := cli("projection", "--boot-dir", d)
	if err != nil || !strings.Contains(out, `"version":7`) || !strings.Contains(out, `"unlockMode":"lease"`) {
		t.Fatalf("%s %v", out, err)
	}
	// A TPM counter ahead of the projection refuses it.
	if _, err := cli("projection", "--boot-dir", d, "--tpm-floor", "8"); bootv3.Code(err) != "unlock-below-floor" {
		t.Fatalf("tpm floor: %v", err)
	}
	// So does an unreadable floor file.
	put(t, d, "flagship-unlock-authority.floor", "seven")
	if _, err := cli("projection", "--boot-dir", d); err == nil {
		t.Fatal("an unreadable floor was ignored")
	}
}

func TestCLIReplyClaimsOnlyAfterTheChecks(t *testing.T) {
	v := loadVectors(t)
	d := bootDir(t, v)
	run := filepath.Join(t.TempDir(), "run")
	B := v.Fixtures.BootSign
	w, err := bootv3.SignRequest(&B.Request, mustHex(B.EdSeed), mustHex(B.MldsaXi), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := bootv3.WriteLive(run, w, mustHex(v.Fixtures.Live.ReplyKemSeed)); err != nil {
		t.Fatal(err)
	}
	now := "1790000000000"
	args := func(reply string) []string {
		return []string{"reply", "--boot-dir", d, "--run-dir", run, "--nonce-hex", w.Nonce, "--now-ms", now, "--response-json", put(t, t.TempDir(), "r.json", reply)}
	}
	// A reply that fails the checks leaves the request live.
	if _, err := cli(args(string(v.input(t, "reply-ciphertext-swap", "reply")))...); bootv3.Code(err) != "bad-signature" {
		t.Fatalf("swap: %v", err)
	}
	out, err := cli(args(string(v.input(t, "reply-unlock-ok", "reply")))...)
	if err != nil || out != v.output(t, "reply-unlock-ok") {
		t.Fatalf("ok: %s %v", out, err)
	}
	if _, err := cli(args(string(v.input(t, "reply-unlock-ok", "reply")))...); bootv3.Code(err) != "replayed" {
		t.Fatalf("replay: %v", err)
	}
}

func TestCLILeaseCountsUses(t *testing.T) {
	v := loadVectors(t)
	d := bootDir(t, v)
	lease := put(t, t.TempDir(), "lease.json", string(v.input(t, "lease-ok", "lease")))
	for i := 0; i < 3; i++ {
		out, err := cli("lease", "--boot-dir", d, "--now-ms", "1790000000000", "--lease-json", lease)
		if err != nil || out != v.output(t, "lease-ok") {
			t.Fatalf("use %d: %s %v", i+1, out, err)
		}
	}
	if _, err := cli("lease", "--boot-dir", d, "--now-ms", "1790000000000", "--lease-json", lease); bootv3.Code(err) != "lease-exhausted" {
		t.Fatalf("fourth use: %v", err)
	}
	// The time floor raises bootNow past the lease's end.
	put(t, d, "flagship-time-floor", "1792592000000\n")
	if _, err := cli("lease", "--boot-dir", d, "--now-ms", "1", "--lease-json", lease); bootv3.Code(err) != "expired" {
		t.Fatalf("time floor: %v", err)
	}
}

func TestCLIRequestThenExpire(t *testing.T) {
	v := loadVectors(t)
	d := bootDir(t, v)
	run := filepath.Join(t.TempDir(), "run")
	nonce := strings.Repeat("ab", 32)
	out, err := cli("request", "--boot-dir", d, "--run-dir", run, "--nonce-hex", nonce, "--server-domain", "Home.Quiet-Harbour.flagship.services", "--now-ms", "1790000000000")
	if err != nil {
		t.Fatal(err)
	}
	var w bootv3.RequestWire
	if err := json.Unmarshal([]byte(out), &w); err != nil || w.V != 3 || w.ProjVersion != 7 || w.ShareGen != 1 || w.ServerDomain != "home.quiet-harbour.flagship.services" ||
		w.BootKeyID != v.Fixtures.Live.BootKeyID || w.ExpiresAt != 1790000000000+bootv3.RequestLifetimeMs {
		t.Fatalf("request: %s %v", out, err)
	}
	if _, err := os.Stat(filepath.Join(run, nonce+".key")); err != nil {
		t.Fatal(err)
	}
	if out, _ := cli("expire", "--boot-dir", d, "--run-dir", run, "--nonce-hex", nonce, "--now-ms", "1790000000001"); out != "live" {
		t.Fatalf("live: %s", out)
	}
	if out, _ := cli("expire", "--boot-dir", d, "--run-dir", run, "--nonce-hex", nonce, "--now-ms", "1790021600000"); out != "expired" {
		t.Fatalf("expired: %s", out)
	}
	if _, err := os.Stat(filepath.Join(run, nonce+".key")); !os.IsNotExist(err) {
		t.Fatal("the reply key survived expiry")
	}
}
