package bootv3

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func liveFixture(t *testing.T) (string, *RequestWire, []byte) {
	t.Helper()
	v := load(t)
	B := v.Fixtures.BootSign
	w, err := SignRequest(&B.Request, h(B.EdSeed), h(B.MldsaXi), true)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "flagship-boot")
	seed := h(v.Fixtures.Live.ReplyKemSeed)
	if err := WriteLive(dir, w, seed); err != nil {
		t.Fatal(err)
	}
	return dir, w, seed
}

func TestClaimIsAtomicAndSingleUse(t *testing.T) {
	dir, w, seed := liveFixture(t)
	if err := WriteLive(dir, w, seed); err == nil {
		t.Fatal("a second live request with the same nonce was written")
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[string]int{}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := Claim(dir, w.Nonce)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil && string(got) == string(seed):
				codes["ok"]++
			case err != nil:
				codes[Code(err)]++
			default:
				codes["wrong-seed"]++
			}
		}()
	}
	wg.Wait()
	// Every goroutine shares one pid, so the claim's rename is the only arbiter here; losers see request-claimed
	// while the winner has not yet written .used, replayed after.
	if codes["ok"] != 1 || codes["ok"]+codes["request-claimed"]+codes["replayed"] != 8 {
		t.Fatalf("claims: %v", codes)
	}
	if _, err := Claim(dir, w.Nonce); Code(err) != "replayed" {
		t.Fatalf("after use: %v", err)
	}
	left, _ := filepath.Glob(filepath.Join(dir, w.Nonce+".*"))
	for _, f := range left {
		if b := filepath.Base(f); b != w.Nonce+".req" && b != w.Nonce+".used" {
			t.Fatalf("left behind: %s", b)
		}
	}
}

func TestExpireErasesTheKey(t *testing.T) {
	dir, w, _ := liveFixture(t)
	if dead, err := Expire(dir, w.Nonce, w.ExpiresAt-1); err != nil || dead {
		t.Fatalf("before expiry: %v %v", dead, err)
	}
	if dead, err := Expire(dir, w.Nonce, w.ExpiresAt); err != nil || !dead {
		t.Fatalf("at expiry: %v %v", dead, err)
	}
	if _, err := os.Stat(filepath.Join(dir, w.Nonce+".key")); !os.IsNotExist(err) {
		t.Fatal("the reply key survived expiry")
	}
	if _, err := Claim(dir, w.Nonce); Code(err) != "replayed" {
		t.Fatalf("claim after expiry: %v", err)
	}
}
