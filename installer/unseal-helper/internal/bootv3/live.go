package bootv3

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The live request on tmpfs (pq-suites.md §30.8): <dir>/<nonce>.key holds the one-time reply key (hex seed, 0600),
// <dir>/<nonce>.req the request the box posted. A helper that receives a reply claims the request by renaming the
// key to <nonce>.claimed.<pid>; only the process whose rename succeeds opens it. Single use rests on that claim and
// the <nonce>.used marker (and at .com on consumeResponse), not on the erasure, which is best effort.

func nonceOK(n string) bool { return lowerHex(n, 32) }

// WriteLive stores a new live request: its reply key (created exclusively) and the request body.
func WriteLive(dir string, w *RequestWire, replyKemSeed []byte) error {
	if !nonceOK(w.Nonce) || len(replyKemSeed) != 32 {
		return fail("bad-encoding")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	body, _ := json.Marshal(w)
	if err := writeExclusive(filepath.Join(dir, w.Nonce+".req"), append(body, '\n'), 0o600); err != nil {
		return err
	}
	return writeExclusive(filepath.Join(dir, w.Nonce+".key"), []byte(hex.EncodeToString(replyKemSeed)+"\n"), 0o600)
}

func writeExclusive(path string, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	if serr := f.Sync(); werr == nil {
		werr = serr
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

// ReadLiveRequest reads the request body the box posted for nonce.
func ReadLiveRequest(dir, nonce string) (*RequestWire, error) {
	if !nonceOK(nonce) {
		return nil, fail("bad-encoding")
	}
	b, err := os.ReadFile(filepath.Join(dir, nonce+".req"))
	if err != nil {
		return nil, err
	}
	var w RequestWire
	if json.Unmarshal(b, &w) != nil || w.Nonce != nonce {
		return nil, fail("bad-encoding")
	}
	return &w, nil
}

// erase overwrites path with zeros, syncs and unlinks it (best effort).
func erase(path string) {
	if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
		if st, err := f.Stat(); err == nil {
			_, _ = f.Write(make([]byte, st.Size()))
			_ = f.Sync()
		}
		_ = f.Close()
	}
	_ = os.Remove(path)
}

// Claim takes the live request's reply key: rename, read, erase, then mark the nonce used. Another helper that
// claimed first leaves this one request-claimed; a nonce already used is replayed.
func Claim(dir, nonce string) ([]byte, error) {
	if !nonceOK(nonce) {
		return nil, fail("bad-encoding")
	}
	key := filepath.Join(dir, nonce+".key")
	claimed := filepath.Join(dir, nonce+".claimed."+strconv.Itoa(os.Getpid()))
	if err := os.Rename(key, claimed); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if _, uerr := os.Stat(filepath.Join(dir, nonce+".used")); uerr == nil {
				return nil, fail("replayed")
			}
			return nil, fail("request-claimed")
		}
		return nil, err
	}
	b, rerr := os.ReadFile(claimed)
	erase(claimed)
	if merr := writeExclusive(filepath.Join(dir, nonce+".used"), nil, 0o600); merr != nil && !errors.Is(merr, os.ErrExist) {
		wipe(b)
		return nil, merr
	}
	if rerr != nil {
		return nil, rerr
	}
	defer wipe(b)
	seed, derr := hex.DecodeString(strings.TrimSuffix(string(b), "\n"))
	if derr != nil || len(seed) != 32 {
		wipe(seed)
		return nil, fail("bad-encoding")
	}
	return seed, nil
}

// Expire is §30.8's expiry: once now >= the request's expiresAt its unclaimed reply key is erased and the nonce marked
// used, so the premount makes a fresh request. It reports whether the request is (now) dead.
func Expire(dir, nonce string, now uint64) (bool, error) {
	w, err := ReadLiveRequest(dir, nonce)
	if errors.Is(err, os.ErrNotExist) {
		// Already expired or claimed: the nonce stays spent, so expiring it again is a no-op.
		if _, e := os.Stat(filepath.Join(dir, nonce+".used")); e == nil {
			erase(filepath.Join(dir, nonce+".key"))
			return true, nil
		}
	}
	if err != nil {
		return false, err
	}
	if now < w.ExpiresAt {
		return false, nil
	}
	erase(filepath.Join(dir, nonce+".key"))
	_ = os.Remove(filepath.Join(dir, nonce+".req"))
	if err := writeExclusive(filepath.Join(dir, nonce+".used"), nil, 0o600); err != nil && !errors.Is(err, os.ErrExist) {
		return true, err
	}
	return true, nil
}

// FileUseStore counts lease uses in <Dir>/<leaseId> (decimal, written whole and fsynced, the directory too): the
// software custody of §30.9 step 8. An unreadable count fails closed.
type FileUseStore struct{ Dir string }

func (s FileUseStore) path(id string) (string, error) {
	if !lowerHex(id, 16) {
		return "", fail("bad-encoding")
	}
	return filepath.Join(s.Dir, id), nil
}

func (s FileUseStore) Uses(id string, _ uint64) (uint64, error) {
	p, err := s.path(id)
	if err != nil {
		return 0, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("lease use count: %w", err)
	}
	t := strings.TrimSuffix(string(b), "\n")
	n, perr := strconv.ParseUint(t, 10, 64)
	if t == "" || len(t) > 16 || perr != nil {
		return 0, fmt.Errorf("lease use count %s is unreadable", id)
	}
	return n, nil
}

func (s FileUseStore) Consume(id string, expiresAt uint64) error {
	n, err := s.Uses(id, expiresAt)
	if err != nil {
		return err
	}
	p, _ := s.path(id)
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", p, os.Getpid())
	_ = os.Remove(tmp)
	if err := writeExclusive(tmp, []byte(strconv.FormatUint(n+1, 10)+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	d, err := os.Open(s.Dir)
	if err != nil {
		return err
	}
	serr := d.Sync()
	_ = d.Close()
	return serr
}

// ReadBootShare returns K_boot of generation gen from /boot/flagship-boot-share.key ({v:1, shares:[{gen, key}]}),
// the software custody; the TPM custody hands the premount the key of the generation the projection names.
func ReadBootShare(path string, gen uint64) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer wipe(b)
	var f struct {
		V      int `json:"v"`
		Shares []struct {
			Gen uint64 `json:"gen"`
			Key string `json:"key"`
		} `json:"shares"`
	}
	if json.Unmarshal(b, &f) != nil || f.V != 1 {
		return nil, fmt.Errorf("the boot share file is unreadable")
	}
	for _, s := range f.Shares {
		if s.Gen == gen && lowerHex(s.Key, BootSecretLen) {
			return hex.DecodeString(s.Key)
		}
	}
	return nil, fail("share-gen-mismatch")
}
