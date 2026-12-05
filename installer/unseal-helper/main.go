// Command flagship-unseal is the premount's unlock v3 helper (docs/architecture-v2/pq-suites.md §30.3-§30.9): a
// static binary for the pre-unlock initramfs, where the node runtime and @flagship/protocol sit on the still-locked
// root. Every check is exact agreement with the STK-signed /boot projection, read at bootNow = max(clock, the
// daemon's time floor, a CA-signed time the caller checked).
//
//	flagship-unseal projection   verify the projection; print {version, stateHash, shareGen, unlockMode}
//	flagship-unseal request      sign a request bound to the projection; write its one-time reply key to the run dir
//	flagship-unseal expire       erase a request's reply key once it has expired (exit 0 "expired" / "live")
//	flagship-unseal reply        check a reply (§30.5 steps 1-8), claim the request's key, open it: prints P
//	flagship-unseal lease        open a lease through §30.9's verifier with a durable use count: prints P
//	flagship-unseal ohttp-seal | ohttp-open
//
// The /boot files come from --boot-dir: flagship-unlock-authority (the projection), flagship-unlock-authority.floor
// (its floor; --tpm-floor adds the TPM counter's), flagship-stk-hybrid.pub (the STK hybrid key, hex),
// flagship-time-floor, flagship-ca-trust.json (the ca-track snapshot --signed-time is checked under),
// flagship-boot-key.pem and flagship-boot-mldsa.key (the boot key), flagship-boot-share.key (K_boot, software custody;
// --k-boot-file for the TPM's) and flagship-lease-uses/ (lease use counts, software custody; flagship-lease-uses.tpm
// says the TPM's slot counters hold them instead). The live request is in --run-dir (tmpfs).
//
// On a refusal it prints the code to stderr and exits non-zero; on success P is printed as hex (or --raw bytes).
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/flagship/installer/unseal-helper/internal/bootv3"
	"github.com/flagship/installer/unseal-helper/internal/catime"
	"github.com/flagship/installer/unseal-helper/internal/unseal"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "flagship-unseal: "+err.Error())
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("give a command: projection, request, expire, reply, lease, ohttp-seal or ohttp-open")
	}
	switch args[0] {
	case "ohttp-seal":
		return runOhttpSeal(args[1:], stdout)
	case "ohttp-open":
		return runOhttpOpen(args[1:], stdout)
	case "projection", "request", "expire", "reply", "lease":
		return runUnlock(args[0], args[1:], stdin, stdout)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

type common struct {
	bootDir, runDir, nonce, kBootFile string
	nowMs, tpmFloor                   string
	signedTime, timeNonce, timeUptime string
	raw                               bool
}

func (c *common) boot(name string) string { return filepath.Join(c.bootDir, name) }

func runUnlock(cmd string, args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("flagship-unseal "+cmd, flag.ContinueOnError)
	c := &common{}
	fs.StringVar(&c.bootDir, "boot-dir", "", "where the /boot files are (/boot when unset)")
	fs.StringVar(&c.runDir, "run-dir", "", "the live request's directory, on tmpfs (/run/flagship-boot when unset)")
	fs.StringVar(&c.nonce, "nonce-hex", "", "the live request's nonce (32 bytes hex)")
	fs.StringVar(&c.nowMs, "now-ms", "", "the clock, epoch ms (default: the system clock)")
	fs.StringVar(&c.signedTime, "signed-time", "", ".com's POST /api/time answer to --time-nonce, checked under /boot/flagship-ca-trust.json")
	fs.StringVar(&c.timeNonce, "time-nonce", "", "the nonce the --signed-time answer must carry (32 bytes hex)")
	fs.StringVar(&c.timeUptime, "signed-time-uptime-ms", "", "the uptime, ms, when the --signed-time answer arrived")
	fs.StringVar(&c.tpmFloor, "tpm-floor", "", "the projection floor the TPM counter holds (counter minus base)")
	fs.StringVar(&c.kBootFile, "k-boot-file", "", "K_boot of the projection's generation, hex ('-' for stdin); default the software custody file")
	fs.BoolVar(&c.raw, "raw", false, "write P as raw bytes instead of hex")
	serverDomain := fs.String("server-domain", "", "this box's name (request)")
	responseJSON := fs.String("response-json", "", "the reply as .com returned it ('-' for stdin)")
	leaseJSON := fs.String("lease-json", "", "the lease as .com returned it ('-' for stdin)")
	leaseKemKey := fs.String("lease-kem-key", "", "the lease key seed, hex ('-' for stdin); default /boot/flagship-lease-kem.key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if c.bootDir == "" {
		c.bootDir = "/boot"
	}
	if c.runDir == "" {
		c.runDir = "/run/flagship-boot"
	}
	stdinUsers := 0
	for _, s := range []string{c.kBootFile, *responseJSON, *leaseJSON, *leaseKemKey} {
		if s == "-" {
			stdinUsers++
		}
	}
	if stdinUsers > 1 {
		return fmt.Errorf("only one input may come from stdin")
	}
	now, err := c.bootNow()
	if err != nil {
		return err
	}
	if cmd == "expire" {
		dead, err := bootv3.Expire(c.runDir, c.nonce, now)
		if err != nil {
			return err
		}
		state := "live"
		if dead {
			state = "expired"
		}
		_, err = io.WriteString(stdout, state+"\n")
		return err
	}
	stk, err := readHexFile(c.boot("flagship-stk-hybrid.pub"), unseal.HybridSigPublicKeyLen)
	if err != nil {
		return fmt.Errorf("the STK hybrid key: %w", err)
	}
	projFile, err := os.ReadFile(c.boot("flagship-unlock-authority"))
	if err != nil {
		return fmt.Errorf("the unlock projection: %w", err)
	}
	floor, err := c.floor()
	if err != nil {
		return err
	}
	p, err := bootv3.VerifyProjection(projFile, stk, floor)
	if err != nil {
		return err
	}
	switch cmd {
	case "projection":
		out, _ := json.Marshal(map[string]any{"version": p.Version, "stateHash": p.StateHash, "shareGen": p.ShareGen, "unlockMode": p.UnlockMode})
		_, err = stdout.Write(append(out, '\n'))
		return err

	case "request":
		if *serverDomain == "" || c.nonce == "" {
			return fmt.Errorf("--server-domain and --nonce-hex are required")
		}
		pem, err := os.ReadFile(c.boot("flagship-boot-key.pem"))
		if err != nil {
			return fmt.Errorf("the boot key: %w", err)
		}
		ed, err := unseal.SeedFromPKCS8PEM(pem)
		wipe(pem)
		if err != nil {
			return err
		}
		defer wipe(ed)
		ml, err := readHexFile(c.boot("flagship-boot-mldsa.key"), 32)
		if err != nil {
			return fmt.Errorf("the boot key's ML-DSA seed: %w", err)
		}
		defer wipe(ml)
		reply := make([]byte, 32)
		defer wipe(reply)
		if _, err := io.ReadFull(rand.Reader, reply); err != nil {
			return fmt.Errorf("no randomness for the reply key: %w", err)
		}
		pk := unseal.HybridPublicKey(ed, ml)
		r := &bootv3.Request{
			ServerDomain: strings.ToLower(*serverDomain), BootPubHex: hex.EncodeToString(pk[:32]), BootKeyID: bootv3.SigKeyID(pk),
			Nonce: strings.ToLower(c.nonce), ReplyKemPub: hex.EncodeToString(unseal.KemPublicKey(reply)),
			IssuedAt: now, ExpiresAt: now + bootv3.RequestLifetimeMs, ProjVersion: p.Version, ProjHash: p.StateHash, ShareGen: p.ShareGen,
		}
		w, err := bootv3.SignRequest(r, ed, ml, false)
		if err != nil {
			return err
		}
		if err := bootv3.WriteLive(c.runDir, w, reply); err != nil {
			return err
		}
		out, _ := json.Marshal(w)
		_, err = stdout.Write(append(out, '\n'))
		return err

	case "reply":
		if c.nonce == "" || *responseJSON == "" {
			return fmt.Errorf("--nonce-hex and --response-json are required")
		}
		live, err := bootv3.ReadLiveRequest(c.runDir, strings.ToLower(c.nonce))
		if err != nil {
			return fmt.Errorf("the live request: %w", err)
		}
		body, err := readInput(*responseJSON, stdin)
		if err != nil {
			return err
		}
		checked, err := bootv3.CheckReply(bootv3.ReplyCheck{Reply: body, Projection: projFile, StkPub: stk, Floor: floor, BootNow: now,
			Nonce: live.Nonce, BootKeyID: live.BootKeyID, ReplyKemPub: mustHex(live.ReplyKemPub)})
		if err != nil {
			return err
		}
		var kBoot []byte
		if checked.Reply.Kind == "unlock" {
			if kBoot, err = c.kBoot(p.ShareGen, stdin); err != nil {
				return err
			}
			defer wipe(kBoot)
		}
		seed, err := bootv3.Claim(c.runDir, live.Nonce)
		if err != nil {
			return err
		}
		defer wipe(seed)
		P, err := checked.Open(seed, kBoot)
		if err != nil {
			return err
		}
		return c.emit(stdout, P)

	case "lease":
		if *leaseJSON == "" {
			return fmt.Errorf("--lease-json is required")
		}
		body, err := readInput(*leaseJSON, stdin)
		if err != nil {
			return err
		}
		lk := *leaseKemKey
		if lk == "" {
			lk = c.boot("flagship-lease-kem.key")
		}
		seed, err := readSeed(lk, stdin)
		if err != nil {
			return fmt.Errorf("the lease key: %w", err)
		}
		defer wipe(seed)
		kBoot, err := c.kBoot(p.ShareGen, stdin)
		if err != nil {
			return err
		}
		defer wipe(kBoot)
		P, _, err := bootv3.OpenLease(bootv3.LeaseInput{Lease: body, Projection: projFile, StkPub: stk, Floor: floor, BootNow: now,
			LeaseKemSeed: seed, KBoot: kBoot, Store: c.useStore(now)})
		if err != nil {
			return err
		}
		return c.emit(stdout, P)
	}
	return nil
}

func (c *common) emit(stdout io.Writer, P []byte) error {
	defer wipe(P)
	if c.raw {
		_, err := stdout.Write(P)
		return err
	}
	_, err := io.WriteString(stdout, hex.EncodeToString(P)+"\n")
	return err
}

// bootNow is max(clock, /boot/flagship-time-floor, the CA-signed time advanced by the uptime since it arrived). An
// answer that does not verify only loses the CA term: the clock raised to the floor is the weaker fallback.
func (c *common) bootNow() (uint64, error) {
	rtc := uint64(time.Now().UnixMilli())
	if c.nowMs != "" {
		n, err := strconv.ParseUint(c.nowMs, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("--now-ms is not a number")
		}
		rtc = n
	}
	ca, err := c.caTime()
	if err != nil {
		return 0, err
	}
	f, _ := readDecimal(c.boot("flagship-time-floor"))
	return bootv3.BootNow(rtc, f, ca), nil
}

func (c *common) caTime() (uint64, error) {
	if c.signedTime == "" {
		return 0, nil
	}
	if !isHex32(c.timeNonce) {
		return 0, fmt.Errorf("--time-nonce must be 32 bytes of lowercase hex")
	}
	var at uint64
	if c.timeUptime != "" {
		n, err := strconv.ParseUint(c.timeUptime, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("--signed-time-uptime-ms is not a number")
		}
		at = n
	}
	wire, err := os.ReadFile(c.signedTime)
	if err != nil {
		return 0, nil
	}
	bundle, err := os.ReadFile(c.boot(catime.BootCaTrustFile))
	if err != nil {
		return 0, nil
	}
	t, code := catime.VerifySignedTime(wire, bundle, c.timeNonce, catime.BakedMandatePin, catime.BakedLeasePqPin())
	if code != "" {
		return 0, nil
	}
	if up, ok := uptimeMs(); ok && c.timeUptime != "" && up > at {
		t += up - at
	}
	return t, nil
}

func isHex32(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

// uptimeMs reads CLOCK_BOOTTIME through /proc/uptime ("12345.67 ...").
func uptimeMs() (uint64, bool) {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, false
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0, false
	}
	sec, frac, _ := strings.Cut(f[0], ".")
	s, err := strconv.ParseUint(sec, 10, 64)
	if err != nil {
		return 0, false
	}
	ms := s * 1000
	if frac != "" {
		frac = (frac + "000")[:3]
		x, err := strconv.ParseUint(frac, 10, 64)
		if err != nil {
			return 0, false
		}
		ms += x
	}
	return ms, true
}

// useStore is the TPM's lease use counters when /boot says it holds them, else the count files on /boot. An
// unreadable TPM refuses the lease; it never falls back to the files.
func (c *common) useStore(now uint64) bootv3.UseStore {
	if bootv3.HasLeaseUseTpm(c.bootDir) {
		return bootv3.TpmUseStore{Tool: bootv3.ExecTpmTool, BootNow: now}
	}
	return bootv3.FileUseStore{Dir: c.boot("flagship-lease-uses")}
}

// floor is the larger of the floor file and the TPM counter's floor. A floor file that exists but is unreadable
// fails closed.
func (c *common) floor() (uint64, error) {
	f, err := readDecimal(c.boot("flagship-unlock-authority.floor"))
	if err != nil && !os.IsNotExist(err) {
		return 0, fmt.Errorf("the projection floor is unreadable")
	}
	if c.tpmFloor != "" {
		t, perr := strconv.ParseUint(c.tpmFloor, 10, 64)
		if perr != nil {
			return 0, fmt.Errorf("--tpm-floor is not a number")
		}
		if t > f {
			f = t
		}
	}
	return f, nil
}

func (c *common) kBoot(gen uint64, stdin io.Reader) ([]byte, error) {
	if c.kBootFile == "" {
		return bootv3.ReadBootShare(c.boot("flagship-boot-share.key"), gen)
	}
	b, err := readInput(c.kBootFile, stdin)
	if err != nil {
		return nil, err
	}
	defer wipe(b)
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != bootv3.BootSecretLen {
		wipe(k)
		return nil, fmt.Errorf("--k-boot-file must hold %d bytes as hex", bootv3.BootSecretLen)
	}
	return k, nil
}

// readDecimal reads the floor files as the Rust boot client does: decimal, at most 16 digits, one optional newline.
func readDecimal(path string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	t := strings.TrimSuffix(string(b), "\n")
	if t == "" || len(t) > 16 || strings.Trim(t, "0123456789") != "" {
		return 0, fmt.Errorf("%s is not a decimal", path)
	}
	return strconv.ParseUint(t, 10, 64)
}

func readInput(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(io.LimitReader(stdin, 1<<20))
	}
	return os.ReadFile(path)
}

func readHexFile(path string, n int) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer wipe(b)
	k, err := hex.DecodeString(strings.TrimSuffix(string(b), "\n"))
	if err != nil || len(k) != n {
		wipe(k)
		return nil, fmt.Errorf("%s must hold %d bytes as hex", path, n)
	}
	return k, nil
}

func readSeed(path string, stdin io.Reader) ([]byte, error) {
	b, err := readInput(path, stdin)
	if err != nil {
		return nil, err
	}
	defer wipe(b)
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != 32 {
		wipe(k)
		return nil, fmt.Errorf("must hold a 32-byte seed as hex")
	}
	return k, nil
}

func mustHex(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
