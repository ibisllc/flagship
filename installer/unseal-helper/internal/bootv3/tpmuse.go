package bootv3

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// The lease use counters on a TPM box (pq-suites.md §30.9 step 8, §35.2): LeaseUseSlots slots, each an NV counter
// (TPMA_NV_COUNTER | AUTHREAD | OWNERWRITE) at LeaseUseNVBase+2i and a 32-byte record (OWNERREAD | OWNERWRITE) at
// LeaseUseNVBase+2i+1 holding leaseId(16) ‖ base(8) ‖ expiresAt(8), big-endian. A lease's count is counter − base of
// the slot whose record names it. A slot is free when its record is zero or names a lease expired at bootNow; the
// daemon defines every index (server-daemon bootPqTpm.ts) and writes LeaseUseTpmFile on /boot as the hint. The
// indices are fixed here: the hint only says the TPM holds them.
const (
	LeaseUseSlots   = 4
	LeaseUseNVBase  = 0x01000f52
	LeaseUseTpmFile = "flagship-lease-uses.tpm"
	leaseRecordSize = 32
)

// TpmTool runs one tpm2-tools command, stdin from input, and returns its stdout.
type TpmTool func(input []byte, name string, args ...string) ([]byte, error)

// ExecTpmTool runs the tools from PATH (TPM2TOOLS_TCTI picks the device, as for the projection counter).
func ExecTpmTool(input []byte, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		line := strings.TrimSpace(stderr.String())
		if i := strings.LastIndexByte(line, '\n'); i >= 0 {
			line = line[i+1:]
		}
		return nil, fmt.Errorf("%s: %s", name, line)
	}
	return out, nil
}

// TpmUseStore is the TPM custody of the use counts. Every TPM failure is an error, so the lease is refused and the
// premount asks the phone.
type TpmUseStore struct {
	Tool    TpmTool
	BootNow uint64
}

type leaseRecord struct {
	id              []byte
	base, expiresAt uint64
}

func slotIndex(i, off int) string { return fmt.Sprintf("0x%08x", LeaseUseNVBase+2*i+off) }

func (s TpmUseStore) counter(i int) (uint64, error) {
	idx := slotIndex(i, 0)
	out, err := s.Tool(nil, "tpm2_nvread", idx, "-C", idx, "-s", "8")
	if err != nil {
		return 0, fmt.Errorf("lease use counter %s: %w", idx, err)
	}
	if len(out) != 8 {
		return 0, fmt.Errorf("lease use counter %s: wrong size", idx)
	}
	return binary.BigEndian.Uint64(out), nil
}

func (s TpmUseStore) record(i int) (leaseRecord, error) {
	idx := slotIndex(i, 1)
	out, err := s.Tool(nil, "tpm2_nvread", idx, "-C", "o", "-s", fmt.Sprint(leaseRecordSize))
	if err != nil {
		return leaseRecord{}, fmt.Errorf("lease use record %s: %w", idx, err)
	}
	if len(out) != leaseRecordSize {
		return leaseRecord{}, fmt.Errorf("lease use record %s: wrong size", idx)
	}
	return leaseRecord{id: out[:16], base: binary.BigEndian.Uint64(out[16:24]), expiresAt: binary.BigEndian.Uint64(out[24:32])}, nil
}

// slot finds the slot whose record names id (-1 when none), and the first free slot (-1 when none).
func (s TpmUseStore) slot(id []byte) (named, free int, rec leaseRecord, err error) {
	named, free = -1, -1
	for i := 0; i < LeaseUseSlots; i++ {
		r, err := s.record(i)
		if err != nil {
			return -1, -1, leaseRecord{}, err
		}
		if bytes.Equal(r.id, id) {
			return i, free, r, nil
		}
		if free < 0 && (bytes.Equal(r.id, make([]byte, 16)) || r.expiresAt <= s.BootNow) {
			free = i
		}
	}
	return -1, free, leaseRecord{}, nil
}

func leaseIDBytes(id string) ([]byte, error) {
	if !lowerHex(id, 16) {
		return nil, fail("bad-encoding")
	}
	b, _ := hex.DecodeString(id)
	if bytes.Equal(b, make([]byte, 16)) {
		return nil, fail("bad-encoding")
	}
	return b, nil
}

func (s TpmUseStore) Uses(id string, _ uint64) (uint64, error) {
	b, err := leaseIDBytes(id)
	if err != nil {
		return 0, err
	}
	named, _, rec, err := s.slot(b)
	if err != nil || named < 0 {
		return 0, err
	}
	c, err := s.counter(named)
	if err != nil {
		return 0, err
	}
	if c < rec.base {
		return 0, fmt.Errorf("lease use counter %s is below its base", slotIndex(named, 0))
	}
	return c - rec.base, nil
}

// Consume takes a free slot for a lease that has none (its record written before the first increment, so a crash in
// between leaves the lease at zero uses), then increments the slot's counter.
func (s TpmUseStore) Consume(id string, expiresAt uint64) error {
	b, err := leaseIDBytes(id)
	if err != nil {
		return err
	}
	named, free, _, err := s.slot(b)
	if err != nil {
		return err
	}
	if named < 0 {
		if free < 0 {
			return fail("lease-no-slot")
		}
		c, err := s.counter(free)
		if err != nil {
			return err
		}
		rec := make([]byte, 0, leaseRecordSize)
		rec = append(rec, b...)
		rec = binary.BigEndian.AppendUint64(rec, c)
		rec = binary.BigEndian.AppendUint64(rec, expiresAt)
		idx := slotIndex(free, 1)
		if _, err := s.Tool(rec, "tpm2_nvwrite", idx, "-C", "o", "-i", "-"); err != nil {
			return fmt.Errorf("lease use record %s: %w", idx, err)
		}
		named = free
	}
	idx := slotIndex(named, 0)
	if _, err := s.Tool(nil, "tpm2_nvincrement", idx, "-C", "o"); err != nil {
		return fmt.Errorf("lease use counter %s: %w", idx, err)
	}
	return nil
}

// HasLeaseUseTpm reports whether /boot says the TPM holds the lease use counters.
func HasLeaseUseTpm(bootDir string) bool {
	_, err := os.Stat(bootDir + "/" + LeaseUseTpmFile)
	return err == nil
}
