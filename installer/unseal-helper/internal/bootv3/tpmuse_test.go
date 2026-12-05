package bootv3

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"testing"
)

// fakeTpm holds the slot indices as a TPM would: counters only go up, records are written whole.
type fakeTpm struct {
	counters map[string]uint64
	records  map[string][]byte
	broken   bool
}

func newFakeTpm() *fakeTpm {
	f := &fakeTpm{counters: map[string]uint64{}, records: map[string][]byte{}}
	for i := 0; i < LeaseUseSlots; i++ {
		f.counters[slotIndex(i, 0)] = uint64(100 * (i + 1))
		f.records[slotIndex(i, 1)] = make([]byte, leaseRecordSize)
	}
	return f
}

func (f *fakeTpm) tool(input []byte, name string, args ...string) ([]byte, error) {
	if f.broken {
		return nil, errors.New("no TPM")
	}
	idx := args[0]
	switch name {
	case "tpm2_nvread":
		if c, ok := f.counters[idx]; ok {
			if args[2] != idx {
				return nil, errors.New("counter read needs its own auth")
			}
			return binary.BigEndian.AppendUint64(nil, c), nil
		}
		if r, ok := f.records[idx]; ok {
			n, _ := strconv.Atoi(args[4])
			return append([]byte(nil), r[:n]...), nil
		}
	case "tpm2_nvincrement":
		if _, ok := f.counters[idx]; ok {
			f.counters[idx]++
			return nil, nil
		}
	case "tpm2_nvwrite":
		if _, ok := f.records[idx]; ok && len(input) == leaseRecordSize {
			f.records[idx] = append([]byte(nil), input...)
			return nil, nil
		}
	}
	return nil, fmt.Errorf("%s %v refused", name, args)
}

func leaseID(n int) string { return fmt.Sprintf("%032x", n) }

func TestTpmUseStoreCountsPerLease(t *testing.T) {
	f := newFakeTpm()
	s := TpmUseStore{Tool: f.tool, BootNow: 1000}
	for want := uint64(0); want < 3; want++ {
		n, err := s.Uses(leaseID(1), 5000)
		if err != nil || n != want {
			t.Fatalf("uses = %d, %v; want %d", n, err, want)
		}
		if err := s.Consume(leaseID(1), 5000); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := s.Uses(leaseID(2), 5000); n != 0 {
		t.Fatalf("another lease starts at %d", n)
	}
	if err := s.Consume(leaseID(2), 5000); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.Uses(leaseID(1), 5000); n != 3 {
		t.Fatalf("the first lease moved to %d", n)
	}
}

func TestTpmUseStoreSlotsRunOutUntilALeaseExpires(t *testing.T) {
	f := newFakeTpm()
	s := TpmUseStore{Tool: f.tool, BootNow: 1000}
	for i := 1; i <= LeaseUseSlots; i++ {
		if err := s.Consume(leaseID(i), uint64(2000*i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Consume(leaseID(9), 9000); Code(err) != "lease-no-slot" {
		t.Fatalf("a fifth lease: %v", err)
	}
	later := TpmUseStore{Tool: f.tool, BootNow: 2000}
	if err := later.Consume(leaseID(9), 9000); err != nil {
		t.Fatalf("the expired lease's slot is not reused: %v", err)
	}
	if n, _ := later.Uses(leaseID(9), 9000); n != 1 {
		t.Fatalf("the reused slot counts %d", n)
	}
	if n, _ := later.Uses(leaseID(1), 2000); n != 0 {
		t.Fatalf("the expired lease still has a slot (%d uses)", n)
	}
}

func TestTpmUseStoreFailsClosed(t *testing.T) {
	f := newFakeTpm()
	f.broken = true
	s := TpmUseStore{Tool: f.tool, BootNow: 1000}
	if _, err := s.Uses(leaseID(1), 5000); err == nil {
		t.Fatal("an unreadable TPM reads as zero uses")
	}
	if err := s.Consume(leaseID(1), 5000); err == nil {
		t.Fatal("an unreadable TPM took a use")
	}
	if _, err := (TpmUseStore{Tool: newFakeTpm().tool}).Uses(leaseID(0), 5000); Code(err) != "bad-encoding" {
		t.Fatalf("the all-zero lease id (a free record) is accepted: %v", err)
	}
}
