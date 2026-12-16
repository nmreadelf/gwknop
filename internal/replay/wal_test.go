package replay

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func makeDigest(n uint64) [32]byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], n)
	return sha256.Sum256(b[:])
}

func TestReplayPersistenceAndRestart(t *testing.T) {
	dir := t.TempDir()
	walPath := filepath.Join(dir, "replay.wal")
	now := time.Unix(1700000000, 0)

	s, err := Open(Options{
		Path:       walPath,
		MaxEntries: 100,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	d := makeDigest(1)
	if err := s.CheckAndRecord(d, now.Unix()+60); err != nil {
		t.Fatalf("first CheckAndRecord failed: %v", err)
	}
	if err := s.CheckAndRecord(d, now.Unix()+60); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected ErrReplay, got %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Reopen (simulate daemon restart) within validity window.
	s2, err := Open(Options{
		Path:       walPath,
		MaxEntries: 100,
		Now:        func() time.Time { return now.Add(30 * time.Second) },
	})
	if err != nil {
		t.Fatalf("reopen failed: %v", err)
	}
	defer s2.Close()

	if err := s2.CheckAndRecord(d, now.Unix()+60); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected ErrReplay after restart, got %v", err)
	}
}

func TestReplayConcurrentAtomicity(t *testing.T) {
	dir := t.TempDir()
	walPath := filepath.Join(dir, "replay.wal")
	now := time.Unix(1700000000, 0)

	s, err := Open(Options{
		Path:       walPath,
		MaxEntries: 100,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer s.Close()

	d := makeDigest(999)
	const workers = 16
	var accepted atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := s.CheckAndRecord(d, now.Unix()+60); err == nil {
				accepted.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if accepted.Load() != 1 {
		t.Fatalf("expected exactly 1 accepted, got %d", accepted.Load())
	}
}

func TestReplayCapacityFailClosed(t *testing.T) {
	dir := t.TempDir()
	walPath := filepath.Join(dir, "replay.wal")
	cur := time.Unix(1700000000, 0)

	s, err := Open(Options{
		Path:       walPath,
		MaxEntries: 2,
		Now:        func() time.Time { return cur },
	})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer s.Close()

	if err := s.CheckAndRecord(makeDigest(1), cur.Unix()+60); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckAndRecord(makeDigest(2), cur.Unix()+60); err != nil {
		t.Fatal(err)
	}
	// Capacity full with unexpired records -> must fail closed, never evict!
	if err := s.CheckAndRecord(makeDigest(3), cur.Unix()+60); !errors.Is(err, ErrCapacityFull) {
		t.Fatalf("expected ErrCapacityFull, got %v", err)
	}
	// Original records must still be protected.
	if err := s.CheckAndRecord(makeDigest(1), cur.Unix()+60); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected ErrReplay for record 1, got %v", err)
	}

	// Advance time past expiry -> now expired records can be purged and new ones accepted.
	cur = cur.Add(61 * time.Second)
	if err := s.CheckAndRecord(makeDigest(3), cur.Unix()+60); err != nil {
		t.Fatalf("expected success after expiry purge, got %v", err)
	}
}

func TestReplayWALRecoveryTailAndMidCorruption(t *testing.T) {
	dir := t.TempDir()
	walPath := filepath.Join(dir, "replay.wal")
	now := time.Unix(1700000000, 0)

	s, err := Open(Options{
		Path:       walPath,
		MaxEntries: 100,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CheckAndRecord(makeDigest(1), now.Unix()+60); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckAndRecord(makeDigest(2), now.Unix()+60); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// 1. Append partial garbage tail (10 bytes) + leftover .tmp file.
	f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if err := os.WriteFile(walPath+".tmp", []byte("stale tmp"), 0o600); err != nil {
		t.Fatal(err)
	}

	var warns int
	s2, err := Open(Options{
		Path:       walPath,
		MaxEntries: 100,
		Now:        func() time.Time { return now },
		OnWarn:     func(string) { warns++ },
	})
	if err != nil {
		t.Fatalf("expected tail truncation recovery, got %v", err)
	}
	if warns < 2 {
		t.Fatalf("expected warnings for leftover tmp and truncated tail, got %d", warns)
	}
	if s2.ActiveCount() != 2 {
		t.Fatalf("expected 2 recovered entries, got %d", s2.ActiveCount())
	}
	_ = s2.Close()

	// 2. Corrupt last full record -> must fail closed on startup (never auto-truncate full record).
	data, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}
	corruptLast := append([]byte(nil), data...)
	corruptLast[len(corruptLast)-10] ^= 0xff
	if err := os.WriteFile(walPath, corruptLast, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{
		Path:       walPath,
		MaxEntries: 100,
		Now:        func() time.Time { return now },
	}); !errors.Is(err, ErrCorruptedWAL) {
		t.Fatalf("expected ErrCorruptedWAL for corrupted last full record, got %v", err)
	}

	// 3. Corrupt first (middle) record -> must fail closed on startup.
	corruptFirst := append([]byte(nil), data...)
	corruptFirst[5] ^= 0xff
	if err := os.WriteFile(walPath, corruptFirst, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{
		Path:       walPath,
		MaxEntries: 100,
		Now:        func() time.Time { return now },
	}); !errors.Is(err, ErrCorruptedWAL) {
		t.Fatalf("expected ErrCorruptedWAL for mid-file corruption, got %v", err)
	}
}

func TestReplayCompactionAndClockRollback(t *testing.T) {
	dir := t.TempDir()
	walPath := filepath.Join(dir, "replay.wal")
	cur := time.Unix(1700000000, 0)

	s, err := Open(Options{
		Path:             walPath,
		MaxEntries:       10,
		CompactThreshold: 100,
		Now:              func() time.Time { return cur },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := s.CheckAndRecord(makeDigest(1), cur.Unix()+10); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckAndRecord(makeDigest(2), cur.Unix()+100); err != nil {
		t.Fatal(err)
	}

	// Simulate wall-clock rollback: purge must be paused.
	cur = cur.Add(-50 * time.Second)
	var warned bool
	s.onWarn = func(string) { warned = true }
	if err := s.Compact(); err != nil {
		t.Fatalf("Compact during rollback failed: %v", err)
	}
	if !warned {
		t.Fatalf("expected rollback warning")
	}
	if s.ActiveCount() != 2 {
		t.Fatalf("expected 2 entries retained during rollback, got %d", s.ActiveCount())
	}

	// Advance clock past digest(1) expiry, compact, and verify WAL shrinks to 1 record.
	cur = time.Unix(1700000020, 0)
	if err := s.Compact(); err != nil {
		t.Fatalf("Compact failed: %v", err)
	}
	if s.ActiveCount() != 1 {
		t.Fatalf("expected 1 active entry after compaction, got %d", s.ActiveCount())
	}
	info, err := os.Stat(walPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != RecordSize {
		t.Fatalf("expected compacted WAL size %d, got %d", RecordSize, info.Size())
	}
}
