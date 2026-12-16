package replay

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	// RecordSize is Digest(32B) + ExpireAt(8B, int64 BE) + CRC32(4B, IEEE).
	RecordSize = 32 + 8 + 4
)

var (
	ErrReplay         = errors.New("replay: packet digest already seen")
	ErrCapacityFull   = errors.New("replay: active replay store capacity reached (fail-closed)")
	ErrCorruptedWAL   = errors.New("replay: corrupted WAL record in middle of file")
	ErrPersistFailed  = errors.New("replay: failed to persist WAL record")
)

// Options configures a persistent WAL replay store.
type Options struct {
	Path       string
	MaxEntries int
	// CompactThreshold triggers compaction when total WAL records exceed this count
	// and at least half are expired. Defaults to max(MaxEntries*2, 4096).
	CompactThreshold int
	// Now allows injecting a clock for testing. Defaults to time.Now.
	Now func() time.Time
	// OnWarn is an optional callback for operational warnings (tail truncation, clock rollback).
	OnWarn func(msg string)
}

// Store is a persistent, fail-closed replay protection store backed by a fixed-record WAL.
type Store struct {
	mu               sync.Mutex
	path             string
	file             *os.File
	maxEntries       int
	compactThreshold int
	totalWALRecords  int
	entries          map[[32]byte]int64
	highWaterWall    int64
	nowFn            func() time.Time
	onWarn           func(string)
}

// Open initializes or recovers the persistent WAL replay store.
func Open(opts Options) (*Store, error) {
	if opts.Path == "" {
		return nil, errors.New("replay: path is required")
	}
	if opts.MaxEntries <= 0 {
		return nil, errors.New("replay: max_entries must be positive")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	compactThreshold := opts.CompactThreshold
	if compactThreshold <= 0 {
		compactThreshold = opts.MaxEntries * 2
		if compactThreshold < 4096 {
			compactThreshold = 4096
		}
	}

	dir := filepath.Dir(opts.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("replay: create dir: %w", err)
	}

	// Clean up any leftover temp file from an interrupted compaction before rename.
	tmpPath := opts.Path + ".tmp"
	if _, err := os.Stat(tmpPath); err == nil {
		if opts.OnWarn != nil {
			opts.OnWarn("removing leftover replay WAL compaction temp file")
		}
		_ = os.Remove(tmpPath)
	}

	f, err := os.OpenFile(opts.Path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("replay: open wal: %w", err)
	}

	s := &Store{
		path:             opts.Path,
		file:             f,
		maxEntries:       opts.MaxEntries,
		compactThreshold: compactThreshold,
		entries:          make(map[[32]byte]int64),
		highWaterWall:    opts.Now().Unix(),
		nowFn:            opts.Now,
		onWarn:           opts.OnWarn,
	}

	if err := s.recover(); err != nil {
		_ = f.Close()
		return nil, err
	}

	return s, nil
}

func (s *Store) warn(msg string) {
	if s.onWarn != nil {
		s.onWarn(msg)
	}
}

func (s *Store) recover() error {
	info, err := s.file.Stat()
	if err != nil {
		return fmt.Errorf("replay: stat wal: %w", err)
	}
	size := info.Size()
	if size == 0 {
		return nil
	}

	fullRecords := size / RecordSize
	remainder := size % RecordSize

	now := s.highWaterWall
	buf := make([]byte, RecordSize)

	for i := int64(0); i < fullRecords; i++ {
		if _, err := io.ReadFull(s.file, buf); err != nil {
			return fmt.Errorf("replay: read wal record %d: %w", i, err)
		}
		digest, expireAt, ok := decodeRecord(buf)
		if !ok {
			// Any complete record with a CRC mismatch (including the last full record)
			// must fail closed: we cannot prove it was never fsynced and authorized.
			return fmt.Errorf("%w: offset %d", ErrCorruptedWAL, i*RecordSize)
		}
		if expireAt > now {
			s.entries[digest] = expireAt
		}
	}

	if remainder > 0 {
		truncSize := fullRecords * RecordSize
		s.warn(fmt.Sprintf("incomplete tail (%d bytes) at offset %d; truncating WAL", remainder, truncSize))
		if err := s.file.Truncate(truncSize); err != nil {
			return fmt.Errorf("replay: truncate incomplete tail: %w", err)
		}
		if err := s.file.Sync(); err != nil {
			return fmt.Errorf("replay: sync after tail truncate: %w", err)
		}
		if _, err := s.file.Seek(truncSize, io.SeekStart); err != nil {
			return fmt.Errorf("replay: seek after tail truncate: %w", err)
		}
	}

	s.totalWALRecords = int(fullRecords)
	return nil
}

// CheckAndRecord atomically verifies digest has not been seen, persists it to WAL (with fsync),
// and records it in memory. Fails closed on capacity exhaustion or WAL write/fsync errors.
func (s *Store) CheckAndRecord(digest [32]byte, expireAt int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn().Unix()
	clockRollback := false
	if now < s.highWaterWall {
		clockRollback = true
		s.warn(fmt.Sprintf("wall clock rollback detected (now=%d < high_water=%d); pausing expiry purge", now, s.highWaterWall))
	} else {
		s.highWaterWall = now
	}

	if exp, exists := s.entries[digest]; exists {
		if exp >= s.highWaterWall {
			return ErrReplay
		}
		// Expired according to highWaterWall; may purge if clock has not rolled back.
		if !clockRollback {
			delete(s.entries, digest)
		} else {
			return ErrReplay
		}
	}

	if len(s.entries) >= s.maxEntries {
		if !clockRollback {
			s.purgeExpiredLocked(s.highWaterWall)
		}
		if len(s.entries) >= s.maxEntries {
			return ErrCapacityFull
		}
	}

	// Persist to WAL first; only update in-memory index after fsync succeeds.
	var rec [RecordSize]byte
	encodeRecord(rec[:], digest, expireAt)

	prevOffset, err := s.file.Seek(0, io.SeekEnd)
	if err != nil {
		return fmt.Errorf("%w: seek: %v", ErrPersistFailed, err)
	}
	if _, err := s.file.Write(rec[:]); err != nil {
		_ = s.file.Truncate(prevOffset)
		_, _ = s.file.Seek(prevOffset, io.SeekStart)
		return fmt.Errorf("%w: write: %v", ErrPersistFailed, err)
	}
	if err := s.file.Sync(); err != nil {
		_ = s.file.Truncate(prevOffset)
		_, _ = s.file.Seek(prevOffset, io.SeekStart)
		return fmt.Errorf("%w: fsync: %v", ErrPersistFailed, err)
	}

	s.entries[digest] = expireAt
	s.totalWALRecords++

	// Trigger compaction when WAL has grown significantly and clock is healthy.
	if !clockRollback && s.totalWALRecords >= s.compactThreshold {
		s.purgeExpiredLocked(s.highWaterWall)
		if err := s.compactLocked(); err != nil {
			s.warn(fmt.Sprintf("replay WAL compaction failed: %v", err))
		}
	}

	return nil
}

// Compact manually purges expired entries (if clock has not rolled back) and atomically rewrites the WAL.
func (s *Store) Compact() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn().Unix()
	if now < s.highWaterWall {
		s.warn("skipping WAL compaction during wall clock rollback")
		return nil
	}
	s.highWaterWall = now
	s.purgeExpiredLocked(s.highWaterWall)
	return s.compactLocked()
}

// ActiveCount returns the current number of tracked entries in memory.
func (s *Store) ActiveCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

// Close closes the underlying WAL file.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	return err
}

func (s *Store) purgeExpiredLocked(cutoff int64) {
	for d, exp := range s.entries {
		if exp < cutoff {
			delete(s.entries, d)
		}
	}
}

func (s *Store) compactLocked() error {
	tmpPath := s.path + ".tmp"
	tmpFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open tmp wal: %w", err)
	}

	var rec [RecordSize]byte
	written := 0
	for d, exp := range s.entries {
		encodeRecord(rec[:], d, exp)
		if _, err := tmpFile.Write(rec[:]); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			return fmt.Errorf("write tmp wal: %w", err)
		}
		written++
	}

	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sync tmp wal: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close tmp wal: %w", err)
	}

	if err := os.Rename(tmpPath, s.path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename tmp wal: %w", err)
	}

	if err := syncDir(filepath.Dir(s.path)); err != nil {
		return fmt.Errorf("sync wal dir: %w", err)
	}

	newFile, err := os.OpenFile(s.path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("reopen compacted wal: %w", err)
	}
	if _, err := newFile.Seek(0, io.SeekEnd); err != nil {
		_ = newFile.Close()
		return fmt.Errorf("seek compacted wal: %w", err)
	}

	_ = s.file.Close()
	s.file = newFile
	s.totalWALRecords = written
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func encodeRecord(dst []byte, digest [32]byte, expireAt int64) {
	copy(dst[0:32], digest[:])
	binary.BigEndian.PutUint64(dst[32:40], uint64(expireAt))
	sum := crc32.ChecksumIEEE(dst[0:40])
	binary.BigEndian.PutUint32(dst[40:44], sum)
}

func decodeRecord(src []byte) (digest [32]byte, expireAt int64, ok bool) {
	if len(src) != RecordSize {
		return digest, 0, false
	}
	expected := binary.BigEndian.Uint32(src[40:44])
	actual := crc32.ChecksumIEEE(src[0:40])
	if expected != actual {
		return digest, 0, false
	}
	copy(digest[:], src[0:32])
	expireAt = int64(binary.BigEndian.Uint64(src[32:40]))
	return digest, expireAt, true
}
