package simplefs

import (
	"bytes"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
)

func TestConcurrentCaptureReservationsShareCapacity(t *testing.T) {
	p := newTestProvider(t, t.TempDir(), 0)
	p.limits.maxBytes = 1 << 20
	// A full cache must still admit concurrent captures up to the staging limit.
	p.cacheUsed.Store(p.limits.maxBytes)
	s := &Storage{provider: p}
	var accepted atomic.Int32
	var done sync.WaitGroup
	for range 16 {
		done.Go(func() {
			if s.ReserveCapture(256 << 10) {
				accepted.Add(1)
			}
		})
	}
	done.Wait()
	if accepted.Load() != 4 {
		t.Fatalf("accepted %d reservations", accepted.Load())
	}
	if p.captureRejections.Load() != 12 {
		t.Fatalf("rejected %d reservations", p.captureRejections.Load())
	}
	s.ReleaseCapture(1 << 20)
	if !s.ReserveCapture(1 << 20) {
		t.Fatal("released capacity unavailable")
	}
	s.ReleaseCapture(1 << 20)
}

func TestCaptureReservationsUnlimitedWhenMaxBytesZero(t *testing.T) {
	p := newTestProvider(t, t.TempDir(), 0)
	p.limits.maxBytes = 0
	s := &Storage{provider: p}
	if !s.ReserveCapture(64 << 20) {
		t.Fatal("unlimited provider rejected a reservation")
	}
	if p.captureRejections.Load() != 0 {
		t.Fatalf("rejected %d reservations", p.captureRejections.Load())
	}
	s.ReleaseCapture(64 << 20)
}

func TestCaptureReservationsRespectUnallocatedDiskSpace(t *testing.T) {
	// Values in MiB. Free can be smaller than Total - Used due to reserved blocks.
	const mib = 1 << 20
	for _, tc := range []struct {
		name                    string
		used, cache, free, want uint64
	}{
		{"no cache to evict", 79, 0, 21, 1},
		{"other files at target", 80, 0, 20, 0},
		{"replaceable cache near target", 79, 4, 21, 5},
		{"replaceable cache above target", 81, 4, 19, 3},
		{"other files above target", 85, 4, 15, 0},
		{"filesystem full", 80, 4, 0, 0},
		{"filesystem reserved blocks", 80, 4, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestProvider(t, t.TempDir(), 0)
			p.limits.auto = true
			p.limits.maxDiskUsagePercent = 80
			p.physicalUsed.Store(tc.cache * mib)
			p.diskUsage = func(string) (*disk.UsageStat, error) {
				return &disk.UsageStat{Total: 100 * mib, Used: tc.used * mib, Free: tc.free * mib}, nil
			}
			s := &Storage{provider: p}
			if tc.want > 0 && !s.ReserveCapture(tc.want*mib) {
				t.Fatalf("rejected %d MiB reservation", tc.want)
			}
			if s.ReserveCapture(1) {
				t.Fatalf("reserved beyond %d MiB staging budget", tc.want)
			}
			s.ReleaseCapture(tc.want * mib)
		})
	}
}

func TestCaptureTurnoverAtDiskWatermark(t *testing.T) {
	for _, auto := range []bool{false, true} {
		t.Run(fmt.Sprintf("auto=%t", auto), func(t *testing.T) {
			p := newTestProvider(t, t.TempDir(), 0)
			p.limits.auto = auto
			p.limits.maxDiskUsagePercent = 80
			s := &Storage{provider: p}
			response := cachedResponse("body")
			for _, key := range []string{"first", "second", "third", "fourth"} {
				if err := s.Put(key, key, response, nil, "", time.Hour, key); err != nil {
					t.Fatal(err)
				}
			}
			// Other files take up the rest of the target. Include staged files in
			// the snapshot at commit just as a real filesystem would.
			const total = 100 << 20
			capacity := p.physicalUsed.Load()
			other := (80 << 20) - capacity
			p.diskUsage = func(dir string) (*disk.UsageStat, error) {
				used := other + p.physicalUsed.Load()
				staged, err := filepath.Glob(filepath.Join(dir, ".*.tmp-*"))
				if err != nil {
					return nil, err
				}
				for _, path := range staged {
					used += physicalFileSize(path, 0)
				}
				return &disk.UsageStat{Total: total, Used: used, Free: total - used}, nil
			}
			const reservation = 8192
			if !s.ReserveCapture(reservation) {
				t.Fatal("capture blocked at disk watermark")
			}
			s.ReleaseCapture(reservation)
			if p.evictions.Load() != 0 {
				t.Fatal("aborted capture evicted a cached object")
			}
			for _, key := range []string{"fifth", "sixth"} {
				if !s.ReserveCapture(reservation) {
					t.Fatal("replacement capture rejected")
				}
				err := s.PutReader(key, key, bytes.NewReader(response), uint64(len(response)), nil, nil, "", time.Hour, key)
				s.ReleaseCapture(reservation)
				if err != nil {
					t.Fatal(err)
				}
				if p.physicalUsed.Load() > capacity || p.Get(key) == nil {
					t.Fatal("replacement missing or above disk watermark")
				}
			}
			if p.evictions.Load() != 2 || p.Get("first") != nil || p.Get("second") != nil || p.Get("third") == nil {
				t.Fatalf("unexpected LRU turnover: evictions=%d", p.evictions.Load())
			}
		})
	}
}
