package system

import (
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseBytesString(t *testing.T) {
	cases := []struct {
		input    string
		expected uint64
	}{
		{"800MiB", 800 * 1024 * 1024},
		{"800MB", 800 * 1024 * 1024},
		{"1GiB", 1024 * 1024 * 1024},
		{"512KiB", 512 * 1024},
		{"1048576", 1048576},
	}

	for _, c := range cases {
		val, err := parseBytesString(c.input)
		if err != nil {
			t.Errorf("parseBytesString(%s) unexpected error: %v", c.input, err)
		}
		if val != c.expected {
			t.Errorf("parseBytesString(%s) = %d, expected %d", c.input, val, c.expected)
		}
	}
}

func TestWatchdogStatusAndHook(t *testing.T) {
	wd := NewWatchdog(0.70, 0.90, 50*time.Millisecond)

	var warningTriggered atomic.Bool
	wd.RegisterWarningHook(func() {
		warningTriggered.Store(true)
	})

	status := wd.GetStatus()
	if status.WarningThreshold != 70.0 {
		t.Errorf("expected warning threshold 70.0, got %f", status.WarningThreshold)
	}
	if status.CriticalThreshold != 90.0 {
		t.Errorf("expected critical threshold 90.0, got %f", status.CriticalThreshold)
	}

	usage, limit, source := ReadMemoryMetrics()
	if usage == 0 || limit == 0 {
		t.Errorf("expected non-zero usage and limit, got usage=%d, limit=%d", usage, limit)
	}
	t.Logf("Detected memory: %d MB / %d MB (source: %s)", usage/(1024*1024), limit/(1024*1024), source)
}

func TestReadCgroupStat(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "cgroup_stat_*")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	defer os.Remove(tmpFile.Name())

	sampleContent := `anon 25165824
file 786432000
kernel 15728640
inactive_anon 0
active_anon 25165824
inactive_file 629145600
active_file 157286400
unevictable 0
total_inactive_file 629145600
`
	if _, err := tmpFile.WriteString(sampleContent); err != nil {
		t.Fatalf("failed to write temp file: %v", err)
	}
	tmpFile.Close()

	statMap := readCgroupStat(tmpFile.Name())
	if statMap == nil {
		t.Fatalf("expected non-nil statMap")
	}

	if statMap["inactive_file"] != 629145600 {
		t.Errorf("expected inactive_file 629145600, got %d", statMap["inactive_file"])
	}
	if statMap["total_inactive_file"] != 629145600 {
		t.Errorf("expected total_inactive_file 629145600, got %d", statMap["total_inactive_file"])
	}
	if statMap["anon"] != 25165824 {
		t.Errorf("expected anon 25165824, got %d", statMap["anon"])
	}
}

func TestWatchdogTrimHookAndIdleReclaim(t *testing.T) {
	wd := NewWatchdog(0.70, 0.90, 50*time.Millisecond)
	var trimmed atomic.Bool
	wd.RegisterTrimHook(func() {
		trimmed.Store(true)
	})

	// Force trigger via softTrimThreshold (percent >= 0.45)
	wd.maybeTrimIdleMemory(0.50)
	if !trimmed.Load() {
		t.Fatalf("expected trim hook to execute when percent >= softTrimThreshold")
	}

	// Subsequent call within 2 minutes must be throttled
	trimmed.Store(false)
	wd.maybeTrimIdleMemory(0.60)
	if trimmed.Load() {
		t.Fatalf("expected trim hook to be throttled within 2 minutes")
	}
}
