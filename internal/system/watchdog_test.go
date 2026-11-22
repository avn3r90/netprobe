package system

import (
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
