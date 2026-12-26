package monitor

import (
	"testing"
	"time"
)

func TestGetSystemNetworkBytes(t *testing.T) {
	b1, err := getSystemNetworkBytes()
	if err != nil {
		t.Fatalf("getSystemNetworkBytes failed: %v", err)
	}
	t.Logf("Initial network bytes: %d", b1)

	time.Sleep(100 * time.Millisecond)

	b2, err := getSystemNetworkBytes()
	if err != nil {
		t.Fatalf("getSystemNetworkBytes 2 failed: %v", err)
	}
	t.Logf("Second network bytes: %d (diff: %d)", b2, b2-b1)
	if b2 < b1 {
		t.Errorf("expected b2 >= b1, got b2=%d < b1=%d", b2, b1)
	}
}

func TestCheckTrafficSilenceWarnMode(t *testing.T) {
	// Deterministic CLEAR case: 1,000 bytes over 10ms = 0.8 Mbps < 2.0 Mbps
	calls := 0
	clearReader := func() (uint64, error) {
		calls++
		if calls == 1 {
			return 100_000, nil
		}
		return 101_000, nil
	}

	res, err := checkTrafficSilenceWithReader(2.0, "warn", 1, 10*time.Millisecond, clearReader)
	if err != nil {
		t.Fatalf("checkTrafficSilenceWithReader failed: %v", err)
	}
	if !res.Passed {
		t.Errorf("expected passed to be true")
	}
	if res.Status != "CLEAR" {
		t.Errorf("expected CLEAR status, got %s", res.Status)
	}

	// Deterministic BUSY in warn mode: 100,000 bytes over 10ms = 80 Mbps > 2.0 Mbps
	busyCalls := 0
	busyReader := func() (uint64, error) {
		busyCalls++
		if busyCalls == 1 {
			return 100_000, nil
		}
		return 200_000, nil
	}

	busyRes, err := checkTrafficSilenceWithReader(2.0, "warn", 1, 10*time.Millisecond, busyReader)
	if err != nil {
		t.Fatalf("checkTrafficSilenceWithReader (busy/warn) failed: %v", err)
	}
	if !busyRes.Passed {
		t.Errorf("expected passed to be true in warn mode")
	}
	if busyRes.Status != "BUSY" {
		t.Errorf("expected BUSY status, got %s", busyRes.Status)
	}
}
