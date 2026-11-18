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
	// With threshold 1000 Mbps, it should always pass as CLEAR
	res, err := CheckTrafficSilence(1000.0, "warn", 1)
	if err != nil {
		t.Fatalf("CheckTrafficSilence failed: %v", err)
	}
	if !res.Passed {
		t.Errorf("expected passed to be true")
	}
	if res.Status != "CLEAR" {
		t.Errorf("expected CLEAR status, got %s", res.Status)
	}
}
