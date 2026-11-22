package monitor

import (
	"testing"
	"time"

	"netprobe/internal/db"
)

func TestPingRingBufferCapacityAndEviction(t *testing.T) {
	rb := NewPingRingBuffer(10, 15*time.Minute)

	now := time.Now()
	for i := 0; i < 25; i++ {
		rb.Add(db.PingSample{
			Timestamp:  now.Add(time.Duration(i) * time.Second),
			Target:     "8.8.8.8",
			TargetType: "dns",
			RttMin:     10.0,
			RttAvg:     12.0 + float64(i),
			RttMax:     20.0 + float64(i),
			RttP50:     12.0,
			RttP95:     18.0,
			PacketLoss: 0,
			Success:    true,
		})
	}

	// Buffer capacity is 10, so count must be exactly 10
	if rb.count != 10 {
		t.Fatalf("expected count 10, got %d", rb.count)
	}

	// Test GetRecent
	recent := rb.GetRecent(now, "8.8.8.8")
	if len(recent) != 10 {
		t.Fatalf("expected 10 recent items, got %d", len(recent))
	}

	// Verify aggregates
	agg, ok := rb.GetAggregates("8.8.8.8")
	if !ok {
		t.Fatalf("expected aggregates for 8.8.8.8")
	}
	if agg.SampleCount != 25 {
		t.Errorf("expected 25 samples processed, got %d", agg.SampleCount)
	}
	if agg.MinRtt != 10.0 {
		t.Errorf("expected min RTT 10.0, got %f", agg.MinRtt)
	}

	// Test percentiles
	p50, p95 := rb.CalculatePercentiles("8.8.8.8")
	if p50 <= 0 || p95 <= 0 {
		t.Errorf("expected positive percentiles, got p50=%f, p95=%f", p50, p95)
	}

	// Test Truncate (shedding load under memory pressure)
	rb.Truncate()
	if rb.count > 10 {
		t.Errorf("expected count <= 10 after truncate, got %d", rb.count)
	}
}
