package monitor

import (
	"math"
	"testing"
)

func TestParseTracerouteOutput(t *testing.T) {
	sample := `traceroute to 8.8.8.8 (8.8.8.8), 30 hops max, 46 byte packets
 1  172.20.0.1  0.215 ms  0.313 ms  0.367 ms
 2  *  *  *
 3  192.168.50.1  1.000 ms  *  3.000 ms
`
	svc := NewMTRService()
	hops := svc.parseTracerouteOutput(sample)
	if len(hops) != 3 {
		t.Fatalf("expected 3 hops, got %d", len(hops))
	}

	h1 := hops[0]
	if h1.HopNum != 1 || h1.IP != "172.20.0.1" || h1.LossPercent != 0 {
		t.Errorf("unexpected hop 1: %+v", h1)
	}
	if h1.BestRtt != 0.215 || h1.WorstRtt != 0.367 {
		t.Errorf("unexpected hop 1 min/max: best=%f worst=%f", h1.BestRtt, h1.WorstRtt)
	}
	if h1.StDev <= 0 {
		t.Errorf("expected positive stdev for hop 1, got %f", h1.StDev)
	}

	h2 := hops[1]
	if h2.HopNum != 2 || h2.IP != "*" || h2.LossPercent != 100 || h2.StDev != 0 {
		t.Errorf("unexpected hop 2: %+v", h2)
	}

	h3 := hops[2]
	if h3.HopNum != 3 || h3.IP != "192.168.50.1" {
		t.Errorf("unexpected hop 3 identity: %+v", h3)
	}
	if math.Abs(h3.LossPercent-(100.0/3.0)) > 0.01 {
		t.Errorf("expected ~33.33%% loss on hop 3, got %f", h3.LossPercent)
	}
	if math.Abs(h3.AvgRtt-2.0) > 0.001 {
		t.Errorf("expected avg 2.0 on hop 3, got %f", h3.AvgRtt)
	}
	// Sample stdev of [1.0, 3.0] is sqrt(((1-2)^2 + (3-2)^2) / 1) = sqrt(2)
	if math.Abs(h3.StDev-math.Sqrt2) > 0.001 {
		t.Errorf("expected stdev sqrt(2) on hop 3, got %f", h3.StDev)
	}
}
