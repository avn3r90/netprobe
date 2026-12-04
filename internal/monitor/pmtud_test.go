package monitor

import (
	"testing"

	"netprobe/internal/db"
)

func TestEvaluatePMTUDScenarios(t *testing.T) {
	// 1. Optimal 1500
	res := EvaluatePMTUD("8.8.8.8", true, []PMTUDProbeDetail{
		{MTU: 1500, PayloadBytes: 1472, Success: true, RttMs: 4.5},
	})
	if res.Status != "OPTIMAL_1500" || res.DetectedMTU != 1500 || res.BlackholeDetected {
		t.Errorf("expected OPTIMAL_1500, got %+v", res)
	}

	// 2. PPPoE 1492
	res = EvaluatePMTUD("8.8.8.8", true, []PMTUDProbeDetail{
		{MTU: 1500, PayloadBytes: 1472, Success: false},
		{MTU: 1492, PayloadBytes: 1464, Success: true, RttMs: 5.1},
	})
	if res.Status != "PPPOE_1492" || res.DetectedMTU != 1492 || !res.BlackholeDetected {
		t.Errorf("expected PPPOE_1492 with BlackholeDetected=true, got %+v", res)
	}

	// 3. Tunnel Reduced (1400)
	res = EvaluatePMTUD("8.8.8.8", true, []PMTUDProbeDetail{
		{MTU: 1500, PayloadBytes: 1472, Success: false},
		{MTU: 1492, PayloadBytes: 1464, Success: false},
		{MTU: 1448, PayloadBytes: 1420, Success: false},
		{MTU: 1400, PayloadBytes: 1372, Success: true, RttMs: 6.2},
	})
	if res.Status != "TUNNEL_REDUCED" || res.DetectedMTU != 1400 || !res.BlackholeDetected {
		t.Errorf("expected TUNNEL_REDUCED (1400), got %+v", res)
	}

	// 4. Blackhole Detected (baseline ok, all >=1280 DF probes fail)
	res = EvaluatePMTUD("8.8.8.8", true, []PMTUDProbeDetail{
		{MTU: 1500, PayloadBytes: 1472, Success: false},
		{MTU: 1280, PayloadBytes: 1252, Success: false},
	})
	if res.Status != "BLACKHOLE_DETECTED" || res.DetectedMTU != 0 || !res.BlackholeDetected {
		t.Errorf("expected BLACKHOLE_DETECTED, got %+v", res)
	}

	// 5. Unreachable (baseline failed)
	res = EvaluatePMTUD("192.0.2.1", false, []PMTUDProbeDetail{
		{MTU: 84, PayloadBytes: 56, Success: false},
	})
	if res.Status != "UNREACHABLE" || res.BaselineOK {
		t.Errorf("expected UNREACHABLE, got %+v", res)
	}
}

func TestPMTUDSamplePersistence(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := db.NewStore(tmpDir)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	defer store.Close()

	res := EvaluatePMTUD("8.8.8.8", true, []PMTUDProbeDetail{
		{MTU: 1500, PayloadBytes: 1472, Success: false},
		{MTU: 1492, PayloadBytes: 1464, Success: true, RttMs: 5.0},
	})
	sample := res.ToSample()
	if err := store.SavePMTUDSample(sample); err != nil {
		t.Fatalf("SavePMTUDSample failed: %v", err)
	}

	got, err := store.GetLatestPMTUDSample()
	if err != nil {
		t.Fatalf("GetLatestPMTUDSample failed: %v", err)
	}
	if got.DetectedMTU != 1492 || got.Status != "PPPOE_1492" || !got.BlackholeDetected {
		t.Errorf("unexpected persisted PMTUD sample: %+v", got)
	}
}
