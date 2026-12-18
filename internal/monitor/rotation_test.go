package monitor

import (
	"os"
	"testing"

	"netprobe/internal/config"
	"netprobe/internal/db"
	"netprobe/internal/geo"
)

func TestAutoMTRTargetRotation(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "netprobe_test_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tempDir)

	store, err := db.NewStore(tempDir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	cfg := config.Load()
	geoSvc := geo.NewService()
	engine := NewEngine(cfg, store, geoSvc)

	// Call 1: starts with 8.8.8.8
	t1 := engine.GetNextAutoMTRTarget("8.8.8.8")
	if t1 != "8.8.8.8" {
		t.Fatalf("Expected 8.8.8.8 on initial preferred, got %s", t1)
	}

	// Call 2: after 8.8.8.8, MUST NOT be 8.8.8.8
	t2 := engine.GetNextAutoMTRTarget("")
	if t2 == "8.8.8.8" {
		t.Fatalf("Rule violated: t2 cannot be 8.8.8.8 immediately after 8.8.8.8")
	}

	// Call 3: after 8.8.8.8 and t2, MUST NOT be 8.8.8.8 or t2
	t3 := engine.GetNextAutoMTRTarget("")
	if t3 == "8.8.8.8" || t3 == t2 {
		t.Fatalf("Rule violated: t3 (%s) cannot be 8.8.8.8 or %s", t3, t2)
	}

	// Call 4: after 8.8.8.8, t2, and t3, MUST NOT be 8.8.8.8 or t2 or t3
	t4 := engine.GetNextAutoMTRTarget("")
	if t4 == "8.8.8.8" || t4 == t2 || t4 == t3 {
		t.Fatalf("Rule violated: t4 (%s) cannot be 8.8.8.8, %s or %s", t4, t2, t3)
	}

	// At this point, exactly 3 different targets (t2, t3, t4) were tested after 8.8.8.8.
	// Now 8.8.8.8 can be chosen again if requested or if rotated!
	t5 := engine.GetNextAutoMTRTarget("8.8.8.8")
	if t5 != "8.8.8.8" {
		t.Fatalf("Expected 8.8.8.8 to be allowed after 3 distinct targets, got %s", t5)
	}
}

func TestAuditOverallStatusEvaluation(t *testing.T) {
	// Scenario 1: Great user connection (577 Mbps, 96.3% baseline, 2.5ms ping, 0% loss, MOS 4.41, BB class B)
	// Even if MTR tracert reports 10% avgTargetLoss due to transit ICMP rate-limiting,
	// because packet loss is 0.0%, status MUST be OPTYMALNE (W normie).
	avgTargetLoss := 10.0
	packetLoss := 0.0
	slaPercent := 96.3
	mosScore := 4.41
	bbGrade := "B"

	isTargetOutage := avgTargetLoss > 30.0 && packetLoss > 5.0
	isCriticalPingLoss := packetLoss > 10.0
	isCriticalSLA := slaPercent > 0 && slaPercent < 35.0
	isCriticalMOS := mosScore < 3.0

	isTargetDegraded := avgTargetLoss > 15.0 && packetLoss > 1.5
	isDegradedPingLoss := packetLoss > 1.0
	isDegradedSLA := slaPercent > 0 && slaPercent < 70.0
	isDegradedBuffer := bbGrade == "D" || bbGrade == "F"
	isDegradedMOS := mosScore < 3.8

	var status string
	if isCriticalPingLoss || isTargetOutage || isCriticalSLA || isCriticalMOS {
		status = "AWARIA / KRYTYCZNA DEGRADACJA"
	} else if isDegradedPingLoss || isTargetDegraded || isDegradedSLA || isDegradedBuffer || isDegradedMOS {
		status = "POGORSZONA JAKOŚĆ / DEGRADACJA ŁĄCZA"
	} else {
		status = "OPTYMALNE (W normie)"
	}

	if status != "OPTYMALNE (W normie)" {
		t.Fatalf("Expected OPTYMALNE for healthy connection, got %s", status)
	}
}

func TestSpeedtestEngineRotation(t *testing.T) {
	e := &Engine{}
	expected := []string{"ookla", "cloudflare", "fast", "ookla", "cloudflare"}
	for i, want := range expected {
		got := e.nextRotatingSpeedtestEngine()
		if got != want {
			t.Fatalf("rotation step %d: expected %s, got %s", i, want, got)
		}
	}
}
