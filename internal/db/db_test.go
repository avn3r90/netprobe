package db

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIncidentLifecycleAndOptionA(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "netprobe_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	dbPath := filepath.Join(tmpDir, "test_netprobe.db")
	store, err := NewStore(dbPath)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	defer store.Close()

	now := time.Now()

	// 1. Point-in-time Speed degradation test sample (IsActive = false)
	end1 := now.Add(20 * time.Second)
	id1, err := store.StartIncident(Incident{
		StartTime:       now,
		EndTime:         &end1,
		DurationSeconds: 20,
		IncidentType:    "SPEED_DEGRADATION",
		IncidentClass:   "PERSISTENT",
		RootCause:       "ISP_WAN",
		Description:     "Przepustowość pobierania drastycznie spadła do 15.0 Mbps",
		IsActive:        false,
	})
	if err != nil {
		t.Fatalf("StartIncident failed: %v", err)
	}

	// 2. Active continuous outage (IsActive = true)
	id2, err := store.StartIncident(Incident{
		StartTime:       now,
		IncidentType:    "OUTAGE",
		IncidentClass:   "TRANSIENT",
		RootCause:       "ISP_WAN",
		Description:     "Brak odpowiedzi na węzłach",
		IsActive:        true,
	})
	if err != nil {
		t.Fatalf("StartIncident 2 failed: %v", err)
	}

	// Verify GetActiveIncident returns only continuous outage, NOT speed degradation
	active, err := store.GetActiveIncident()
	if err != nil {
		t.Fatalf("GetActiveIncident failed: %v", err)
	}
	if active == nil {
		t.Fatalf("expected active incident, got nil")
	}
	if active.ID != id2 {
		t.Errorf("expected active incident ID %d, got %d (type: %s)", id2, active.ID, active.IncidentType)
	}

	// 3. Resolve the active outage
	err = store.ResolveIncident(id2, now.Add(90*time.Second), 90)
	if err != nil {
		t.Fatalf("ResolveIncident failed: %v", err)
	}

	// Now active should be nil
	activeAfter, err := store.GetActiveIncident()
	if err != nil {
		t.Fatalf("GetActiveIncident failed: %v", err)
	}
	if activeAfter != nil {
		t.Errorf("expected no active incident after resolve, got #%d", activeAfter.ID)
	}

	// 4. Test CloseStaleActiveIncidents with an erroneous active speed degradation
	_, err = store.db.Exec(`INSERT INTO incidents (start_time, incident_type, incident_class, root_cause, description, is_active)
		VALUES (?, 'SPEED_DEGRADATION', 'PERSISTENT', 'ISP_WAN', 'Stara usterka speed', 1)`, now.Add(-10*time.Hour).Format(time.RFC3339))
	if err != nil {
		t.Fatalf("insert failed: %v", err)
	}

	err = store.CloseStaleActiveIncidents()
	if err != nil {
		t.Fatalf("CloseStaleActiveIncidents failed: %v", err)
	}

	// Verify all SPEED_DEGRADATION have is_active = 0
	var staleCount int
	err = store.db.QueryRow(`SELECT COUNT(*) FROM incidents WHERE incident_type = 'SPEED_DEGRADATION' AND is_active = 1`).Scan(&staleCount)
	if err != nil {
		t.Fatalf("query failed: %v", err)
	}
	if staleCount != 0 {
		t.Errorf("expected 0 active speed degradations after cleanup, got %d", staleCount)
	}

	// 5. Verify recent incidents output
	list, err := store.GetRecentIncidents(10, "all")
	if err != nil {
		t.Fatalf("GetRecentIncidents failed: %v", err)
	}
	if len(list) < 2 {
		t.Fatalf("expected at least 2 incidents, got %d", len(list))
	}
	_ = id1
}

func TestBoundedPingSeriesAndDownsampling(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "netprobe_series_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	dbPath := filepath.Join(tmpDir, "test.db")
	store, err := NewStore(dbPath)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	defer store.Close()

	now := time.Now()
	// Insert 30 samples spaced across 1 hour
	for i := 0; i < 30; i++ {
		ts := now.Add(-time.Duration(60-i*2) * time.Minute)
		_ = store.SavePingSample(PingSample{
			Timestamp:  ts,
			Target:     "8.8.8.8",
			TargetType: "dns",
			RttMin:     10.0 + float64(i%5),
			RttAvg:     15.0 + float64(i%5),
			RttMax:     25.0 + float64(i%5),
			RttP50:     15.0,
			RttP95:     22.0,
			Jitter:     1.5,
			PacketLoss: 0,
			Success:    true,
		})
	}

	// 1. Query for range > 15m (should use downsampling)
	points, err := store.GetPingSeries(now.Add(-2 * time.Hour))
	if err != nil {
		t.Fatalf("GetPingSeries downsampled failed: %v", err)
	}
	if len(points) == 0 {
		t.Fatalf("expected points from downsampling, got 0")
	}
	t.Logf("Downsampled points count: %d", len(points))

	// 2. Query for range <= 15m
	pointsRecent, err := store.GetPingSeries(now.Add(-10 * time.Minute))
	if err != nil {
		t.Fatalf("GetPingSeries recent failed: %v", err)
	}
	t.Logf("Recent raw points count: %d", len(pointsRecent))

	// 3. Test CheckpointWAL
	if err := store.CheckpointWAL(); err != nil {
		t.Fatalf("CheckpointWAL failed: %v", err)
	}
}

func TestHTTPSamplePhasePersistence(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewStore(tmpDir)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	defer store.Close()

	sample := HTTPSample{
		Timestamp:      time.Now(),
		URL:            "https://www.google.com",
		StatusCode:     200,
		DurationMs:     95.2,
		DNSMs:          10.1,
		TCPConnectMs:   15.2,
		TLSHandshakeMs: 30.3,
		TTFBMs:         39.6,
		Success:        true,
	}
	if err := store.SaveHTTPSample(sample); err != nil {
		t.Fatalf("SaveHTTPSample failed: %v", err)
	}

	samples, err := store.GetLatestHTTPSamples(5)
	if err != nil {
		t.Fatalf("GetLatestHTTPSamples failed: %v", err)
	}
	if len(samples) != 1 {
		t.Fatalf("expected 1 sample, got %d", len(samples))
	}
	got := samples[0]
	if got.DNSMs != 10.1 || got.TCPConnectMs != 15.2 || got.TLSHandshakeMs != 30.3 || got.TTFBMs != 39.6 {
		t.Errorf("unexpected persisted HTTP phase timings: %+v", got)
	}
}

func TestCalculateMOSWithBurstAndBurstRatio(t *testing.T) {
	// Isolated losses: [0, 5, 0, 5, 0] -> 2 events / 2 bursts -> BurstR = 1.0
	r1 := CalculateBurstRatio([]float64{0, 5, 0, 5, 0})
	if r1 != 1.0 {
		t.Errorf("expected BurstR=1.0 for isolated losses, got %.2f", r1)
	}

	// Bursty losses: [0, 5, 5, 5, 0] -> 3 events / 1 burst -> BurstR = 3.0
	r3 := CalculateBurstRatio([]float64{0, 5, 5, 5, 0})
	if r3 != 3.0 {
		t.Errorf("expected BurstR=3.0 for 3-consecutive losses, got %.2f", r3)
	}

	mosIsolated, _, _ := CalculateMOSWithBurst(15.0, 2.0, 4.0, 1.0)
	mosBursty, _, _ := CalculateMOSWithBurst(15.0, 2.0, 4.0, 3.0)
	if mosBursty >= mosIsolated {
		t.Errorf("expected bursty MOS (%.2f) < isolated MOS (%.2f) at same 4%% loss", mosBursty, mosIsolated)
	}
	t.Logf("MOS isolated=%.2f, bursty(BurstR=3)=%.2f", mosIsolated, mosBursty)
}
