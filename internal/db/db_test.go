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
