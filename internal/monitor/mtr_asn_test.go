package monitor

import (
	"fmt"
	"testing"
	"time"

	"netprobe/internal/config"
	"netprobe/internal/db"
)

func TestASNCacheBoundedCapacity(t *testing.T) {
	cache := &ASNCache{
		entries:    make(map[string]asnCacheEntry),
		maxEntries: 5,
		ttl:        1 * time.Hour,
	}

	for i := 0; i < 10; i++ {
		cache.Set(fmt.Sprintf("1.1.1.%d", i), fmt.Sprintf("AS%d", i), "ORG")
	}
	if len(cache.entries) > 5 {
		t.Fatalf("expected cache size <= 5, got %d", len(cache.entries))
	}
}

func TestComputeASPathDeduplication(t *testing.T) {
	hops := []db.MTRHop{
		{HopNum: 1, IP: "192.168.50.1", ASN: "LOCAL"},
		{HopNum: 2, IP: "10.0.0.1", ASN: "LOCAL"},
		{HopNum: 3, IP: "80.50.1.1", ASN: "AS5617"},
		{HopNum: 4, IP: "80.50.1.2", ASN: "AS5617"},
		{HopNum: 5, IP: "4.69.1.1", ASN: "AS3356"},
		{HopNum: 6, IP: "8.8.8.8", ASN: "AS15169"},
	}

	path, hash := ComputeASPath(hops)
	if path != "AS5617 -> AS3356 -> AS15169" {
		t.Fatalf("unexpected AS path: %q", path)
	}
	if len(hash) != 12 {
		t.Fatalf("expected 12-char hash, got %q", hash)
	}
}

func TestEvaluateMTRRouteChangeDetectsReroute(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := db.NewStore(tmpDir)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	defer store.Close()

	eng := NewEngine(&config.Config{}, store, nil)

	run1 := &db.MTRRun{
		Timestamp:     time.Now().Add(-5 * time.Minute),
		Target:        "8.8.8.8",
		TriggerReason: "scheduled",
		Summary:       "ok",
		Hops: []db.MTRHop{
			{HopNum: 1, IP: "192.168.50.1", ASN: "LOCAL"},
			{HopNum: 2, IP: "80.50.1.1", ASN: "AS5617"},
			{HopNum: 3, IP: "8.8.8.8", ASN: "AS15169"},
		},
	}
	eng.evaluateMTRRouteChange(run1)
	if run1.RerouteDetected {
		t.Fatalf("first run should not trigger reroute")
	}
	if _, err := store.SaveMTRRun(*run1); err != nil {
		t.Fatalf("SaveMTRRun run1 failed: %v", err)
	}

	run2 := &db.MTRRun{
		Timestamp:     time.Now(),
		Target:        "8.8.8.8",
		TriggerReason: "scheduled",
		Summary:       "ok",
		Hops: []db.MTRHop{
			{HopNum: 1, IP: "192.168.50.1", ASN: "LOCAL"},
			{HopNum: 2, IP: "80.50.1.1", ASN: "AS5617"},
			{HopNum: 3, IP: "4.69.1.1", ASN: "AS3356"},
			{HopNum: 4, IP: "8.8.8.8", ASN: "AS15169"},
		},
	}
	eng.evaluateMTRRouteChange(run2)
	if !run2.RerouteDetected {
		t.Fatalf("expected RerouteDetected=true when AS path changed from %q to %q", run1.ASPath, run2.ASPath)
	}

	incidents, err := store.GetRecentIncidents(10, "all")
	if err != nil {
		t.Fatalf("GetRecentIncidents failed: %v", err)
	}
	foundReroute := false
	for _, inc := range incidents {
		if inc.IncidentType == "REROUTE" {
			foundReroute = true
			break
		}
	}
	if !foundReroute {
		t.Fatalf("expected REROUTE incident in database, got: %+v", incidents)
	}
}
