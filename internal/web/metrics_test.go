package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"netprobe/internal/config"
	"netprobe/internal/db"
	"netprobe/internal/geo"
	"netprobe/internal/monitor"
	"netprobe/internal/system"
)

func TestPrometheusMetricsEndpoint(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := db.NewStore(tmpDir)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	defer store.Close()

	cfg := &config.Config{Port: "44555", DataDir: tmpDir}
	geoSvc := geo.NewService()
	eng := monitor.NewEngine(cfg, store, geoSvc)
	wd := system.NewWatchdog(0.70, 0.90, 5*time.Second)
	eng.SetWatchdog(wd)

	srv := NewServer(cfg, store, geoSvc, eng)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	srv.mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200, got %d", rec.Code)
	}
	body := rec.Body.String()
	expectedMetrics := []string{
		"netprobe_up 1",
		"netprobe_summary_avg_ping_ms",
		"netprobe_summary_uptime_percent",
		"netprobe_active_incident",
		"netprobe_watchdog_memory_usage_bytes",
	}
	for _, m := range expectedMetrics {
		if !strings.Contains(body, m) {
			t.Errorf("expected /metrics output to contain %q", m)
		}
	}
}
