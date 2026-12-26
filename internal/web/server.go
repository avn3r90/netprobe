package web

import (
	"embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"netprobe/internal/config"
	"netprobe/internal/db"
	"netprobe/internal/geo"
	"netprobe/internal/monitor"
	"netprobe/internal/pdf"
)

//go:embed static/*
var staticFS embed.FS

type Server struct {
	cfg            *config.Config
	store          *db.Store
	geoSvc         *geo.Service
	engine         *monitor.Engine
	versionChecker *VersionChecker
	mux            *http.ServeMux
	startTime      time.Time
}

func NewServer(cfg *config.Config, store *db.Store, geoSvc *geo.Service, engine *monitor.Engine) *Server {
	s := &Server{
		cfg:            cfg,
		store:          store,
		geoSvc:         geoSvc,
		engine:         engine,
		versionChecker: NewVersionChecker(config.Version),
		mux:            http.NewServeMux(),
		startTime:      time.Now(),
	}
	s.routes()
	return s
}

func (s *Server) Start() error {
	addr := ":" + s.cfg.Port
	log.Printf("[WEB] NetProbe Dashboard listening on http://0.0.0.0%s", addr)
	return http.ListenAndServe(addr, s.mux)
}

func (s *Server) routes() {
	// API Endpoints
	s.mux.HandleFunc("GET /api/status", s.handleStatus)
	s.mux.HandleFunc("GET /api/version/check", s.handleVersionCheck)
	s.mux.HandleFunc("GET /api/summary", s.handleSummary)
	s.mux.HandleFunc("GET /api/series", s.handleSeries)
	s.mux.HandleFunc("GET /api/speedtests", s.handleSpeedtests)
	s.mux.HandleFunc("GET /api/speedtest/engines", s.handleSpeedtestEngines)
	s.mux.HandleFunc("GET /api/traffic-guard/check", s.handleTrafficGuardCheck)
	s.mux.HandleFunc("GET /api/incidents", s.handleIncidents)
	s.mux.HandleFunc("GET /api/mtr", s.handleMTR)
	s.mux.HandleFunc("POST /api/speedtest/run", s.handleTriggerSpeedtest)
	s.mux.HandleFunc("POST /api/mtr/run", s.handleTriggerMTR)
	s.mux.HandleFunc("GET /api/bufferbloat/latest", s.handleLatestBufferbloat)
	s.mux.HandleFunc("GET /api/bufferbloat/history", s.handleBufferbloatHistory)
	s.mux.HandleFunc("POST /api/bufferbloat/run", s.handleTriggerBufferbloat)
	s.mux.HandleFunc("GET /api/dns/comparison", s.handleDNSComparison)
	s.mux.HandleFunc("GET /api/dns/security", s.handleLatestDNSSecurity)
	s.mux.HandleFunc("POST /api/dns/security/run", s.handleTriggerDNSSecurity)
	s.mux.HandleFunc("GET /api/http/latest", s.handleLatestHTTP)
	s.mux.HandleFunc("GET /api/pmtud/latest", s.handleLatestPMTUD)
	s.mux.HandleFunc("POST /api/pmtud/run", s.handleTriggerPMTUD)
	s.mux.HandleFunc("GET /api/dualstack/latest", s.handleLatestDualStack)
	s.mux.HandleFunc("POST /api/dualstack/run", s.handleTriggerDualStack)
	s.mux.HandleFunc("GET /api/udp/latest", s.handleLatestUDP)
	s.mux.HandleFunc("POST /api/udp/probe", s.handleTriggerUDP)
	s.mux.HandleFunc("GET /api/snmp/latest", s.handleLatestSNMP)
	s.mux.HandleFunc("POST /api/snmp/poll", s.handleTriggerSNMP)
	s.mux.HandleFunc("POST /api/alerts/test", s.handleTestAlert)
	s.mux.HandleFunc("GET /metrics", s.handlePrometheusMetrics)
	s.mux.HandleFunc("POST /api/geo/refresh", s.handleGeoRefresh)
	s.mux.HandleFunc("GET /api/export/csv", s.handleExportCSV)
	s.mux.HandleFunc("GET /api/audit/history", s.handleAuditHistory)
	s.mux.HandleFunc("GET /api/audit/latest", s.handleAuditLatest)
	s.mux.HandleFunc("POST /api/audit/run", s.handleAuditRun)
	s.mux.HandleFunc("GET /api/audit/status", s.handleAuditStatus)
	s.mux.HandleFunc("GET /api/export/pdf/audit", s.handleExportPDFAudit)
	s.mux.HandleFunc("GET /api/export/pdf/history", s.handleExportPDFHistory)
	s.mux.HandleFunc("GET /api/export/pdf/events", s.handleExportPDFEvents)
	s.mux.HandleFunc("GET /api/targets", s.handleGetTargets)
	s.mux.HandleFunc("POST /api/targets", s.handleAddTarget)
	s.mux.HandleFunc("DELETE /api/targets", s.handleDeleteTarget)
	s.mux.HandleFunc("POST /api/targets/toggle", s.handleToggleTarget)
	s.mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	s.mux.HandleFunc("POST /api/settings", s.handleSaveSettings)
	s.mux.HandleFunc("GET /health", s.handleHealth)
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/system/memory", s.handleSystemMemory)

	// Static assets
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		log.Fatalf("Failed to sub static fs: %v", err)
	}
	fileServer := http.FileServer(http.FS(sub))
	s.mux.Handle("/", fileServer)
}

func parseTimeRange(r string) time.Time {
	now := time.Now()
	switch strings.ToLower(r) {
	case "1h":
		return now.Add(-1 * time.Hour)
	case "6h":
		return now.Add(-6 * time.Hour)
	case "7d":
		return now.AddDate(0, 0, -7)
	case "30d":
		return now.AddDate(0, 0, -30)
	default:
		// default to 24h
		return now.Add(-24 * time.Hour)
	}
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	activeInc, _ := s.store.GetActiveIncident()
	geoInfo := s.geoSvc.GetCurrent()
	sampling := s.engine.GetSamplingState()

	status := "ONLINE"
	if activeInc != nil {
		status = activeInc.IncidentType
	}

	statusData := map[string]interface{}{
		"version":             config.Version,
		"status":              status,
		"active_incident":     activeInc,
		"geo":                 geoInfo,
		"router_ip":           s.cfg.RouterIP,
		"speedtest_running":   s.engine.IsSpeedtestRunning(),
		"bufferbloat_running": s.engine.IsBufferbloatRunning(),
		"audit_running":       s.engine.IsAuditRunning(),
		"ping_interval_sec":   sampling.CurrentIntervalSec,
		"sampling":            sampling,
	}

	if wd := s.engine.GetWatchdog(); wd != nil {
		statusData["memory_watchdog"] = wd.GetStatus()
	}

	writeJSON(w, http.StatusOK, statusData)
}

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	timeRange := r.URL.Query().Get("range")
	since := parseTimeRange(timeRange)

	stats, err := s.store.GetSummaryStats(since)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleSeries(w http.ResponseWriter, r *http.Request) {
	timeRange := r.URL.Query().Get("range")
	since := parseTimeRange(timeRange)

	series, err := s.store.GetPingSeries(since)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, series)
}

func (s *Server) handleSpeedtests(w http.ResponseWriter, r *http.Request) {
	timeRange := r.URL.Query().Get("range")
	since := parseTimeRange(timeRange)

	tests, err := s.store.GetSpeedtestHistory(since)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, tests)
}

func (s *Server) handleLatestHTTP(w http.ResponseWriter, r *http.Request) {
	limitStr := r.URL.Query().Get("limit")
	limit := 20
	if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
		limit = l
	}

	samples, err := s.store.GetLatestHTTPSamples(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, samples)
}

func (s *Server) handleLatestPMTUD(w http.ResponseWriter, r *http.Request) {
	sample, err := s.store.GetLatestPMTUDSample()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "PENDING"})
		return
	}
	writeJSON(w, http.StatusOK, sample)
}

func (s *Server) handleTriggerPMTUD(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("target")
	if target == "" {
		target = "8.8.8.8"
	}
	sample, err := s.engine.TriggerPMTUD(target)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sample)
}

func (s *Server) handleTestAlert(w http.ResponseWriter, r *http.Request) {
	alerter := s.engine.GetAlerter()
	if alerter == nil {
		writeError(w, http.StatusInternalServerError, "alert manager not initialized")
		return
	}
	if err := alerter.SendTest(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}

func (s *Server) handleVersionCheck(w http.ResponseWriter, r *http.Request) {
	if s.versionChecker == nil {
		writeJSON(w, http.StatusOK, VersionCheckResult{CurrentVersion: config.Version})
		return
	}
	writeJSON(w, http.StatusOK, s.versionChecker.Check())
}

func (s *Server) handleLatestDualStack(w http.ResponseWriter, r *http.Request) {
	sample, err := s.store.GetLatestDualStackSample()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "PENDING"})
		return
	}
	writeJSON(w, http.StatusOK, sample)
}

func (s *Server) handleTriggerDualStack(w http.ResponseWriter, r *http.Request) {
	sample, err := s.engine.TriggerDualStack()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sample)
}

func (s *Server) handleLatestDNSSecurity(w http.ResponseWriter, r *http.Request) {
	audit, err := s.store.GetLatestDNSSecurityAudit()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"verdict": "PENDING"})
		return
	}
	writeJSON(w, http.StatusOK, audit)
}

func (s *Server) handleTriggerDNSSecurity(w http.ResponseWriter, r *http.Request) {
	audit, err := s.engine.TriggerDNSSecurityAudit()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, audit)
}

func (s *Server) handleLatestUDP(w http.ResponseWriter, r *http.Request) {
	res := s.engine.GetLatestUDPProbe()
	if res == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "PENDING"})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleTriggerUDP(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("target")
	if target == "" {
		target = "8.8.8.8"
	}
	res, err := s.engine.TriggerUDPProbe(target)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLatestSNMP(w http.ResponseWriter, r *http.Request) {
	st := s.engine.GetLatestSNMP()
	if st == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "DISABLED_OR_PENDING"})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleTriggerSNMP(w http.ResponseWriter, r *http.Request) {
	st, err := s.engine.TriggerSNMPPoll()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleIncidents(w http.ResponseWriter, r *http.Request) {
	limitStr := r.URL.Query().Get("limit")
	limit := 50
	if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
		limit = l
	}
	classFilter := r.URL.Query().Get("class")

	incidents, err := s.store.GetRecentIncidents(limit, classFilter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, incidents)
}

func (s *Server) handleMTR(w http.ResponseWriter, r *http.Request) {
	limitStr := r.URL.Query().Get("limit")
	limit := 10
	if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
		limit = l
	}

	runs, err := s.store.GetLatestMTRRuns(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, runs)
}

func (s *Server) handleTriggerSpeedtest(w http.ResponseWriter, r *http.Request) {
	if s.engine.IsSpeedtestRunning() {
		writeError(w, http.StatusConflict, "Speedtest już trwa...")
		return
	}

	engine := r.URL.Query().Get("engine")
	if engine == "" && r.Body != nil {
		var body struct {
			Engine string `json:"engine"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		engine = body.Engine
	}
	if engine == "" {
		engine = s.store.GetSetting("speedtest_default_engine", "rotate")
	}

	go func(eng string) {
		_, err := s.engine.TriggerSpeedtest(eng)
		if err != nil {
			log.Printf("[WEB] Triggered speedtest (%s) error: %v", eng, err)
		}
	}(engine)

	msg := "Speedtest został uruchomiony w tle."
	if engine == "all" {
		msg = "Porównawczy test wielosilnikowy (Ookla + Cloudflare + Fast.com) został uruchomiony w tle."
	} else if engine != "" {
		msg = fmt.Sprintf("Speedtest (%s) został uruchomiony w tle.", engine)
	}

	writeJSON(w, http.StatusAccepted, map[string]string{
		"message": msg,
		"engine":  engine,
	})
}

func (s *Server) handleSpeedtestEngines(w http.ResponseWriter, r *http.Request) {
	engines := []map[string]string{
		{"id": "rotate", "name": "Rotacja (Ookla -> Cloudflare -> Fast.com)", "desc": "Każdy kolejny pomiar korzysta z innego dostawcy"},
		{"id": "ookla", "name": "Ookla Speedtest", "desc": "Oficjalna sieć serwerów Ookla (domyślny dostawca pomiarów)"},
		{"id": "cloudflare", "name": "Cloudflare Edge", "desc": "Globalna sieć brzegowa Anycast CDN (speed.cloudflare.com)"},
		{"id": "fast", "name": "Netflix Fast.com", "desc": "Serwery streamingowe Netflix Open Connect CDN (OCA)"},
		{"id": "all", "name": "Wszystkie silniki", "desc": "Sekwencyjny test porównawczy (Ookla + Cloudflare + Fast.com)"},
	}
	writeJSON(w, http.StatusOK, engines)
}

func (s *Server) handleTrafficGuardCheck(w http.ResponseWriter, r *http.Request) {
	res, err := s.engine.CheckTrafficSilence()
	if err != nil && res != nil && !res.Passed {
		writeJSON(w, http.StatusOK, res)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleTriggerMTR(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("target")
	if target == "" {
		if def := s.store.GetSetting("mtr_default_target", ""); def != "" {
			target = def
		} else {
			target = s.cfg.MTRTarget
		}
	}

	go func() {
		_, err := s.engine.TriggerMTR(target, "Wywołanie z interfejsu Web")
		if err != nil {
			log.Printf("[WEB] Triggered MTR error: %v", err)
		}
	}()

	writeJSON(w, http.StatusAccepted, map[string]string{
		"message": fmt.Sprintf("MTR do %s został uruchomiony w tle.", target),
	})
}

func (s *Server) handleLatestBufferbloat(w http.ResponseWriter, r *http.Request) {
	b, err := s.store.GetLatestBufferbloatSample()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) handleBufferbloatHistory(w http.ResponseWriter, r *http.Request) {
	timeRange := r.URL.Query().Get("range")
	since := parseTimeRange(timeRange)

	history, err := s.store.GetBufferbloatHistory(since)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, history)
}

func (s *Server) handleTriggerBufferbloat(w http.ResponseWriter, r *http.Request) {
	if s.engine.IsBufferbloatRunning() {
		writeError(w, http.StatusConflict, "Test Bufferbloat już trwa...")
		return
	}

	target := r.URL.Query().Get("target")
	if target == "" {
		target = "8.8.8.8"
	}

	go func() {
		_, err := s.engine.TriggerBufferbloat(target)
		if err != nil {
			log.Printf("[WEB] Triggered bufferbloat error: %v", err)
		}
	}()

	writeJSON(w, http.StatusAccepted, map[string]string{
		"message": "Test Bufferbloat został uruchomiony w tle.",
	})
}

func (s *Server) handleDNSComparison(w http.ResponseWriter, r *http.Request) {
	timeRange := r.URL.Query().Get("range")
	since := parseTimeRange(timeRange)

	stats, err := s.store.GetDNSResolverComparison(since)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleGeoRefresh(w http.ResponseWriter, r *http.Request) {
	go func() {
		_, _ = s.geoSvc.Refresh()
	}()
	writeJSON(w, http.StatusOK, map[string]string{
		"message": "Odświeżanie geolokalizacji w toku.",
	})
}

func (s *Server) handleExportCSV(w http.ResponseWriter, r *http.Request) {
	timeRange := r.URL.Query().Get("range")
	since := parseTimeRange(timeRange)

	series, err := s.store.GetPingSeries(since)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"netprobe_raport_%s.csv\"", time.Now().Format("2006-01-02_1504")))

	writer := csv.NewWriter(w)
	defer writer.Flush()

	_ = writer.Write([]string{"Timestamp", "Target", "TargetType", "AvgRtt_ms", "PacketLoss_percent", "Jitter_ms"})
	for _, p := range series {
		_ = writer.Write([]string{
			p.Timestamp,
			p.Target,
			p.TargetType,
			fmt.Sprintf("%.2f", p.AvgRtt),
			fmt.Sprintf("%.1f", p.PacketLoss),
			fmt.Sprintf("%.2f", p.Jitter),
		})
	}
}

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

type TargetItem struct {
	ID      int64  `json:"id,omitempty"`
	Host    string `json:"host"`
	Label   string `json:"label"`
	Type    string `json:"type"`
	Builtin bool   `json:"builtin"`
	Enabled bool   `json:"enabled"`
}

func (s *Server) handleGetTargets(w http.ResponseWriter, r *http.Request) {
	var list []TargetItem

	routerEnabled := s.store.GetSetting("target_enabled_router", "1") == "1"
	nearestEnabled := s.store.GetSetting("target_enabled_nearest", "1") == "1"
	googleEnabled := s.store.GetSetting("target_enabled_8.8.8.8", "1") == "1"
	cloudflareEnabled := s.store.GetSetting("target_enabled_1.1.1.1", "1") == "1"
	quad9Enabled := s.store.GetSetting("target_enabled_9.9.9.9", "1") == "1"
	ciscoEnabled := s.store.GetSetting("target_enabled_208.67.222.222", "1") == "1"
	adguardEnabled := s.store.GetSetting("target_enabled_94.140.14.14", "1") == "1"
	level3Enabled := s.store.GetSetting("target_enabled_4.2.2.2", "1") == "1"

	// 1. Recommended built-in targets
	if s.cfg.RouterIP != "" {
		list = append(list, TargetItem{
			Host:    s.cfg.RouterIP,
			Label:   "Router domowy (brama)",
			Type:    "router",
			Builtin: true,
			Enabled: routerEnabled,
		})
	}
	geoInfo := s.geoSvc.GetCurrent()
	if geoInfo.NearestHost != "" {
		hostOnly := geoInfo.NearestHost
		if h, _, err := net.SplitHostPort(geoInfo.NearestHost); err == nil {
			hostOnly = h
		}
		name := geoInfo.NearestServer
		if name == "" {
			name = "Najbliższy węzeł regionalny"
		}
		list = append(list, TargetItem{
			Host:    hostOnly,
			Label:   fmt.Sprintf("%s (%s)", name, geoInfo.NearestSponsor),
			Type:    "nearest",
			Builtin: true,
			Enabled: nearestEnabled,
		})
	}
	list = append(list, TargetItem{
		Host:    "8.8.8.8",
		Label:   "Google Public DNS",
		Type:    "dns",
		Builtin: true,
		Enabled: googleEnabled,
	})
	list = append(list, TargetItem{
		Host:    "1.1.1.1",
		Label:   "Cloudflare DNS",
		Type:    "dns",
		Builtin: true,
		Enabled: cloudflareEnabled,
	})
	list = append(list, TargetItem{
		Host:    "9.9.9.9",
		Label:   "Quad9 Secure DNS",
		Type:    "dns",
		Builtin: true,
		Enabled: quad9Enabled,
	})
	list = append(list, TargetItem{
		Host:    "208.67.222.222",
		Label:   "Cisco OpenDNS",
		Type:    "dns",
		Builtin: true,
		Enabled: ciscoEnabled,
	})
	list = append(list, TargetItem{
		Host:    "94.140.14.14",
		Label:   "AdGuard DNS (Prywatność)",
		Type:    "dns",
		Builtin: true,
		Enabled: adguardEnabled,
	})
	list = append(list, TargetItem{
		Host:    "4.2.2.2",
		Label:   "Level3 / Lumen (Global Transit)",
		Type:    "wan",
		Builtin: true,
		Enabled: level3Enabled,
	})

	// 2. User custom targets from database
	customs, err := s.store.GetCustomTargets()
	if err == nil {
		for _, c := range customs {
			list = append(list, TargetItem{
				ID:      c.ID,
				Host:    c.Host,
				Label:   c.Label,
				Type:    "custom",
				Builtin: false,
				Enabled: c.Enabled,
			})
		}
	}

	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleAddTarget(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host  string `json:"host"`
		Label string `json:"label"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Nieprawidłowy format JSON")
		return
	}
	req.Host = strings.TrimSpace(req.Host)
	req.Label = strings.TrimSpace(req.Label)
	if req.Host == "" {
		writeError(w, http.StatusBadRequest, "Adres IP lub domena nie może być pusta")
		return
	}
	req.Host = strings.TrimPrefix(req.Host, "http://")
	req.Host = strings.TrimPrefix(req.Host, "https://")
	if idx := strings.Index(req.Host, "/"); idx != -1 {
		req.Host = req.Host[:idx]
	}

	id, err := s.store.AddCustomTarget(req.Host, req.Label)
	if err != nil {
		writeError(w, http.StatusConflict, fmt.Sprintf("Nie udało się dodać celu: %v", err))
		return
	}

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"id":      id,
		"message": "Cel dodany pomyślnie.",
	})
}

func (s *Server) handleDeleteTarget(w http.ResponseWriter, r *http.Request) {
	idStr := r.URL.Query().Get("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "Nieprawidłowe ID celu")
		return
	}

	if err := s.store.DeleteCustomTarget(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"message": "Cel usunięty pomyślnie.",
	})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := s.store.GetSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	nominalDown, _ := strconv.ParseFloat(settings["nominal_download_mbps"], 64)
	if nominalDown <= 0 {
		nominalDown = 300.0
	}
	nominalUp, _ := strconv.ParseFloat(settings["nominal_upload_mbps"], 64)
	if nominalUp <= 0 {
		nominalUp = 50.0
	}

	theoMaxMBs := nominalDown / 8.0
	realMaxMBs := (nominalDown * 0.94) / 8.0
	time1GB := 0.0
	time10GB := 0.0
	if realMaxMBs > 0 {
		time1GB = 1024.0 / realMaxMBs
		time10GB = 10240.0 / realMaxMBs
	}

	response := map[string]interface{}{
		"settings":                     settings,
		"nominal_download_mbps":        nominalDown,
		"nominal_upload_mbps":          nominalUp,
		"theoretical_max_download_mbs": theoMaxMBs,
		"practical_max_download_mbs":   realMaxMBs,
		"transfer_time_1gb_sec":        time1GB,
		"transfer_time_10gb_sec":       time10GB,
		"retention_days":               14,
	}

	writeJSON(w, http.StatusOK, response)
}

func (s *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request) {
	var payload map[string]string
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeError(w, http.StatusBadRequest, "Błąd parsowania JSON")
		return
	}

	if err := s.store.UpdateSettings(payload); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if val, ok := payload["outage_threshold_min"]; ok {
		if m, err := strconv.Atoi(val); err == nil && m > 0 {
			_ = s.store.ReclassifyIncidentsThreshold(m)
		}
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"message": "Ustawienia i progi monitoringu zapisane pomyślnie.",
	})
}

func (s *Server) handleToggleTarget(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID      int64  `json:"id"`
		Host    string `json:"host"`
		Builtin bool   `json:"builtin"`
		Enabled bool   `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Błąd parsowania JSON")
		return
	}

	if req.Builtin {
		val := "0"
		if req.Enabled {
			val = "1"
		}
		var key string
		if req.Host == s.cfg.RouterIP {
			key = "target_enabled_router"
		} else if strings.Contains(req.Host, "8.8.8.8") {
			key = "target_enabled_8.8.8.8"
		} else if strings.Contains(req.Host, "9.9.9.9") {
			key = "target_enabled_9.9.9.9"
		} else if strings.Contains(req.Host, "208.67.222.222") {
			key = "target_enabled_208.67.222.222"
		} else if strings.Contains(req.Host, "94.140.14.14") {
			key = "target_enabled_94.140.14.14"
		} else if strings.Contains(req.Host, "4.2.2.2") {
			key = "target_enabled_4.2.2.2"
		} else {
			key = "target_enabled_nearest"
		}
		_ = s.store.SetSetting(key, val)
	} else {
		_ = s.store.ToggleCustomTarget(req.ID, req.Enabled)
	}

	writeJSON(w, http.StatusOK, map[string]string{"message": "Zaktualizowano stan celu."})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	dbErr := s.store.Ping()
	dbStatus := "ok"
	if dbErr != nil {
		dbStatus = dbErr.Error()
	}

	uptimeSec := int64(time.Since(s.startTime).Seconds())
	healthy := (dbErr == nil)

	statusCode := http.StatusOK
	statusStr := "healthy"
	if !healthy {
		statusCode = http.StatusServiceUnavailable
		statusStr = "unhealthy"
	}

	writeJSON(w, statusCode, map[string]interface{}{
		"status":         statusStr,
		"database":       dbStatus,
		"version":        config.Version,
		"uptime_seconds": uptimeSec,
		"timestamp":      time.Now().Format(time.RFC3339),
	})
}

func (s *Server) handleSystemMemory(w http.ResponseWriter, r *http.Request) {
	if wd := s.engine.GetWatchdog(); wd != nil {
		writeJSON(w, http.StatusOK, wd.GetStatus())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"is_active": false,
		"message":   "Wątek nadzorczy pamięci RAM nie został zainicjowany",
	})
}

func (s *Server) handleAuditHistory(w http.ResponseWriter, r *http.Request) {
	limitStr := r.URL.Query().Get("limit")
	limit := 50
	if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
		limit = l
	}

	rangeStr := r.URL.Query().Get("range")
	var since time.Time
	if rangeStr != "" {
		since = parseTimeRange(rangeStr)
	}

	runs, err := s.store.GetAuditRuns(limit, since)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, runs)
}

func (s *Server) handleAuditLatest(w http.ResponseWriter, r *http.Request) {
	run, err := s.store.GetLatestAuditRun()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if run == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{})
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (s *Server) handleAuditRun(w http.ResponseWriter, r *http.Request) {
	if s.engine.IsAuditRunning() {
		writeError(w, http.StatusConflict, "Pełny audyt diagnostyczny jest już w trakcie wykonywania.")
		return
	}

	go func() {
		_, err := s.engine.RunFullAuditCycle("Na żądanie użytkownika (z interfejsu Web)")
		if err != nil {
			log.Printf("[AUDYT] Błąd wykonania audytu na żądanie: %v", err)
		}
	}()

	writeJSON(w, http.StatusAccepted, map[string]interface{}{
		"message": "Rozpoczęto pełny audyt diagnostyczny łącza",
		"status":  s.engine.GetAuditProgress(),
	})
}

func (s *Server) handleAuditStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.engine.GetAuditProgress())
}

func (s *Server) handleExportPDFAudit(w http.ResponseWriter, r *http.Request) {
	var audit *db.AuditRun
	var err error

	idStr := r.URL.Query().Get("id")
	if idStr != "" {
		if id, pErr := strconv.ParseInt(idStr, 10, 64); pErr == nil {
			audit, err = s.store.GetAuditRunByID(id)
		}
	} else {
		audit, err = s.store.GetLatestAuditRun()
	}

	if err != nil {
		writeError(w, http.StatusInternalServerError, "Błąd odczytu audytu: "+err.Error())
		return
	}
	if audit == nil {
		writeError(w, http.StatusNotFound, "Brak zarejestrowanego wyniku audytu do wygenerowania PDF.")
		return
	}

	nomDownStr := s.store.GetSetting("nominal_download_mbps", "300")
	nomUpStr := s.store.GetSetting("nominal_upload_mbps", "50")
	nomDown, _ := strconv.ParseFloat(nomDownStr, 64)
	nomUp, _ := strconv.ParseFloat(nomUpStr, 64)

	geoInfo := s.geoSvc.GetCurrent()
	pdfBytes, err := pdf.GenerateAuditReportPDF(audit, &geoInfo, s.cfg, nomDown, nomUp)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Błąd generowania dokumentu PDF: "+err.Error())
		return
	}

	fileName := fmt.Sprintf("netprobe_audyt_%d_%s.pdf", audit.ID, audit.Timestamp.Format("20060102_150405"))
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", fileName))
	w.Header().Set("Content-Length", strconv.Itoa(len(pdfBytes)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pdfBytes)
}

func (s *Server) handleExportPDFHistory(w http.ResponseWriter, r *http.Request) {
	since := time.Now().AddDate(0, 0, -14)

	audits, _ := s.store.GetAuditRuns(100, since)
	incidents, _ := s.store.GetRecentIncidents(100, "all")
	speedtests, _ := s.store.GetSpeedtestHistory(since)
	bufferbloats, _ := s.store.GetBufferbloatHistory(since)
	summary, _ := s.store.GetSummaryStats(since)
	geoInfo := s.geoSvc.GetCurrent()

	nomDownStr := s.store.GetSetting("nominal_download_mbps", "300")
	nomUpStr := s.store.GetSetting("nominal_upload_mbps", "50")
	nomDown, _ := strconv.ParseFloat(nomDownStr, 64)
	nomUp, _ := strconv.ParseFloat(nomUpStr, 64)

	threshMinStr := s.store.GetSetting("outage_threshold_min", "1")
	threshMin, _ := strconv.Atoi(threshMinStr)
	if threshMin <= 0 {
		threshMin = 1
	}

	pdfBytes, err := pdf.GenerateHistoryReportPDF(audits, incidents, speedtests, bufferbloats, &summary, &geoInfo, s.cfg, nomDown, nomUp, threshMin)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Błąd generowania raportu PDF historii: "+err.Error())
		return
	}

	fileName := fmt.Sprintf("netprobe_raport_historii_%s.pdf", time.Now().Format("20060102_150405"))
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", fileName))
	w.Header().Set("Content-Length", strconv.Itoa(len(pdfBytes)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pdfBytes)
}

func (s *Server) handleExportPDFEvents(w http.ResponseWriter, r *http.Request) {
	classFilter := r.URL.Query().Get("class")
	if classFilter == "" {
		classFilter = "all"
	}
	searchFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("search")))

	rawIncidents, err := s.store.GetRecentIncidents(500, classFilter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Błąd odczytu bazy zdarzeń: "+err.Error())
		return
	}

	var filtered []db.Incident
	for _, inc := range rawIncidents {
		if searchFilter != "" {
			combined := strings.ToLower(inc.IncidentType + " " + inc.Description + " " + inc.RootCause + " " + inc.IncidentClass)
			if !strings.Contains(combined, searchFilter) {
				continue
			}
		}
		filtered = append(filtered, inc)
	}

	since := time.Now().AddDate(0, 0, -14)
	summary, _ := s.store.GetSummaryStats(since)
	geoInfo := s.geoSvc.GetCurrent()

	nomDownStr := s.store.GetSetting("nominal_download_mbps", "300")
	nomUpStr := s.store.GetSetting("nominal_upload_mbps", "50")
	nomDown, _ := strconv.ParseFloat(nomDownStr, 64)
	nomUp, _ := strconv.ParseFloat(nomUpStr, 64)

	threshMinStr := s.store.GetSetting("outage_threshold_min", "1")
	threshMin, _ := strconv.Atoi(threshMinStr)
	if threshMin <= 0 {
		threshMin = 1
	}

	pdfBytes, err := pdf.GenerateEventsReportPDF(filtered, &summary, &geoInfo, s.cfg, nomDown, nomUp, classFilter, searchFilter, threshMin)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Błąd generowania raportu PDF zdarzeń: "+err.Error())
		return
	}

	fileName := fmt.Sprintf("netprobe_rejestr_zdarzen_%s.pdf", time.Now().Format("20060102_150405"))
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", fileName))
	w.Header().Set("Content-Length", strconv.Itoa(len(pdfBytes)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pdfBytes)
}

