package monitor

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"netprobe/internal/config"
	"netprobe/internal/db"
	"netprobe/internal/geo"
	"netprobe/internal/system"
)

type Engine struct {
	cfg         *config.Config
	store       *db.Store
	geoSvc      *geo.Service
	speedTest   *SpeedtestRunner
	mtrSvc      *MTRService
	bufferbloat *BufferbloatRunner
	ringBuffer  *PingRingBuffer
	watchdog    *system.Watchdog
	alerter     *AlertManager

	ctx    context.Context
	cancel context.CancelFunc

	mu             sync.Mutex
	activeIncident *db.Incident
	lastMTRTrigger time.Time

	auditMu       sync.Mutex
	auditProgress AuditProgressStatus

	autoMTRMu            sync.Mutex
	recentAutoMTRTargets []string

	anomalyMu         sync.Mutex
	anomalyLastLogged map[string]time.Time

	diagMu     sync.RWMutex
	latestUDP  *UDPProbeResult
	latestSNMP *SNMPStatus

	speedtestRotMu  sync.Mutex
	speedtestRotIdx int
}

func NewEngine(cfg *config.Config, store *db.Store, geoSvc *geo.Service) *Engine {
	ctx, cancel := context.WithCancel(context.Background())
	return &Engine{
		cfg:         cfg,
		store:       store,
		geoSvc:      geoSvc,
		speedTest:   NewSpeedtestRunner(),
		mtrSvc:      NewMTRService(),
		bufferbloat: NewBufferbloatRunner(),
		ringBuffer:        NewPingRingBuffer(1000, 15*time.Minute),
		alerter:           NewAlertManager(store),
		anomalyLastLogged: make(map[string]time.Time),
		ctx:               ctx,
		cancel:      cancel,
	}
}

// SetWatchdog associates the memory self-defense watchdog with the engine.
func (e *Engine) SetWatchdog(wd *system.Watchdog) {
	e.watchdog = wd
	if wd != nil {
		wd.RegisterWarningHook(func() {
			if e.ringBuffer != nil {
				e.ringBuffer.Truncate()
			}
			if e.store != nil {
				_ = e.store.CheckpointWAL()
			}
		})
	}
}

func (e *Engine) GetRingBuffer() *PingRingBuffer {
	return e.ringBuffer
}

func (e *Engine) GetWatchdog() *system.Watchdog {
	return e.watchdog
}

func (e *Engine) GetAlerter() *AlertManager {
	return e.alerter
}

func (e *Engine) HasActiveIncident() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.activeIncident != nil
}

// IsBandwidthTestActive returns true when a Speedtest or Bufferbloat test is saturating the link.
func (e *Engine) IsBandwidthTestActive() bool {
	return e.speedTest.IsRunning() || e.bufferbloat.IsRunning()
}

// recordAnomaly logs a non-ping network anomaly (PMTUD blackhole, IPv6 hanging, DNS hijack, reroute)
// into the incidents ledger and dispatches a webhook alert with a 30-minute per-type cooldown.
func (e *Engine) recordAnomaly(incidentType, rootCause, alertType, severity, title, description string) {
	e.anomalyMu.Lock()
	if e.anomalyLastLogged == nil {
		e.anomalyLastLogged = make(map[string]time.Time)
	}
	if prev, ok := e.anomalyLastLogged[incidentType]; ok && time.Since(prev) < 30*time.Minute {
		e.anomalyMu.Unlock()
		return
	}
	e.anomalyLastLogged[incidentType] = time.Now()
	e.anomalyMu.Unlock()

	now := time.Now()
	endTime := now.Add(1 * time.Second)
	_, _ = e.store.StartIncident(db.Incident{
		StartTime:       now,
		EndTime:         &endTime,
		IncidentType:    incidentType,
		IncidentClass:   "PERSISTENT",
		RootCause:       rootCause,
		Description:     description,
		IsActive:        false,
		DurationSeconds: 1,
	})
	if e.alerter != nil {
		e.alerter.NotifyAsync(AlertEvent{
			Type:      alertType,
			Severity:  severity,
			Title:     title,
			Message:   description,
			Timestamp: now,
		})
	}
}

func (e *Engine) Start() {
	log.Println("[ENGINE] Starting network monitoring engine...")

	// 1. Initial Geo refresh
	if info, err := e.geoSvc.Refresh(); err != nil {
		log.Printf("[ENGINE] Geo initial refresh error: %v", err)
	} else {
		e.checkPublicIPChange(info.PublicIP)
	}

	// 2. Resolve router IP if empty
	if e.cfg.RouterIP == "" {
		e.cfg.RouterIP = geo.DetectDefaultGateway()
		log.Printf("[ENGINE] Auto-detected local router gateway: %s", e.cfg.RouterIP)
	}

	// Clean up any stale active incidents from previous runs or crashes
	_ = e.store.CloseStaleActiveIncidents()

	// Check if there was an active incident from before restart
	if inc, err := e.store.GetActiveIncident(); err == nil && inc != nil {
		e.activeIncident = inc
		log.Printf("[ENGINE] Resumed active incident #%d from previous run", inc.ID)
	}

	go e.runPingLoop()
	go e.runDNSLoop()
	go e.runDNSSecurityLoop()
	go e.runHTTPLoop()
	go e.runPMTUDLoop()
	go e.runDualStackLoop()
	go e.runSNMPLoop()
	go e.runGeoLoop()
	go e.runCleanupLoop()
	go e.runAuditLoop()
	go e.runSpeedtestLoop()
}

func (e *Engine) Stop() {
	e.cancel()
	log.Println("[ENGINE] Network monitoring engine stopped.")
}

// CheckTrafficSilence runs pre-flight network background traffic verification before a throughput test.
func (e *Engine) CheckTrafficSilence() (*TrafficGuardResult, error) {
	enabled := e.store.GetSetting("traffic_guard_enabled", "1") == "1"
	if !enabled {
		return &TrafficGuardResult{
			Status:        "DISABLED",
			TrafficMbps:   0,
			ThresholdMbps: 0,
			Mode:          "warn",
			Passed:        true,
			Message:       "Strażnik ciszy sieciowej wyłączony",
		}, nil
	}

	threshStr := e.store.GetSetting("traffic_guard_threshold_mbps", "2.0")
	thresh, err := strconv.ParseFloat(threshStr, 64)
	if err != nil || thresh <= 0 {
		thresh = 2.0
	}

	mode := e.store.GetSetting("traffic_guard_mode", "warn")
	return CheckTrafficSilence(thresh, mode, 2)
}

func (e *Engine) TriggerSpeedtest(engine string) (*db.SpeedtestSample, error) {
	samples, err := e.TriggerSpeedtestMulti(engine)
	if err != nil {
		return nil, err
	}
	if len(samples) == 0 {
		return nil, fmt.Errorf("no speedtest results")
	}
	return samples[0], nil
}

func (e *Engine) nextRotatingSpeedtestEngine() string {
	providers := []string{"ookla", "cloudflare", "fast"}
	e.speedtestRotMu.Lock()
	picked := providers[e.speedtestRotIdx%len(providers)]
	e.speedtestRotIdx++
	e.speedtestRotMu.Unlock()
	log.Printf("[SPEEDTEST] Tryb rotacyjny: wybrano silnik '%s'", picked)
	return picked
}

func (e *Engine) TriggerSpeedtestMulti(engine string) ([]*db.SpeedtestSample, error) {
	if e.watchdog != nil && e.watchdog.IsHighPressure() {
		return nil, fmt.Errorf("serwer znajduje się pod wysokim obciążeniem pamięci RAM (samoobrona aktywna, load-shedding); pomiar przepustowości odrzucony")
	}

	if engine == "" {
		engine = e.store.GetSetting("speedtest_default_engine", "rotate")
	}
	if engine == "rotate" {
		engine = e.nextRotatingSpeedtestEngine()
	}

	// 1. Verify network background traffic via Traffic Guard
	tgRes, tgErr := e.CheckTrafficSilence()
	if tgErr != nil && tgRes != nil && !tgRes.Passed {
		log.Printf("[TRAFFIC-GUARD] Strict block: %v", tgErr)
		return nil, tgErr
	}

	tgStatus := "CLEAR"
	var tgTraffic float64
	if tgRes != nil {
		tgStatus = tgRes.Status
		tgTraffic = tgRes.TrafficMbps
	}

	if engine == "all" {
		samples, err := e.speedTest.RunAll()
		if err != nil {
			return nil, err
		}
		for _, s := range samples {
			s.TrafficGuardStatus = tgStatus
			s.BackgroundTrafficMbps = tgTraffic
			_ = e.store.SaveSpeedtestSample(*s)
			e.evaluateSpeedSLA(s)
		}
		return samples, nil
	}

	// Try requested engine with automatic fallback cascade: ookla -> cloudflare -> fast
	sample, err := e.runSpeedtestWithFallback(engine)
	if err != nil || sample == nil {
		return nil, fmt.Errorf("pomiar przepustowości nie powiódł się (ostatni błąd: %v)", err)
	}

	sample.TrafficGuardStatus = tgStatus
	sample.BackgroundTrafficMbps = tgTraffic
	if err := e.store.SaveSpeedtestSample(*sample); err != nil {
		log.Printf("[ENGINE] Failed to save speedtest sample: %v", err)
	}
	e.evaluateSpeedSLA(sample)
	runtime.GC()
	debug.FreeOSMemory()
	return []*db.SpeedtestSample{sample}, nil
}

func (e *Engine) runSpeedtestWithFallback(engine string) (*db.SpeedtestSample, error) {
	enginesToTry := []string{engine}
	switch engine {
	case "ookla":
		enginesToTry = append(enginesToTry, "cloudflare", "fast")
	case "cloudflare":
		enginesToTry = append(enginesToTry, "ookla", "fast")
	case "fast":
		enginesToTry = append(enginesToTry, "cloudflare", "ookla")
	}

	var sample *db.SpeedtestSample
	var err error
	for _, eng := range enginesToTry {
		sample, err = e.speedTest.Run(eng, "")
		if err == nil && sample != nil && sample.DownloadMbps > 0.1 {
			if eng != engine {
				log.Printf("[SPEEDTEST] Silnik domyślny '%s' nie powiódł się, ale silnik zapasowy '%s' zakończył pomiar sukcesem (↓%.1f / ↑%.1f Mbps)",
					engine, eng, sample.DownloadMbps, sample.UploadMbps)
			}
			return sample, nil
		}
		if err == nil && sample != nil {
			err = fmt.Errorf("pomiar zwrócił %.2f Mbps download", sample.DownloadMbps)
		}
		log.Printf("[SPEEDTEST] Silnik '%s' zwrócił błąd: %v", eng, err)
	}
	return nil, err
}

func (e *Engine) evaluateSpeedSLA(sample *db.SpeedtestSample) {
	nominalDownStr := e.store.GetSetting("nominal_download_mbps", "300")
	thresholdPercentStr := e.store.GetSetting("speed_threshold_percent", "70")

	nominalDown, err1 := strconv.ParseFloat(nominalDownStr, 64)
	thresholdPercent, err2 := strconv.ParseFloat(thresholdPercentStr, 64)

	if err1 == nil && err2 == nil && nominalDown > 0 && thresholdPercent > 0 {
		minExpected := nominalDown * (thresholdPercent / 100.0)
		if sample.DownloadMbps < minExpected {
			achievedPercent := (sample.DownloadMbps / nominalDown) * 100.0
			desc := fmt.Sprintf("Przepustowość pobierania spadła do %.1f Mbps (%.1f%% wartości bazowej: %.0f Mbps). Próg alertu to %.0f%% (%.1f Mbps).",
				sample.DownloadMbps, achievedPercent, nominalDown, thresholdPercent, minExpected)

			if sample.TrafficGuardStatus == "BUSY" {
				desc += fmt.Sprintf(" [UWAGA LAN]: W trakcie pomiaru wykryto ruch w tle sieci lokalnej (%.2f Mbps). Wynik może wynikać z aktywności innych urządzeń w sieci LAN.", sample.BackgroundTrafficMbps)
			}

			endTime := sample.Timestamp.Add(20 * time.Second)
			_, _ = e.store.StartIncident(db.Incident{
				StartTime:       sample.Timestamp,
				EndTime:         &endTime,
				IncidentType:    "SPEED_DEGRADATION",
				IncidentClass:   "PERSISTENT",
				RootCause:       "ISP_WAN",
				Description:     desc,
				IsActive:        false,
				DurationSeconds: 20,
			})
			log.Printf("[SPEED] >>> WYKRYTO ZANIŻONĄ PRZEPUSTOWOŚĆ: %s", desc)
			if e.alerter != nil {
				e.alerter.NotifyAsync(AlertEvent{
					Type:      "SLA_DEGRADATION",
					Severity:  "warning",
					Title:     fmt.Sprintf("NetProbe // Spadek przepustowości (%.1f Mbps)", sample.DownloadMbps),
					Message:   desc,
					Timestamp: sample.Timestamp,
				})
			}
		}
	}
}

func (e *Engine) TriggerMTR(target string, reason string) (*db.MTRRun, error) {
	if target == "" {
		if def := e.store.GetSetting("mtr_default_target", ""); def != "" {
			target = def
		} else {
			target = e.cfg.MTRTarget
		}
	}
	run, err := e.mtrSvc.RunMTR(target, reason)
	if err != nil {
		return nil, err
	}

	EnrichMTRHopsWithASN(run.Hops)
	e.evaluateMTRRouteChange(run)

	if _, err := e.store.SaveMTRRun(*run); err != nil {
		log.Printf("[ENGINE] Failed to save MTR run: %v", err)
	}
	return run, nil
}

func (e *Engine) evaluateMTRRouteChange(run *db.MTRRun) {
	if run == nil {
		return
	}
	run.ASPath, run.ASPathHash = ComputeASPath(run.Hops)
	if run.ASPathHash == "" {
		return
	}

	prevPath, prevHash, err := e.store.GetLatestMTRASPathByTarget(run.Target)
	if err == nil && prevHash != "" && prevHash != run.ASPathHash {
		run.RerouteDetected = true
		desc := fmt.Sprintf("Wykryto zmianę ścieżki AS (REROUTE) do %s: [%s] -> [%s]", run.Target, prevPath, run.ASPath)
		log.Printf("[MTR-REROUTE] ⚠️ %s", desc)

		now := time.Now()
		endTime := now.Add(1 * time.Second)
		_, _ = e.store.StartIncident(db.Incident{
			StartTime:       now,
			EndTime:         &endTime,
			IncidentType:    "REROUTE",
			IncidentClass:   "PERSISTENT",
			RootCause:       "ISP_WAN",
			Description:     desc,
			IsActive:        false,
			DurationSeconds: 1,
		})
		if e.alerter != nil {
			e.alerter.NotifyAsync(AlertEvent{
				Type:      "MTR_REROUTE",
				Severity:  "warning",
				Title:     fmt.Sprintf("NetProbe BGP/MTR // Zmiana trasy do %s", run.Target),
				Message:   desc,
				Timestamp: now,
			})
		}
	}
}

// GetNextAutoMTRTarget selects the target for automated MTR tests following the rule:
// Always rotate across distinct Tier-1 providers / IPs.
// If a target (e.g. 1.1.1.1) was tested, at least 3 other distinct targets must be tested before it can be used again.
func (e *Engine) GetNextAutoMTRTarget(preferred string) string {
	e.autoMTRMu.Lock()
	defer e.autoMTRMu.Unlock()

	// Diverse pool of top recommended providers & transit backbones
	pool := []string{
		"8.8.8.8",        // Google Public DNS (AS15169)
		"9.9.9.9",        // Quad9 Secure DNS (AS19281)
		"208.67.222.222", // Cisco OpenDNS (AS36692)
		"94.140.14.14",   // AdGuard DNS EU (AS39743)
		"4.2.2.2",        // Level3 / Lumen Global Transit (AS3356)
	}

	// Add user-enabled custom targets if available
	if customs, err := e.store.GetCustomTargets(); err == nil {
		for _, ct := range customs {
			if ct.Enabled && ct.Host != "" {
				pool = append(pool, ct.Host)
			}
		}
	}

	// Populate recent targets from SQLite if in-memory history is sparse
	if len(e.recentAutoMTRTargets) < 3 {
		if runs, err := e.store.GetLatestMTRRuns(10); err == nil {
			for i := len(runs) - 1; i >= 0; i-- {
				e.recentAutoMTRTargets = append(e.recentAutoMTRTargets, runs[i].Target)
			}
		}
	}

	// Determine targets tested in the last 3 runs
	recentCount := len(e.recentAutoMTRTargets)
	recentLast3 := make(map[string]bool)
	if recentCount > 0 {
		start := recentCount - 3
		if start < 0 {
			start = 0
		}
		for _, t := range e.recentAutoMTRTargets[start:recentCount] {
			recentLast3[t] = true
		}
	}

	// If preferred target is given (e.g. specific host that lost packets) and was not used in the last 3 runs
	if preferred != "" && !recentLast3[preferred] {
		e.recentAutoMTRTargets = append(e.recentAutoMTRTargets, preferred)
		log.Printf("[MTR-ROTATION] Wybrano cel MTR (preferowany): %s (Ostatnie 3 wykluczone: %v)", preferred, recentLast3)
		return preferred
	}

	// Find the next eligible candidate from pool that has NOT been used in the last 3 runs
	selected := ""
	for _, cand := range pool {
		if !recentLast3[cand] {
			selected = cand
			break
		}
	}

	// Fallback to first pool target if all were somehow filtered
	if selected == "" {
		if len(pool) > 0 {
			selected = pool[0]
		} else {
			selected = "8.8.8.8"
		}
	}

	e.recentAutoMTRTargets = append(e.recentAutoMTRTargets, selected)
	if len(e.recentAutoMTRTargets) > 10 {
		e.recentAutoMTRTargets = e.recentAutoMTRTargets[len(e.recentAutoMTRTargets)-10:]
	}

	log.Printf("[MTR-ROTATION] Wybrano zrotowany cel automatycznego MTR: %s (Ostatnie 3 wykluczone: %v)", selected, recentLast3)
	return selected
}

func (e *Engine) IsSpeedtestRunning() bool {
	return e.speedTest.IsRunning()
}

func (e *Engine) TriggerBufferbloat(pingTarget string) (*db.BufferbloatSample, error) {
	if e.watchdog != nil && e.watchdog.IsHighPressure() {
		return nil, fmt.Errorf("serwer znajduje się pod wysokim obciążeniem pamięci RAM (samoobrona aktywna, load-shedding); test Bufferbloat odrzucony")
	}

	if pingTarget == "" {
		pingTarget = "8.8.8.8"
	}
	sample, err := e.bufferbloat.Run(pingTarget)
	if err != nil {
		return nil, err
	}
	if err := e.store.SaveBufferbloatSample(*sample); err != nil {
		log.Printf("[ENGINE] Failed to save bufferbloat sample: %v", err)
	}
	return sample, nil
}

func (e *Engine) IsBufferbloatRunning() bool {
	return e.bufferbloat.IsRunning()
}

type SamplingState struct {
	IsNightMode        bool   `json:"is_night_mode"`
	CurrentIntervalSec int    `json:"current_interval_sec"`
	DayIntervalSec     int    `json:"day_interval_sec"`
	NightIntervalSec   int    `json:"night_interval_sec"`
	NightStartHour     int    `json:"night_start_hour"`
	NightEndHour       int    `json:"night_end_hour"`
	NightEnabled       bool   `json:"night_enabled"`
	StatusText         string `json:"status_text"`
}

func isHourInWindow(hour, start, end int) bool {
	if start == end {
		return false
	}
	if start > end { // Crosses midnight, e.g. 23:00 to 07:00
		return hour >= start || hour < end
	}
	return hour >= start && hour < end
}

func formatIntervalDesc(sec int) string {
	if sec%60 == 0 {
		return fmt.Sprintf("%d min", sec/60)
	}
	return fmt.Sprintf("%d sek", sec)
}

func (e *Engine) GetSamplingState() SamplingState {
	dayInterval := 180
	if val := e.store.GetSetting("ping_interval_sec", "180"); val != "" {
		if sec, err := strconv.Atoi(val); err == nil && sec >= 2 {
			dayInterval = sec
		}
	}

	nightEnabled := e.store.GetSetting("night_sampling_enabled", "1") == "1"
	startHour := 23
	if val := e.store.GetSetting("night_start_hour", "23"); val != "" {
		if h, err := strconv.Atoi(val); err == nil && h >= 0 && h <= 23 {
			startHour = h
		}
	}
	endHour := 7
	if val := e.store.GetSetting("night_end_hour", "7"); val != "" {
		if h, err := strconv.Atoi(val); err == nil && h >= 0 && h <= 23 {
			endHour = h
		}
	}
	nightInterval := 60
	if val := e.store.GetSetting("night_interval_sec", "60"); val != "" {
		if sec, err := strconv.Atoi(val); err == nil && sec >= 2 {
			nightInterval = sec
		}
	}

	currHour := time.Now().Hour()
	isNight := nightEnabled && isHourInWindow(currHour, startHour, endHour)

	currInterval := dayInterval
	statusText := fmt.Sprintf("Tryb dzienny: próbkowanie co %s", formatIntervalDesc(dayInterval))
	if isNight {
		currInterval = nightInterval
		statusText = fmt.Sprintf("Tryb nocny aktywny (%02d:00 - %02d:00): próbkowanie co %s", startHour, endHour, formatIntervalDesc(nightInterval))
	}

	return SamplingState{
		IsNightMode:        isNight,
		CurrentIntervalSec: currInterval,
		DayIntervalSec:     dayInterval,
		NightIntervalSec:   nightInterval,
		NightStartHour:     startHour,
		NightEndHour:       endHour,
		NightEnabled:       nightEnabled,
		StatusText:         statusText,
	}
}

func (e *Engine) currentSamplingSleep() time.Duration {
	sampling := e.GetSamplingState()
	d := time.Duration(sampling.CurrentIntervalSec) * time.Second
	if d < 2*time.Second {
		d = 5 * time.Second
	}
	return d
}

func (e *Engine) runPingLoop() {
	// Initial immediate ping
	e.executePingCycle()

	for {
		select {
		case <-e.ctx.Done():
			return
		case <-time.After(e.currentSamplingSleep()):
			e.executePingCycle()
		}
	}
}

type targetInfo struct {
	Target     string
	TargetType string
}

func (e *Engine) executePingCycle() {
	// Link Contention Guard: avoid polluting latency/loss telemetry while Speedtest or Bufferbloat saturates the link
	if e.IsBandwidthTestActive() {
		log.Println("[ENGINE] Pominięto cykl Ping: aktywny pomiar przepustowości / Bufferbloat (Link Contention Guard)")
		return
	}

	testMode := e.store.GetSetting("test_mode", "all")
	var targets []targetInfo

	// Check built-in targets
	if testMode == "all" || e.store.GetSetting("target_enabled_router", "1") == "1" {
		if e.cfg.RouterIP != "" {
			targets = append(targets, targetInfo{Target: e.cfg.RouterIP, TargetType: "router"})
		}
	}

	if testMode == "all" || e.store.GetSetting("target_enabled_nearest", "1") == "1" {
		geoInfo := e.geoSvc.GetCurrent()
		if geoInfo.NearestHost != "" {
			hostOnly := geoInfo.NearestHost
			if h, _, err := net.SplitHostPort(geoInfo.NearestHost); err == nil {
				hostOnly = h
			}
			targets = append(targets, targetInfo{Target: hostOnly, TargetType: "nearest"})
		}
	}

	if testMode == "all" || e.store.GetSetting("target_enabled_8.8.8.8", "1") == "1" {
		targets = append(targets, targetInfo{Target: "8.8.8.8", TargetType: "dns"})
	}

	if testMode == "all" || e.store.GetSetting("target_enabled_1.1.1.1", "1") == "1" {
		targets = append(targets, targetInfo{Target: "1.1.1.1", TargetType: "dns"})
	}

	if testMode == "all" || e.store.GetSetting("target_enabled_9.9.9.9", "1") == "1" {
		targets = append(targets, targetInfo{Target: "9.9.9.9", TargetType: "dns"})
	}

	if testMode == "all" || e.store.GetSetting("target_enabled_208.67.222.222", "1") == "1" {
		targets = append(targets, targetInfo{Target: "208.67.222.222", TargetType: "dns"})
	}

	if testMode == "all" || e.store.GetSetting("target_enabled_94.140.14.14", "1") == "1" {
		targets = append(targets, targetInfo{Target: "94.140.14.14", TargetType: "dns"})
	}

	if testMode == "all" || e.store.GetSetting("target_enabled_4.2.2.2", "1") == "1" {
		targets = append(targets, targetInfo{Target: "4.2.2.2", TargetType: "wan"})
	}

	// Add dynamic user-defined custom targets from SQLite
	if customTargets, err := e.store.GetCustomTargets(); err == nil {
		for _, ct := range customTargets {
			if testMode == "all" || ct.Enabled {
				targets = append(targets, targetInfo{Target: ct.Host, TargetType: "custom"})
			}
		}
	}

	if len(targets) == 0 {
		return
	}

	// Memory Self-Defense: Load-shedding under memory pressure
	pingCount := 5
	pingTimeout := 2000 * time.Millisecond
	if e.watchdog != nil && e.watchdog.IsHighPressure() {
		var vitalTargets []targetInfo
		for _, t := range targets {
			if t.TargetType == "router" || t.Target == "8.8.8.8" || t.Target == "1.1.1.1" || t.Target == "9.9.9.9" {
				vitalTargets = append(vitalTargets, t)
			}
		}
		if len(vitalTargets) > 0 {
			targets = vitalTargets
		}
		pingCount = 3
		pingTimeout = 1500 * time.Millisecond
	}

	var wg sync.WaitGroup
	results := make([]PingResult, len(targets))

	// Bounded concurrency: worker semaphore limiting simultaneous ping probes to 4
	pingSem := make(chan struct{}, 4)

	for i, t := range targets {
		wg.Add(1)
		go func(idx int, target targetInfo) {
			defer wg.Done()
			pingSem <- struct{}{}
			defer func() { <-pingSem }()
			results[idx] = RunPing(target.Target, target.TargetType, pingCount, pingTimeout)
		}(i, t)
	}
	wg.Wait()

	// Parallel TCP Ping verification for external targets that failed ICMP (detects ICMP Rate-Limiting / CoPP)
	var tcpWg sync.WaitGroup
	for i := range results {
		if results[i].TargetType != "router" && (!results[i].Success || results[i].PacketLoss >= 80.0) {
			tcpWg.Add(1)
			go func(idx int) {
				defer tcpWg.Done()
				pingSem <- struct{}{}
				defer func() { <-pingSem }()

				if ok, port, tcpRtt := VerifyICMPRateLimit(results[idx].Target, 1500*time.Millisecond); ok {
					results[idx].ICMPRateLimited = true
					results[idx].TCPVerified = true
					results[idx].TCPPort = port
					results[idx].TCPRttMs = tcpRtt
					results[idx].Success = true
					results[idx].PacketLoss = 0
					results[idx].RttMinMs = tcpRtt
					results[idx].RttAvgMs = tcpRtt
					results[idx].RttMaxMs = tcpRtt
					results[idx].RttP50Ms = tcpRtt
					results[idx].RttP95Ms = tcpRtt
					log.Printf("[PING] [TCP-VERIFY] Host %s nie odpowiada na ICMP, ale TCP/%d odpowiada (%.1f ms) -> ICMP Rate-Limiting / blokada ICMP (brak awarii)",
						results[idx].Target, port, tcpRtt)
				}
			}(i)
		}
	}
	tcpWg.Wait()

	// Save all samples and analyze
	cycleTime := time.Now()
	var routerResult, wanResult *PingResult
	for i := range results {
		res := &results[i]
		sample := res.ToSample()
		sample.Timestamp = cycleTime

		// Store in SQLite and in-memory Ring Buffer
		_ = e.store.SavePingSample(sample)
		if e.ringBuffer != nil {
			e.ringBuffer.Add(sample)
		}

		if res.TargetType == "router" {
			routerResult = res
		}
		if res.Target == "8.8.8.8" {
			wanResult = res
		}
	}

	// Evaluate Incident state
	e.evaluateIncident(results, routerResult, wanResult)
}

func (e *Engine) evaluateIncident(results []PingResult, router *PingResult, wan *PingResult) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := time.Now()
	isDegraded := false
	incidentType := "NORMAL"
	rootCause := "UNKNOWN"
	description := ""

	lossThreshold := 5.0
	if val := e.store.GetSetting("packet_loss_threshold_percent", "5"); val != "" {
		if f, err := strconv.ParseFloat(val, 64); err == nil && f > 0 {
			lossThreshold = f
		}
	}
	pingThreshold := 60.0
	if val := e.store.GetSetting("ping_threshold_ms", "60"); val != "" {
		if f, err := strconv.ParseFloat(val, 64); err == nil && f > 0 {
			pingThreshold = f
		}
	}

	// Analyze all external / WAN targets tested in this cycle
	var failedTargets []string
	var failedHosts []string
	var highPingTargets []string
	totalExternal := 0
	failedExternal := 0

	for _, r := range results {
		if r.TargetType == "router" {
			continue
		}
		totalExternal++
		if r.ICMPRateLimited {
			// ICMP was dropped/rate-limited, but TCP handshake succeeded cleanly: not an outage
			if r.TCPRttMs > pingThreshold {
				highPingTargets = append(highPingTargets, fmt.Sprintf("%s [TCP/%d] (%.1f ms)", r.Target, r.TCPPort, r.TCPRttMs))
				failedHosts = append(failedHosts, r.Target)
			}
			continue
		}
		if !r.Success || r.PacketLoss >= 80.0 {
			failedExternal++
			failedTargets = append(failedTargets, fmt.Sprintf("%s (100%% strat - 3/3 pakiety utracone)", r.Target))
			failedHosts = append(failedHosts, r.Target)
		} else if r.PacketLoss >= lossThreshold {
			failedTargets = append(failedTargets, fmt.Sprintf("%s (%.1f%% strat)", r.Target, r.PacketLoss))
			failedHosts = append(failedHosts, r.Target)
		} else if r.RttAvgMs > pingThreshold {
			highPingTargets = append(highPingTargets, fmt.Sprintf("%s (%.1f ms)", r.Target, r.RttAvgMs))
			failedHosts = append(failedHosts, r.Target)
		}
	}

	// Router health diagnosis
	routerHealthy := (router != nil && router.Success && router.PacketLoss < 20.0)
	routerStatusText := "brak danych o routerze domowym"
	if router != nil {
		if routerHealthy {
			routerStatusText = fmt.Sprintf("Router domowy (%s) odpowiada wzorowo (0%% strat, %.1f ms)", router.Target, router.RttAvgMs)
		} else {
			routerStatusText = fmt.Sprintf("Router domowy (%s) ma problem (%.0f%% strat, %.1f ms)", router.Target, router.PacketLoss, router.RttAvgMs)
		}
	}

	if totalExternal > 0 && failedExternal >= (totalExternal+1)/2 {
		// Major outage: majority of external targets down
		isDegraded = true
		incidentType = "OUTAGE"
		if routerHealthy {
			rootCause = "ISP_WAN"
			description = fmt.Sprintf("Całkowity brak wyjścia na świat. Przetestowano węzły zewnętrzne: %s. %s. Awaria infrastruktury operatora ISP (łącze WAN rozłączone).",
				strings.Join(failedTargets, ", "), routerStatusText)
		} else {
			rootCause = "LOCAL_ROUTER"
			description = fmt.Sprintf("Brak połączenia z routerem domowym i internetem. %s. Usterka w sieci domowej (kabel, Wi-Fi lub zawieszony router).",
				routerStatusText)
		}
	} else if len(failedTargets) > 0 {
		isDegraded = true
		incidentType = "PACKET_LOSS"
		if routerHealthy {
			rootCause = "ISP_WAN"
			description = fmt.Sprintf("Wykryto utratę pakietów na węzłach zewnętrznych: %s (próg alertu: %.0f%%). %s. Niestabilność po stronie dostawcy internetu.",
				strings.Join(failedTargets, ", "), lossThreshold, routerStatusText)
		} else {
			rootCause = "LOCAL_ROUTER"
			description = fmt.Sprintf("Utrata pakietów w sieci lokalnej: %s. %s.",
				strings.Join(failedTargets, ", "), routerStatusText)
		}
	} else if len(highPingTargets) > 0 {
		isDegraded = true
		incidentType = "HIGH_LATENCY"
		if routerHealthy && router.RttAvgMs < 15.0 {
			rootCause = "ISP_WAN"
			description = fmt.Sprintf("Drastyczny skok opóźnień: %s (próg: %.0f ms). %s. Przeciążenie trasy dostępowej ISP.",
				strings.Join(highPingTargets, ", "), pingThreshold, routerStatusText)
		} else {
			rootCause = "LOCAL_ROUTER"
			description = fmt.Sprintf("Wysoki ping w sieci domowej: %s. %s.",
				strings.Join(highPingTargets, ", "), routerStatusText)
		}
	}

	if isDegraded {
		if e.activeIncident == nil {
			// Start new incident (initially TRANSIENT until it lasts > 60s)
			inc := db.Incident{
				StartTime:     now,
				IncidentType:  incidentType,
				IncidentClass: "TRANSIENT",
				RootCause:     rootCause,
				Description:   description,
				IsActive:      true,
			}
			id, err := e.store.StartIncident(inc)
			if err == nil {
				inc.ID = id
				e.activeIncident = &inc
				log.Printf("[INCIDENT] >>> NOWE ZDARZENIE SIECIOWE #%d (%s - %s): %s", id, incidentType, rootCause, description)

				// Trigger automated MTR if enabled and not triggered recently
				autoMode := e.store.GetSetting("auto_mtr_mode", "failed")
				if autoMode != "disabled" && e.cfg.AutoMTROnLoss && time.Since(e.lastMTRTrigger) > 5*time.Minute {
					e.lastMTRTrigger = now
					var targetToTrace string
					if autoMode == "failed" && len(failedHosts) > 0 {
						targetToTrace = e.GetNextAutoMTRTarget(failedHosts[0])
					} else {
						targetToTrace = e.GetNextAutoMTRTarget("")
					}
					go func(mtrTarget string) {
						_, _ = e.TriggerMTR(mtrTarget, fmt.Sprintf("Auto-MTR on %s (%s)", incidentType, rootCause))
					}(targetToTrace)
				}
			}
		} else {
			// Elevate active incident to PERSISTENT if it exceeds user configured threshold
			threshMin := 1
			if val := e.store.GetSetting("outage_threshold_min", "1"); val != "" {
				if m, err := strconv.Atoi(val); err == nil && m > 0 {
					threshMin = m
				}
			}
			threshSec := int64(threshMin * 60)
			activeSec := int64(time.Since(e.activeIncident.StartTime).Seconds())
			if activeSec >= threshSec && e.activeIncident.IncidentClass != "PERSISTENT" {
				e.activeIncident.IncidentClass = "PERSISTENT"
				_ = e.store.UpdateActiveIncidentClass(e.activeIncident.ID, "PERSISTENT")
				log.Printf("[INCIDENT] >>> Zdarzenie #%d trwa już %d s - zakwalifikowano jako TRWAŁA AWARIA (>%d min)", e.activeIncident.ID, activeSec, threshMin)
				if e.alerter != nil {
					e.alerter.NotifyAsync(AlertEvent{
						Type:      "INCIDENT_PERSISTENT",
						Severity:  "critical",
						Title:     fmt.Sprintf("NetProbe ALARM // Trwała awaria #%d (%s - %s)", e.activeIncident.ID, e.activeIncident.IncidentType, e.activeIncident.RootCause),
						Message:   fmt.Sprintf("%s (czas trwania: %d s)", e.activeIncident.Description, activeSec),
						Timestamp: now,
					})
				}
			}
		}
	} else {
		// Network is normal
		if e.activeIncident != nil {
			durationSec := int64(now.Sub(e.activeIncident.StartTime).Seconds())
			_ = e.store.ResolveIncident(e.activeIncident.ID, now, durationSec)
			log.Printf("[INCIDENT] <<< ROZWIĄZANO ZDARZENIE #%d po %d sekundach (Klasa: %s).", e.activeIncident.ID, durationSec, e.activeIncident.IncidentClass)
			if e.alerter != nil && e.activeIncident.IncidentClass == "PERSISTENT" {
				e.alerter.NotifyAsync(AlertEvent{
					Type:      "INCIDENT_RESOLVED",
					Severity:  "resolved",
					Title:     fmt.Sprintf("NetProbe OK // Zdarzenie #%d rozwiązane (%s)", e.activeIncident.ID, e.activeIncident.IncidentType),
					Message:   fmt.Sprintf("Połączenie wróciło do normy po %d s przestoju. Przyczyna: %s.", durationSec, e.activeIncident.RootCause),
					Timestamp: now,
				})
			}
			e.activeIncident = nil
		}
	}
}

func (e *Engine) executeDNSCycle(dnsSem chan struct{}) {
	if e.watchdog != nil && e.watchdog.IsHighPressure() {
		return
	}

	domains := []string{"google.com", "wp.pl", "github.com"}
	resolvers := []string{"system", "8.8.8.8", "9.9.9.9", "208.67.222.222", "94.140.14.14"}

	activeDomains := append([]string{}, domains...)
	if customTargets, err := e.store.GetCustomTargets(); err == nil {
		for _, ct := range customTargets {
			if ct.Enabled && net.ParseIP(ct.Host) == nil && strings.Contains(ct.Host, ".") {
				activeDomains = append(activeDomains, ct.Host)
			}
		}
	}

	var dnsWg sync.WaitGroup
	for _, domain := range activeDomains {
		for _, res := range resolvers {
			dnsWg.Add(1)
			go func(d, r string) {
				defer dnsWg.Done()
				dnsSem <- struct{}{}
				defer func() { <-dnsSem }()

				checkRes := RunDNSCheck(d, r)
				_ = e.store.SaveDNSSample(checkRes.ToSample())
			}(domain, res)
		}
	}
	dnsWg.Wait()
}

func (e *Engine) runDNSLoop() {
	// Bounded semaphore limiting concurrent DNS checks to 3
	dnsSem := make(chan struct{}, 3)

	// Immediate initial probe at startup
	go e.executeDNSCycle(dnsSem)

	for {
		select {
		case <-e.ctx.Done():
			return
		case <-time.After(e.currentSamplingSleep()):
			e.executeDNSCycle(dnsSem)
		}
	}
}

func (e *Engine) executeHTTPCycle(httpSem chan struct{}) {
	if e.watchdog != nil && e.watchdog.IsHighPressure() {
		return
	}
	if e.IsBandwidthTestActive() {
		return
	}

	urls := []string{
		"https://www.google.com",
		"https://dns.google",
		"https://wp.pl",
	}

	var httpWg sync.WaitGroup
	for _, u := range urls {
		httpWg.Add(1)
		go func(targetURL string) {
			defer httpWg.Done()
			httpSem <- struct{}{}
			defer func() { <-httpSem }()

			res := RunHTTPCheck(targetURL, 5*time.Second)
			_ = e.store.SaveHTTPSample(res.ToSample())
		}(u)
	}
	httpWg.Wait()
}

func (e *Engine) runHTTPLoop() {
	// Bounded semaphore limiting concurrent HTTP checks to 2
	httpSem := make(chan struct{}, 2)

	// Immediate initial probe at startup
	go e.executeHTTPCycle(httpSem)

	for {
		select {
		case <-e.ctx.Done():
			return
		case <-time.After(e.currentSamplingSleep()):
			e.executeHTTPCycle(httpSem)
		}
	}
}

func (e *Engine) getSpeedtestInterval() time.Duration {
	defaultMin := 10
	if e.cfg.SpeedtestInterval > 0 {
		defaultMin = int(e.cfg.SpeedtestInterval.Minutes())
	}
	if val := e.store.GetSetting("speedtest_interval_min", ""); val != "" {
		if m, err := strconv.Atoi(val); err == nil {
			if m <= 0 {
				return 0
			}
			return time.Duration(m) * time.Minute
		}
	}
	return time.Duration(defaultMin) * time.Minute
}

func (e *Engine) runSpeedtestLoop() {
	// Startup verification: run an initial speedtest ~20s after boot if enabled and no sample exists in DB within interval
	go func() {
		select {
		case <-e.ctx.Done():
			return
		case <-time.After(20 * time.Second):
			interval := e.getSpeedtestInterval()
			if interval <= 0 {
				return
			}
			summary, err := e.store.GetSummaryStats(time.Now().Add(-interval))
			if err == nil && summary.LatestSpeedtest == nil {
				log.Println("[ENGINE] Brak próbek Speedtest w oknie interwału - uruchamianie początkowego testu przepustowości...")
				defEngine := e.store.GetSetting("speedtest_default_engine", "rotate")
				if _, err := e.TriggerSpeedtest(defEngine); err != nil {
					log.Printf("[ENGINE] Startup speedtest error: %v", err)
				}
			}
		}
	}()

	for {
		interval := e.getSpeedtestInterval()
		waitDur := interval
		if waitDur <= 0 {
			waitDur = 1 * time.Minute
		}

		select {
		case <-e.ctx.Done():
			return
		case <-time.After(waitDur):
			if interval <= 0 {
				continue
			}
			if e.watchdog != nil && e.watchdog.IsHighPressure() {
				log.Println("[ENGINE] Cykliczny Speedtest pominięty: system pod podwyższonym zużyciem RAM (load-shedding)")
				continue
			}

			defEngine := e.store.GetSetting("speedtest_default_engine", "rotate")
			_, err := e.TriggerSpeedtest(defEngine)
			if err != nil {
				log.Printf("[ENGINE] Scheduled speedtest error: %v", err)
			}
		}
	}
}

func (e *Engine) TriggerPMTUD(target string) (*db.PMTUDSample, error) {
	if e.watchdog != nil && e.watchdog.IsHighPressure() {
		return nil, fmt.Errorf("serwer znajduje się pod wysokim obciążeniem pamięci RAM (samoobrona aktywna, load-shedding); test PMTUD odrzucony")
	}
	if target == "" {
		target = "8.8.8.8"
	}
	res := RunPMTUDCheck(target, 2*time.Second)
	sample := res.ToSample()
	if err := e.store.SavePMTUDSample(sample); err != nil {
		log.Printf("[ENGINE] Failed to save PMTUD sample: %v", err)
	}
	if res.BlackholeDetected {
		log.Printf("[PMTUD] ⚠️ %s", res.Diagnosis)
		if res.Status == "BLACKHOLE_DETECTED" || res.Status == "TUNNEL_REDUCED" {
			e.recordAnomaly("PMTUD_BLACKHOLE", "ISP_WAN", "PMTUD_BLACKHOLE", "warning",
				fmt.Sprintf("NetProbe PMTUD // Ograniczone MTU (%d B)", res.DetectedMTU), res.Diagnosis)
		}
	} else {
		log.Printf("[PMTUD] %s", res.Diagnosis)
	}
	return &sample, nil
}

func (e *Engine) runPMTUDLoop() {
	// Initial PMTUD check ~10s after boot
	go func() {
		select {
		case <-e.ctx.Done():
			return
		case <-time.After(10 * time.Second):
			_, _ = e.TriggerPMTUD("8.8.8.8")
		}
	}()

	ticker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			_, _ = e.TriggerPMTUD("8.8.8.8")
		}
	}
}

func (e *Engine) TriggerDualStack() (*db.DualStackSample, error) {
	if e.watchdog != nil && e.watchdog.IsHighPressure() {
		return nil, fmt.Errorf("serwer znajduje się pod wysokim obciążeniem pamięci RAM (samoobrona aktywna, load-shedding); test Dual-Stack odrzucony")
	}

	var res DualStackResult
	// Deduplication: if host is IPv4-only and we have a fresh IPv4 ping sample in RingBuffer, reuse it instead of duplicating probes
	if !DetectHostIPv6Support() && e.ringBuffer != nil {
		if agg, ok := e.ringBuffer.GetAggregates("8.8.8.8"); ok && time.Since(agg.LastUpdated) < 5*time.Minute && agg.PacketLoss < 50 {
			var latestHTTPMs float64
			var latestHTTPOK bool
			if httpSamples, err := e.store.GetLatestHTTPSamples(3); err == nil && len(httpSamples) > 0 {
				latestHTTPMs = httpSamples[0].DurationMs
				latestHTTPOK = httpSamples[0].Success
			} else {
				h := RunHTTPCheckNetwork("https://www.google.com", "tcp4", 5*time.Second)
				latestHTTPMs = h.DurationMs
				latestHTTPOK = h.Success
			}
			v6DNS := RunDNSCheckByType("google.com", "8.8.8.8", "ip6")
			res = EvaluateDualStack(false, true, agg.AvgRtt, latestHTTPOK, latestHTTPMs, true, false, 0, false, 0, v6DNS.Success)
		} else {
			res = RunDualStackCheck()
		}
	} else {
		res = RunDualStackCheck()
	}

	sample := res.ToSample()
	if err := e.store.SaveDualStackSample(sample); err != nil {
		log.Printf("[ENGINE] Failed to save Dual-Stack sample: %v", err)
	}
	if res.Verdict == "IPV6_HANGING" || res.Verdict == "IPV4_DEGRADED_IPV6_OK" || res.Verdict == "BOTH_DOWN" {
		log.Printf("[DUAL-STACK] ⚠️ [%s] %s", res.Verdict, res.Diagnosis)
		e.recordAnomaly(res.Verdict, "ISP_WAN", "DUAL_STACK", "warning",
			fmt.Sprintf("NetProbe Dual-Stack // %s", res.Verdict), res.Diagnosis)
	} else {
		log.Printf("[DUAL-STACK] [%s] %s", res.Verdict, res.Diagnosis)
	}
	return &sample, nil
}

func (e *Engine) TriggerDNSSecurityAudit() (*db.DNSSecurityAudit, error) {
	if e.watchdog != nil && e.watchdog.IsHighPressure() {
		return nil, fmt.Errorf("serwer znajduje się pod wysokim obciążeniem pamięci RAM (samoobrona aktywna, load-shedding); audyt DNS odrzucony")
	}
	res := RunDNSSecurityAudit()
	sample := res.ToSample()
	if err := e.store.SaveDNSSecurityAudit(sample); err != nil {
		log.Printf("[ENGINE] Failed to save DNS security audit: %v", err)
	}
	if res.HijackDetected {
		log.Printf("[DNS-SEC] ⚠️ [%s] %s", res.Verdict, res.Diagnosis)
		e.recordAnomaly(res.Verdict, "ISP_WAN", "DNS_SECURITY", "critical",
			fmt.Sprintf("NetProbe DNS // %s", res.Verdict), res.Diagnosis)
	} else {
		log.Printf("[DNS-SEC] [%s] %s", res.Verdict, res.Diagnosis)
	}
	return &sample, nil
}

func (e *Engine) runDNSSecurityLoop() {
	go func() {
		select {
		case <-e.ctx.Done():
			return
		case <-time.After(12 * time.Second):
			_, _ = e.TriggerDNSSecurityAudit()
		}
	}()

	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			_, _ = e.TriggerDNSSecurityAudit()
		}
	}
}

func (e *Engine) runDualStackLoop() {
	go func() {
		select {
		case <-e.ctx.Done():
			return
		case <-time.After(15 * time.Second):
			_, _ = e.TriggerDualStack()
		}
	}()

	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			_, _ = e.TriggerDualStack()
		}
	}
}

func (e *Engine) TriggerUDPProbe(target string) (*UDPProbeResult, error) {
	if e.watchdog != nil && e.watchdog.IsHighPressure() {
		return nil, fmt.Errorf("serwer znajduje się pod wysokim obciążeniem pamięci RAM (samoobrona aktywna, load-shedding); test UDP odrzucony")
	}
	if target == "" {
		target = "8.8.8.8"
	}
	res := RunUDPJitterProbe(target, 25, 20*time.Millisecond)
	e.diagMu.Lock()
	e.latestUDP = &res
	e.diagMu.Unlock()
	log.Printf("[UDP-PROBE] %s", res.Summary())
	return &res, nil
}

func (e *Engine) GetLatestUDPProbe() *UDPProbeResult {
	e.diagMu.RLock()
	defer e.diagMu.RUnlock()
	if e.latestUDP == nil {
		return nil
	}
	cp := *e.latestUDP
	return &cp
}

func (e *Engine) TriggerSNMPPoll() (*SNMPStatus, error) {
	host := strings.TrimSpace(e.store.GetSetting("snmp_host", ""))
	if host == "" {
		host = e.cfg.RouterIP
	}
	if host == "" {
		return nil, fmt.Errorf("brak skonfigurowanego adresu snmp_host ani ROUTER_IP")
	}
	comm := e.store.GetSetting("snmp_community", "public")
	ifIdx := 1
	if idxStr := e.store.GetSetting("snmp_if_index", "1"); idxStr != "" {
		if n, err := strconv.Atoi(idxStr); err == nil && n > 0 {
			ifIdx = n
		}
	}
	st := PollSNMPv2c(host, comm, ifIdx, 2*time.Second)
	e.diagMu.Lock()
	e.latestSNMP = &st
	e.diagMu.Unlock()
	return &st, nil
}

func (e *Engine) GetLatestSNMP() *SNMPStatus {
	e.diagMu.RLock()
	defer e.diagMu.RUnlock()
	if e.latestSNMP == nil {
		return nil
	}
	cp := *e.latestSNMP
	return &cp
}

func (e *Engine) runSNMPLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			if e.store.GetSetting("snmp_enabled", "0") != "1" {
				continue
			}
			if e.watchdog != nil && e.watchdog.IsHighPressure() {
				continue
			}
			_, _ = e.TriggerSNMPPoll()
		}
	}
}

func (e *Engine) checkPublicIPChange(newIP string) {
	newIP = strings.TrimSpace(newIP)
	if newIP == "" || e.store == nil {
		return
	}
	prevIP := strings.TrimSpace(e.store.GetSetting("last_public_ip", ""))
	if prevIP != "" && prevIP != newIP {
		desc := fmt.Sprintf("Wykryto zmianę publicznego adresu IP: %s -> %s (możliwy restart sesji PPPoE / przełączenie na łącze zapasowe).", prevIP, newIP)
		if IsBogonOrPrivateIP(newIP) {
			desc += " Uwaga: nowy adres należy do puli prywatnej / CGNAT."
		}
		log.Printf("[GEO] ⚠️ %s", desc)
		e.recordAnomaly("IP_CHANGE", "ISP_WAN", "IP_CHANGE", "warning",
			fmt.Sprintf("NetProbe IP // Zmiana publicznego IP (%s -> %s)", prevIP, newIP), desc)
	}
	_ = e.store.SetSetting("last_public_ip", newIP)
}

func (e *Engine) runGeoLoop() {
	ticker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			if info, err := e.geoSvc.Refresh(); err == nil {
				e.checkPublicIPChange(info.PublicIP)
			}
		}
	}
}

func (e *Engine) runCleanupLoop() {
	// Immediate cleanup at startup (14 days retention)
	_ = e.store.CleanupOldData(14)

	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			retentionDays := 14
			if dStr := e.store.GetSetting("data_retention_days", "14"); dStr != "" {
				if d, err := strconv.Atoi(dStr); err == nil && d > 0 {
					retentionDays = d
				}
			}
			_ = e.store.CleanupOldData(retentionDays)
		}
	}
}

type AuditProgressStatus struct {
	IsRunning  bool      `json:"is_running"`
	Progress   int       `json:"progress"` // 0 - 100
	Step       int       `json:"step"`     // 1 - 5
	TotalSteps int       `json:"total_steps"`
	Message    string    `json:"message"`
	StartedAt  time.Time `json:"started_at"`
	ResultID   int64     `json:"result_id,omitempty"`
	Error      string    `json:"error,omitempty"`
}

func (e *Engine) IsAuditRunning() bool {
	e.auditMu.Lock()
	defer e.auditMu.Unlock()
	return e.auditProgress.IsRunning
}

func (e *Engine) GetAuditProgress() AuditProgressStatus {
	e.auditMu.Lock()
	defer e.auditMu.Unlock()
	return e.auditProgress
}

func (e *Engine) RunFullAuditCycle(reason string) (*db.AuditRun, error) {
	if e.watchdog != nil && e.watchdog.IsHighPressure() {
		return nil, fmt.Errorf("serwer znajduje się pod wysokim obciążeniem pamięci RAM (samoobrona aktywna, load-shedding); pełny audyt wstrzymany")
	}

	e.auditMu.Lock()
	if e.auditProgress.IsRunning {
		e.auditMu.Unlock()
		return nil, fmt.Errorf("pełny audyt jest już w trakcie realizacji")
	}
	if e.speedTest.IsRunning() || e.bufferbloat.IsRunning() {
		e.auditMu.Unlock()
		return nil, fmt.Errorf("inny pomiar przepustowości jest obecnie wykonywany, spróbuj za chwilę")
	}

	e.auditProgress = AuditProgressStatus{
		IsRunning:  true,
		Progress:   2,
		Step:       1,
		TotalSteps: 5,
		Message:    "Inicjalizacja pełnego audytu (metodyka: 3 niezależne serie pomiarowe dla każdego testu)...",
		StartedAt:  time.Now(),
	}
	e.auditMu.Unlock()

	defer func() {
		e.auditMu.Lock()
		e.auditProgress.IsRunning = false
		e.auditMu.Unlock()
	}()

	updateProgress := func(step, progress int, msg string) {
		e.auditMu.Lock()
		e.auditProgress.Step = step
		e.auditProgress.Progress = progress
		e.auditProgress.Message = msg
		e.auditMu.Unlock()
		log.Printf("[AUDYT] Krok %d/5 (%d%%): %s", step, progress, msg)
	}

	audit := &db.AuditRun{
		Timestamp: time.Now(),
		Reason:    reason,
	}

	// =========================================================================
	// KROK 1/5: Pomiar Ping RTT, Jitter, Straty pakietów i MOS (3 serie pomiarowe)
	// =========================================================================
	pingTargets := []string{"8.8.8.8", "9.9.9.9"}
	if e.cfg.RouterIP != "" {
		pingTargets = append([]string{e.cfg.RouterIP}, pingTargets...)
	}

	var pingSeriesList []db.PingSeriesDetail
	var totalAvgPing, totalMinPing, totalMaxPing, totalJitter, totalLoss float64
	var validPingCount int

	for iter := 1; iter <= 3; iter++ {
		progressPct := 3 + (iter-1)*5
		updateProgress(1, progressPct, fmt.Sprintf("Krok 1/5: Badanie opóźnień (Ping), fluktuacji (Jitter) i strat pakietów (Seria %d/3)...", iter))

		var iterAvgPing, iterJitter, iterLoss float64
		var iterValid int

		for _, pt := range pingTargets {
			pRes := RunPing(pt, "audit", 4, 1500*time.Millisecond)
			if pRes.Success {
				totalAvgPing += pRes.RttAvgMs
				if totalMinPing == 0 || pRes.RttMinMs < totalMinPing {
					totalMinPing = pRes.RttMinMs
				}
				if pRes.RttMaxMs > totalMaxPing {
					totalMaxPing = pRes.RttMaxMs
				}
				totalJitter += pRes.JitterMs
				totalLoss += pRes.PacketLoss
				validPingCount++

				iterAvgPing += pRes.RttAvgMs
				iterJitter += pRes.JitterMs
				iterLoss += pRes.PacketLoss
				iterValid++
			}
		}

		if iterValid > 0 {
			pingSeriesList = append(pingSeriesList, db.PingSeriesDetail{
				SeriesNum:  iter,
				AvgRttMs:   iterAvgPing / float64(iterValid),
				JitterMs:   iterJitter / float64(iterValid),
				PacketLoss: iterLoss / float64(iterValid),
			})
		}
		if iter < 3 {
			time.Sleep(300 * time.Millisecond)
		}
	}

	if validPingCount > 0 {
		audit.AvgPingMs = totalAvgPing / float64(validPingCount)
		audit.MinPingMs = totalMinPing
		audit.MaxPingMs = totalMaxPing
		audit.JitterMs = totalJitter / float64(validPingCount)
		audit.PacketLoss = totalLoss / float64(validPingCount)
	} else {
		audit.AvgPingMs = 0
		audit.PacketLoss = 100.0
	}

	mos, quality, _ := db.CalculateMOS(audit.AvgPingMs, audit.JitterMs, audit.PacketLoss)
	audit.MOSScore = mos
	audit.MOSQuality = quality

	// =========================================================================
	// KROK 2/5: Benchmark serwerów DNS (3 serie na każdy resolver)
	// =========================================================================
	dnsResolvers := []string{"system", "8.8.8.8", "9.9.9.9", "208.67.222.222", "94.140.14.14"}
	resolverDurations := make(map[string][]float64)

	for iter := 1; iter <= 3; iter++ {
		progressPct := 18 + (iter-1)*5
		updateProgress(2, progressPct, fmt.Sprintf("Krok 2/5: Benchmark serwerów DNS - System vs Google vs Quad9 vs OpenDNS (Seria %d/3)...", iter))

		for _, r := range dnsResolvers {
			dRes := RunDNSCheck("google.com", r)
			_ = e.store.SaveDNSSample(dRes.ToSample())
			if dRes.Success {
				resolverDurations[r] = append(resolverDurations[r], dRes.DurationMs)
			}
		}
		if iter < 3 {
			time.Sleep(200 * time.Millisecond)
		}
	}

	var dnsDetails []db.DNSRunDetail
	fastestDNS := "system"
	fastestDNSMs := 99999.0

	for _, r := range dnsResolvers {
		durations := resolverDurations[r]
		if len(durations) > 0 {
			var sum float64
			for _, d := range durations {
				sum += d
			}
			avgMs := sum / float64(len(durations))
			dnsDetails = append(dnsDetails, db.DNSRunDetail{
				Resolver: r,
				AvgMs:    avgMs,
			})
			if avgMs < fastestDNSMs {
				fastestDNSMs = avgMs
				fastestDNS = r
			}
		}
	}

	switch fastestDNS {
	case "system":
		audit.FastestDNS = "Dostawca ISP (System DNS)"
	case "8.8.8.8":
		audit.FastestDNS = "Google DNS (8.8.8.8)"
	case "9.9.9.9":
		audit.FastestDNS = "Quad9 (9.9.9.9)"
	case "208.67.222.222":
		audit.FastestDNS = "Cisco OpenDNS (208.67.222.222)"
	case "94.140.14.14":
		audit.FastestDNS = "AdGuard DNS (94.140.14.14)"
	default:
		audit.FastestDNS = fastestDNS
	}
	audit.FastestDNSMs = fastestDNSMs

	// =========================================================================
	// KROK 3/5: Pomiar przepustowości Speedtest i SLA (3 niezależne próby)
	// =========================================================================
	updateProgress(3, 33, "Krok 3/5: Weryfikacja ciszy sieciowej przed Speedtest (Traffic Guard)...")
	tgRes, tgErr := e.CheckTrafficSilence()
	auditTGStatus := "CLEAR"
	var auditTGTraffic float64
	if tgRes != nil {
		auditTGStatus = tgRes.Status
		auditTGTraffic = tgRes.TrafficMbps
	}

	var speedRuns []db.SpeedRunDetail
	var totalDl, totalUl float64
	var validSpeedCount int

	if tgErr != nil && tgRes != nil && !tgRes.Passed {
		log.Printf("[AUDYT] Traffic Guard zablokował pomiary prędkości w audycie (tryb strict): %v", tgErr)
	} else {
		for iter := 1; iter <= 3; iter++ {
			progressPct := 35 + (iter-1)*12
			updateProgress(3, progressPct, fmt.Sprintf("Krok 3/5: Pomiar przepustowości Speedtest (Próba %d/3: Download & Upload)...", iter))

			auditEngine := e.store.GetSetting("speedtest_default_engine", "rotate")
			if auditEngine == "all" || auditEngine == "rotate" || auditEngine == "" {
				auditEngine = e.nextRotatingSpeedtestEngine()
			}
			speedSample, err := e.runSpeedtestWithFallback(auditEngine)
			if err == nil && speedSample != nil {
				speedSample.TrafficGuardStatus = auditTGStatus
				speedSample.BackgroundTrafficMbps = auditTGTraffic
				_ = e.store.SaveSpeedtestSample(*speedSample)
				totalDl += speedSample.DownloadMbps
				totalUl += speedSample.UploadMbps
				validSpeedCount++
				speedRuns = append(speedRuns, db.SpeedRunDetail{
					RunNum:       iter,
					DownloadMbps: speedSample.DownloadMbps,
					UploadMbps:   speedSample.UploadMbps,
				})
				e.evaluateSpeedSLA(speedSample)
			} else {
				log.Printf("[AUDYT] Speedtest próba %d/3 ostrzeżenie: %v", iter, err)
			}
			if iter < 3 {
				time.Sleep(500 * time.Millisecond)
			}
		}
	}

	if validSpeedCount > 0 {
		audit.DownloadMbps = totalDl / float64(validSpeedCount)
		audit.UploadMbps = totalUl / float64(validSpeedCount)

		nomDownStr := e.store.GetSetting("nominal_download_mbps", "300")
		if nomDown, err := strconv.ParseFloat(nomDownStr, 64); err == nil && nomDown > 0 {
			audit.SLARealizationPercent = (audit.DownloadMbps / nomDown) * 100.0
		}
	} else {
		log.Printf("[AUDYT] Wszystkie próby Speedtest zakończyły się niepowodzeniem")
	}

	// =========================================================================
	// KROK 4/5: Badanie zjawiska Bufferbloat pod obciążeniem (3 serie)
	// =========================================================================
	var bbRuns []db.BBRunDetail
	var totalIdleRtt, totalDlDelta, totalUlDelta float64
	var validBBCount int

	for iter := 1; iter <= 3; iter++ {
		progressPct := 71 + (iter-1)*4
		updateProgress(4, progressPct, fmt.Sprintf("Krok 4/5: Test buforowania pod obciążeniem Bufferbloat (Seria %d/3)...", iter))

		bbSample, err := e.bufferbloat.Run("8.8.8.8")
		if err == nil && bbSample != nil {
			_ = e.store.SaveBufferbloatSample(*bbSample)
			totalIdleRtt += bbSample.IdleRtt
			totalDlDelta += bbSample.DownloadDelta
			totalUlDelta += bbSample.UploadDelta
			validBBCount++
			bbRuns = append(bbRuns, db.BBRunDetail{
				RunNum:   iter,
				Grade:    bbSample.Grade,
				IdleRtt:  bbSample.IdleRtt,
				DlDelta:  bbSample.DownloadDelta,
				UlDelta:  bbSample.UploadDelta,
			})
		} else {
			log.Printf("[AUDYT] Bufferbloat próba %d/3 ostrzeżenie: %v", iter, err)
		}
		if iter < 3 {
			time.Sleep(300 * time.Millisecond)
		}
	}

	if validBBCount > 0 {
		audit.BufferbloatIdleRtt = totalIdleRtt / float64(validBBCount)
		audit.BufferbloatDlDelta = totalDlDelta / float64(validBBCount)
		audit.BufferbloatUlDelta = totalUlDelta / float64(validBBCount)

		maxDelta := audit.BufferbloatDlDelta
		if audit.BufferbloatUlDelta > maxDelta {
			maxDelta = audit.BufferbloatUlDelta
		}
		if maxDelta < 5 {
			audit.BufferbloatGrade = "A+"
		} else if maxDelta < 15 {
			audit.BufferbloatGrade = "A"
		} else if maxDelta < 30 {
			audit.BufferbloatGrade = "B"
		} else if maxDelta < 60 {
			audit.BufferbloatGrade = "C"
		} else if maxDelta < 100 {
			audit.BufferbloatGrade = "D"
		} else {
			audit.BufferbloatGrade = "F"
		}
	} else {
		audit.BufferbloatGrade = "B"
	}

	// =========================================================================
	// KROK 5/5: MTR Traceroute hop-by-hop (3 serie) & synteza raportu
	// =========================================================================
	mtrTarget := e.GetNextAutoMTRTarget("")
	audit.MTRTarget = mtrTarget

	var mtrRunsList []db.MTRRunDetail
	var finalHopsCount int
	var maxLossAcrossRuns float64
	var worstHopAcrossRuns int
	var targetLossAcrossRuns float64
	var validMTRCount int

	for iter := 1; iter <= 3; iter++ {
		progressPct := 84 + (iter-1)*4
		updateProgress(5, progressPct, fmt.Sprintf("Krok 5/5: Diagnostyka ścieżki pakietów MTR (Próba %d/3 do %s)...", iter, mtrTarget))

		mtrRun, err := e.mtrSvc.RunMTR(mtrTarget, fmt.Sprintf("Cykl audytowy (Próba %d/3): %s", iter, reason))
		if err == nil && mtrRun != nil {
			_, _ = e.store.SaveMTRRun(*mtrRun)
			finalHopsCount = len(mtrRun.Hops)
			var maxLossThisRun float64
			worstHopThisRun := 0
			var targetLossThisRun float64

			if len(mtrRun.Hops) > 0 {
				lastHop := mtrRun.Hops[len(mtrRun.Hops)-1]
				targetLossThisRun = lastHop.LossPercent
			}

			for _, h := range mtrRun.Hops {
				if h.LossPercent > maxLossThisRun {
					maxLossThisRun = h.LossPercent
					worstHopThisRun = h.HopNum
				}
			}

			if maxLossThisRun > maxLossAcrossRuns {
				maxLossAcrossRuns = maxLossThisRun
				worstHopAcrossRuns = worstHopThisRun
			}
			targetLossAcrossRuns += targetLossThisRun
			validMTRCount++

			mtrRunsList = append(mtrRunsList, db.MTRRunDetail{
				RunNum:     iter,
				Target:     mtrTarget,
				HopsCount:  len(mtrRun.Hops),
				TargetLoss: targetLossThisRun,
				MaxHopLoss: maxLossThisRun,
				WorstHop:   worstHopThisRun,
			})
		} else {
			log.Printf("[AUDYT] MTR próba %d/3 ostrzeżenie: %v", iter, err)
		}
		if iter < 3 {
			time.Sleep(300 * time.Millisecond)
		}
	}

	audit.MTRHopsCount = finalHopsCount
	audit.MTRMaxLoss = maxLossAcrossRuns
	audit.MTRWorstHop = worstHopAcrossRuns
	avgTargetLoss := 0.0
	if validMTRCount > 0 {
		avgTargetLoss = targetLossAcrossRuns / float64(validMTRCount)
	}

	// =========================================================================
	// Określenie statusu ogólnego - ocena techniczna jakości łącza (RFC 6349)
	// Ważne: Strata pakietów na węźle pośrednim (np. rate-limiting ICMP na routerze szkieletowym ISP WAN)
	// przy 0% straty na węźle docelowym NIE JEST awarią łącza abonenckiego.
	// Pojedynczy brak odpowiedzi na pakiet w tracert (np. 1 z 3 prób = 33.3% z powodu rate-limitingu)
	// przy zerowej stracie w teście ping nie może fałszywie degradować w pełni sprawnego łącza.
	// =========================================================================
	isTargetOutage := avgTargetLoss > 30.0 && audit.PacketLoss > 5.0
	isCriticalPingLoss := audit.PacketLoss > 10.0
	isCriticalSLA := audit.SLARealizationPercent > 0 && audit.SLARealizationPercent < 35.0
	isCriticalMOS := audit.MOSScore < 3.0

	isTargetDegraded := avgTargetLoss > 15.0 && audit.PacketLoss > 1.5
	isDegradedPingLoss := audit.PacketLoss > 1.0
	isDegradedSLA := audit.SLARealizationPercent > 0 && audit.SLARealizationPercent < 70.0
	isDegradedBuffer := audit.BufferbloatGrade == "D" || audit.BufferbloatGrade == "F"
	isDegradedMOS := audit.MOSScore < 3.8

	if isCriticalPingLoss || isTargetOutage || isCriticalSLA || isCriticalMOS {
		audit.OverallStatus = "AWARIA / KRYTYCZNA DEGRADACJA"
	} else if isDegradedPingLoss || isTargetDegraded || isDegradedSLA || isDegradedBuffer || isDegradedMOS {
		audit.OverallStatus = "POGORSZONA JAKOŚĆ / DEGRADACJA ŁĄCZA"
	} else {
		audit.OverallStatus = "OPTYMALNE (W normie)"
	}

	audit.Summary = fmt.Sprintf("Download: %.1f Mbps (%.1f%% bazy), Upload: %.1f Mbps. Ping śr: %.1f ms (Jitter: %.1f ms, Strata: %.1f%%). Wynik MOS: %.2f (%s). Buforowanie Bufferbloat: Klasa %s. Najszybszy DNS: %s (%.1f ms). MTR do %s: %d przeskoków (cel docelowy: %.1f%% strat).",
		audit.DownloadMbps, audit.SLARealizationPercent, audit.UploadMbps,
		audit.AvgPingMs, audit.JitterMs, audit.PacketLoss,
		audit.MOSScore, audit.MOSQuality,
		audit.BufferbloatGrade,
		audit.FastestDNS, audit.FastestDNSMs,
		audit.MTRTarget, audit.MTRHopsCount, avgTargetLoss,
	)
	if auditTGStatus == "BUSY" {
		audit.Summary += fmt.Sprintf(" [Traffic Guard: wykryto ruch w tle %.1f Mbps]", auditTGTraffic)
	}

	// Zapisz szczegóły serii pomiarowych w JSON
	detailsObj := db.AuditDetails{
		PingSeries:      pingSeriesList,
		SpeedtestRuns:   speedRuns,
		BufferbloatRuns: bbRuns,
		DNSRuns:         dnsDetails,
		MTRRuns:         mtrRunsList,
	}
	if b, err := json.Marshal(detailsObj); err == nil {
		audit.DetailsJSON = string(b)
	}

	id, err := e.store.SaveAuditRun(audit)
	if err != nil {
		log.Printf("[AUDYT] Błąd zapisu audytu w bazie: %v", err)
	} else {
		audit.ID = id
	}

	e.auditMu.Lock()
	e.auditProgress.Progress = 100
	e.auditProgress.Step = 5
	e.auditProgress.IsRunning = false
	e.auditProgress.ResultID = audit.ID
	e.auditProgress.Message = "Pełny audyt wielopróbkowy (3x każdy test) zakończony pomyślnie!"
	e.auditMu.Unlock()

	runtime.GC()
	debug.FreeOSMemory()
	return audit, nil
}

func (e *Engine) runAuditLoop() {
	// Startup grace delay of 90 seconds
	select {
	case <-e.ctx.Done():
		return
	case <-time.After(90 * time.Second):
	}

	for {
		intervalMin := 15
		if val := e.store.GetSetting("audit_interval_min", "15"); val != "" {
			if m, err := strconv.Atoi(val); err == nil && m >= 1 {
				intervalMin = m
			}
		}

		if intervalMin > 0 {
			log.Printf("[ENGINE] Rozpoczynanie zaplanowanego 15-minutowego audytu okresowego...")
			if _, err := e.RunFullAuditCycle("Zaplanowany cykl okresowy (co " + strconv.Itoa(intervalMin) + " min)"); err != nil {
				log.Printf("[ENGINE] Błąd zaplanowanego audytu: %v", err)
			}
		}

		select {
		case <-e.ctx.Done():
			return
		case <-time.After(time.Duration(intervalMin) * time.Minute):
		}
	}
}

