package system

import (
	"context"
	"log"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// WatchdogStatus holds the telemetry snapshot of system/container memory.
type WatchdogStatus struct {
	UsageBytes        uint64    `json:"usage_bytes"`
	UsageMB           float64   `json:"usage_mb"`
	LimitBytes        uint64    `json:"limit_bytes"`
	LimitMB           float64   `json:"limit_mb"`
	UsagePercent      float64   `json:"usage_percent"`
	WarningThreshold  float64   `json:"warning_threshold_percent"`
	CriticalThreshold float64   `json:"critical_threshold_percent"`
	IsHighPressure    bool      `json:"is_high_pressure"`
	CgroupVersion     string    `json:"cgroup_version"`
	LastChecked       time.Time `json:"last_checked"`
	HeapAllocMB       float64   `json:"heap_alloc_mb"`
	HeapInuseMB       float64   `json:"heap_inuse_mb"`
	HeapIdleMB        float64   `json:"heap_idle_mb"`
	HeapReleasedMB    float64   `json:"heap_released_mb"`
	StackInuseMB      float64   `json:"stack_inuse_mb"`
	NumGoroutine      int       `json:"num_goroutine"`
}

// Watchdog monitors RAM consumption via cgroups or runtime memory stats
// and implements self-defense load-shedding and clean emergency restarts.
type Watchdog struct {
	mu                sync.RWMutex
	warningThreshold  float64 // e.g. 0.70 (70%)
	criticalThreshold float64 // e.g. 0.90 (90%)
	checkInterval     time.Duration
	isHighPressure    atomic.Bool

	currentUsage uint64
	limitBytes   uint64
	usagePercent float64
	cgroupVer      string
	lastChecked    time.Time
	lastWarningLog time.Time
	lastTrimAt     time.Time

	softTrimThreshold float64 // e.g. 0.45 (45%)
	trimHooks         []func()
	warningHooks      []func()
	emergencyHooks    []func()

	ctx    context.Context
	cancel context.CancelFunc
}

// NewWatchdog initializes the process self-defense supervisor.
func NewWatchdog(warningThresh, criticalThresh float64, interval time.Duration) *Watchdog {
	if warningThresh <= 0 {
		warningThresh = 0.70
	}
	if criticalThresh <= 0 {
		criticalThresh = 0.90
	}
	if interval <= 0 {
		interval = 3 * time.Second
	}

	ctx, cancel := context.WithCancel(context.Background())
	return &Watchdog{
		softTrimThreshold: 0.45,
		warningThreshold:  warningThresh,
		criticalThreshold: criticalThresh,
		checkInterval:     interval,
		ctx:               ctx,
		cancel:            cancel,
	}
}

// RegisterTrimHook registers a callback invoked during idle/soft memory reclamation.
func (w *Watchdog) RegisterTrimHook(fn func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.trimHooks = append(w.trimHooks, fn)
}

func (w *Watchdog) RegisterWarningHook(fn func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.warningHooks = append(w.warningHooks, fn)
}

func (w *Watchdog) RegisterEmergencyHook(fn func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.emergencyHooks = append(w.emergencyHooks, fn)
}

func (w *Watchdog) IsHighPressure() bool {
	return w.isHighPressure.Load()
}

func (w *Watchdog) GetStatus() WatchdogStatus {
	w.mu.RLock()
	usage := w.currentUsage
	limit := w.limitBytes
	pct := w.usagePercent
	cgVer := w.cgroupVer
	lastChk := w.lastChecked
	warnThresh := w.warningThreshold * 100.0
	critThresh := w.criticalThreshold * 100.0
	w.mu.RUnlock()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	const mb = 1024.0 * 1024.0

	return WatchdogStatus{
		UsageBytes:        usage,
		UsageMB:           float64(usage) / mb,
		LimitBytes:        limit,
		LimitMB:           float64(limit) / mb,
		UsagePercent:      pct,
		WarningThreshold:  warnThresh,
		CriticalThreshold: critThresh,
		IsHighPressure:    w.isHighPressure.Load(),
		CgroupVersion:     cgVer,
		LastChecked:       lastChk,
		HeapAllocMB:       float64(ms.HeapAlloc) / mb,
		HeapInuseMB:       float64(ms.HeapInuse) / mb,
		HeapIdleMB:        float64(ms.HeapIdle) / mb,
		HeapReleasedMB:    float64(ms.HeapReleased) / mb,
		StackInuseMB:      float64(ms.StackInuse) / mb,
		NumGoroutine:      runtime.NumGoroutine(),
	}
}

func (w *Watchdog) Start() {
	log.Printf("[WATCHDOG] Inicjalizacja wątku nadzorczego pamięci RAM (progi: Ostrzeżenie=%.0f%%, Krytyczny=%.0f%%)...",
		w.warningThreshold*100.0, w.criticalThreshold*100.0)

	// Immediate initial check
	w.checkCycle()

	go func() {
		ticker := time.NewTicker(w.checkInterval)
		defer ticker.Stop()

		for {
			select {
			case <-w.ctx.Done():
				return
			case <-ticker.C:
				w.checkCycle()
			}
		}
	}()
}

func (w *Watchdog) Stop() {
	w.cancel()
}

func (w *Watchdog) checkCycle() {
	usage, limit, cgroupVer := ReadMemoryMetrics()
	if limit == 0 {
		limit = 1024 * 1024 * 1024 // Fallback default 1GB
	}

	percent := float64(usage) / float64(limit)

	w.mu.Lock()
	w.currentUsage = usage
	w.limitBytes = limit
	w.usagePercent = percent * 100.0
	w.cgroupVer = cgroupVer
	w.lastChecked = time.Now()
	w.mu.Unlock()

	// 1. Critical Level (>= 90%): Controlled emergency restart
	if percent >= w.criticalThreshold {
		log.Printf("[WATCHDOG] 🚨 KRYTYCZNE ZUŻYCIE PAMIĘCI RAM: %.1f MB / %.1f MB (%.1f%% >= %.0f%%)!",
			float64(usage)/(1024*1024), float64(limit)/(1024*1024), percent*100.0, w.criticalThreshold*100.0)
		log.Println("[WATCHDOG] Wykonywanie zrzutu buforów i czystego restartu (exit 42), aby zapobiec twardemu OOM Killerowi...")

		w.mu.RLock()
		hooks := append([]func(){}, w.emergencyHooks...)
		w.mu.RUnlock()

		for _, hook := range hooks {
			func() {
				defer func() {
					if r := recover(); r != nil {
						log.Printf("[WATCHDOG] Błąd w emergency hook: %v", r)
					}
				}()
				hook()
			}()
		}

		// Exit with non-zero code so Docker restarts container cleanly
		os.Exit(42)
	}

	// 2. Warning Level (>= 70%): Shed load, truncate buffers, invoke GC & FreeOSMemory
	if percent >= w.warningThreshold {
		wasHighPressure := w.isHighPressure.Swap(true)
		now := time.Now()
		if !wasHighPressure || now.Sub(w.lastWarningLog) >= 60*time.Second {
			w.lastWarningLog = now
			log.Printf("[WATCHDOG] ⚠️ PODWYŻSZONE ZUŻYCIE PAMIĘCI RAM: %.1f MB / %.1f MB (%.1f%%). Aktywacja samoobrony (load-shedding)...",
				float64(usage)/(1024*1024), float64(limit)/(1024*1024), percent*100.0)
		}

		w.mu.RLock()
		hooks := append([]func(){}, w.warningHooks...)
		w.mu.RUnlock()

		for _, hook := range hooks {
			func() {
				defer func() {
					if r := recover(); r != nil {
						log.Printf("[WATCHDOG] Błąd w warning hook: %v", r)
					}
				}()
				hook()
			}()
		}

		// Aggressive GC and memory release to OS
		runtime.GC()
		debug.FreeOSMemory()
		return
	}

	// 3. Recovery (below warning threshold - 3% hysteresis)
	if w.isHighPressure.Load() && percent < (w.warningThreshold-0.03) {
		w.isHighPressure.Store(false)
		log.Printf("[WATCHDOG] 🟢 Pamięć RAM powróciła do poziomu bezpiecznego: %.1f MB / %.1f MB (%.1f%%). Pełny monitoring aktywny.",
			float64(usage)/(1024*1024), float64(limit)/(1024*1024), percent*100.0)
	}

	// 4. Preventive Soft Trim & Idle Memory Reclaimer (every >= 2 min when >= 45% RAM or > 32 MB unreleased Go heap)
	w.maybeTrimIdleMemory(percent)
}

func (w *Watchdog) maybeTrimIdleMemory(percent float64) {
	now := time.Now()
	w.mu.RLock()
	sinceTrim := now.Sub(w.lastTrimAt)
	softThresh := w.softTrimThreshold
	hooks := append([]func(){}, w.trimHooks...)
	w.mu.RUnlock()

	if sinceTrim < 2*time.Minute {
		return
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	unreleasedIdle := uint64(0)
	if ms.HeapIdle > ms.HeapReleased {
		unreleasedIdle = ms.HeapIdle - ms.HeapReleased
	}

	if percent < softThresh && unreleasedIdle < 32*1024*1024 {
		return
	}

	w.mu.Lock()
	w.lastTrimAt = now
	w.mu.Unlock()

	for _, hook := range hooks {
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[WATCHDOG] Błąd w trim hook: %v", r)
				}
			}()
			hook()
		}()
	}

	runtime.GC()
	debug.FreeOSMemory()
}

// ReadMemoryMetrics detects current RAM usage and limit from cgroup v2, cgroup v1, or Go runtime.
// It subtracts kernel inactive_file page cache (following Docker stats methodology),
// ensuring reclaimable filesystem cache from SQLite operations does not trigger false load-shedding.
func ReadMemoryMetrics() (usage uint64, limit uint64, source string) {
	rss := readProcessRSS()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	// 1. Try cgroup v2 (standard in modern Docker / Podman / Kubernetes)
	if curBytes, ok := readUint64FromFile("/sys/fs/cgroup/memory.current"); ok {
		// Subtract kernel inactive_file page cache (identical to Docker CLI stats logic)
		if stats := readCgroupStat("/sys/fs/cgroup/memory.stat"); stats != nil {
			if inactiveFile, okStat := stats["inactive_file"]; okStat && inactiveFile < curBytes {
				curBytes -= inactiveFile
			}
		}
		// Floor at actual physical process RSS (never m.Sys, which includes HeapReleased virtual reservations)
		if rss > 0 && curBytes < rss {
			curBytes = rss
		}

		maxBytes, okMax := readCgroupV2Max("/sys/fs/cgroup/memory.max")
		if okMax && maxBytes > 0 {
			return curBytes, maxBytes, "cgroup-v2"
		}
		// If max is unset/unlimited, check GOMEMLIMIT or fallback
		return curBytes, getFallbackLimit(), "cgroup-v2-nolimit"
	}

	// 2. Try cgroup v1
	if curBytes, ok := readUint64FromFile("/sys/fs/cgroup/memory/memory.usage_in_bytes"); ok {
		// Subtract total_inactive_file / inactive_file page cache
		if stats := readCgroupStat("/sys/fs/cgroup/memory/memory.stat"); stats != nil {
			if totalInactive, okStat := stats["total_inactive_file"]; okStat && totalInactive < curBytes {
				curBytes -= totalInactive
			} else if inactive, okStat := stats["inactive_file"]; okStat && inactive < curBytes {
				curBytes -= inactive
			}
		}
		if rss > 0 && curBytes < rss {
			curBytes = rss
		}

		if limitBytes, okLimit := readUint64FromFile("/sys/fs/cgroup/memory/memory.limit_in_bytes"); okLimit {
			// Values close to 2^63 or max uint64 mean unlimited
			if limitBytes < (uint64(1) << 60) {
				return curBytes, limitBytes, "cgroup-v1"
			}
		}
		return curBytes, getFallbackLimit(), "cgroup-v1-nolimit"
	}

	// 3. Fallback to physical RSS or active Go runtime memory (excluding HeapReleased)
	if rss > 0 {
		usage = rss
	} else if m.Sys > m.HeapReleased {
		usage = m.Sys - m.HeapReleased
	} else {
		usage = m.HeapInuse + m.StackInuse
	}

	return usage, getFallbackLimit(), "process-runtime"
}

func readCgroupStat(path string) map[string]uint64 {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	res := make(map[string]uint64)
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			if val, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				res[fields[0]] = val
			}
		}
	}
	return res
}

func readUint64FromFile(path string) (uint64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	valStr := strings.TrimSpace(string(data))
	val, err := strconv.ParseUint(valStr, 10, 64)
	if err != nil {
		return 0, false
	}
	return val, true
}

func readCgroupV2Max(path string) (uint64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	valStr := strings.TrimSpace(string(data))
	if valStr == "max" || valStr == "" {
		return 0, false
	}
	val, err := strconv.ParseUint(valStr, 10, 64)
	if err != nil {
		return 0, false
	}
	return val, true
}

func readProcessRSS() uint64 {
	// On Linux, inspect /proc/self/statm (2nd field is resident pages)
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) >= 2 {
		if pages, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
			pageSize := uint64(os.Getpagesize())
			if pageSize == 0 {
				pageSize = 4096
			}
			return pages * pageSize
		}
	}
	return 0
}

func getFallbackLimit() uint64 {
	// 1. Check GOMEMLIMIT environment variable (e.g. "800MiB", "800MB", or raw bytes)
	if env := os.Getenv("GOMEMLIMIT"); env != "" {
		if bytes, err := parseBytesString(env); err == nil && bytes > 0 {
			// Container limit is usually ~1.25x of GOMEMLIMIT (e.g. 800MB / 0.8 = 1000MB)
			return uint64(float64(bytes) / 0.80)
		}
	}

	// 2. Default standard container limit: 1024 MiB
	return 1024 * 1024 * 1024
}

func parseBytesString(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	lower := strings.ToLower(s)

	multiplier := uint64(1)
	cleanStr := s

	switch {
	case strings.HasSuffix(lower, "gib") || strings.HasSuffix(lower, "gb"):
		multiplier = 1024 * 1024 * 1024
		cleanStr = strings.TrimSuffix(strings.TrimSuffix(s, "GiB"), "GB")
	case strings.HasSuffix(lower, "mib") || strings.HasSuffix(lower, "mb"):
		multiplier = 1024 * 1024
		cleanStr = strings.TrimSuffix(strings.TrimSuffix(s, "MiB"), "MB")
	case strings.HasSuffix(lower, "kib") || strings.HasSuffix(lower, "kb"):
		multiplier = 1024
		cleanStr = strings.TrimSuffix(strings.TrimSuffix(s, "KiB"), "KB")
	case strings.HasSuffix(lower, "b"):
		cleanStr = strings.TrimSuffix(s, "B")
	}

	val, err := strconv.ParseUint(strings.TrimSpace(cleanStr), 10, 64)
	if err != nil {
		return 0, err
	}
	return val * multiplier, nil
}
