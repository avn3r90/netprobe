package main

import (
	"log"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"netprobe/internal/config"
	"netprobe/internal/db"
	"netprobe/internal/geo"
	"netprobe/internal/monitor"
	"netprobe/internal/system"
	"netprobe/internal/web"
)

const Version = config.Version

func main() {
	log.Println("==================================================")
	log.Printf("⚡ NetProbe v%s - Sieciowy Monitor Jakości i Stabilności\n", Version)
	log.Println("==================================================")

	// Set internal runtime memory limit (GOMEMLIMIT) below container limit (~50%)
	// This forces Go GC to stay lean and avoid unnecessary heap growth in 1GB containers.
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(512 * 1024 * 1024)
		log.Println("[RUNTIME] GOMEMLIMIT auto-configured to 512 MiB (50% of 1GB container limit)")
	} else {
		log.Printf("[RUNTIME] GOMEMLIMIT active from environment: %s\n", os.Getenv("GOMEMLIMIT"))
	}
	if gogc := os.Getenv("GOGC"); gogc != "" {
		log.Printf("[RUNTIME] GOGC active from environment: %s\n", gogc)
	}

	cfg := config.Load()

	store, err := db.NewStore(cfg.DataDir)
	if err != nil {
		log.Fatalf("[FATAL] Failed to initialize database: %v", err)
	}
	defer store.Close()

	geoSvc := geo.NewService()
	engine := monitor.NewEngine(cfg, store, geoSvc)

	// Process Self-Defense Watchdog (75% warning / load-shedding, 90% controlled emergency restart)
	watchdog := system.NewWatchdog(0.75, 0.90, 3*time.Second)
	watchdog.RegisterTrimHook(func() {
		store.ShrinkMemory()
	})
	watchdog.RegisterWarningHook(func() {
		store.ShrinkMemory()
	})
	watchdog.RegisterEmergencyHook(func() {
		log.Println("[EMERGENCY] Flushing database WAL before controlled restart...")
		_ = store.Close()
	})
	watchdog.Start()
	defer watchdog.Stop()

	engine.SetWatchdog(watchdog)

	engine.Start()
	defer engine.Stop()

	server := web.NewServer(cfg, store, geoSvc, engine)

	// Graceful shutdown handling
	stopChan := make(chan os.Signal, 1)
	signal.Notify(stopChan, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-stopChan
		log.Println("[INFO] Shutting down NetProbe gracefully...")
		engine.Stop()
		watchdog.Stop()
		_ = store.Close()
		os.Exit(0)
	}()

	if err := server.Start(); err != nil {
		log.Fatalf("[FATAL] Server error: %v", err)
	}
}
