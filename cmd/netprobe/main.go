package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"

	"netprobe/internal/config"
	"netprobe/internal/db"
	"netprobe/internal/geo"
	"netprobe/internal/monitor"
	"netprobe/internal/web"
)

const Version = "0.7.0"

func main() {
	log.Println("==================================================")
	log.Printf("⚡ NetProbe v%s - Sieciowy Monitor Jakości i Stabilności\n", Version)
	log.Println("==================================================")

	cfg := config.Load()

	store, err := db.NewStore(cfg.DataDir)
	if err != nil {
		log.Fatalf("[FATAL] Failed to initialize database: %v", err)
	}
	defer store.Close()

	geoSvc := geo.NewService()
	engine := monitor.NewEngine(cfg, store, geoSvc)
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
		_ = store.Close()
		os.Exit(0)
	}()

	if err := server.Start(); err != nil {
		log.Fatalf("[FATAL] Server error: %v", err)
	}
}
