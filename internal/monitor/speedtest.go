package monitor

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/showwin/speedtest-go/speedtest"
	"netprobe/internal/db"
)

type SpeedtestRunner struct {
	mu        sync.Mutex
	isRunning atomic.Bool
	client    *speedtest.Speedtest
}

func NewSpeedtestRunner() *SpeedtestRunner {
	return &SpeedtestRunner{
		client: speedtest.New(),
	}
}

func (r *SpeedtestRunner) IsRunning() bool {
	return r.isRunning.Load()
}

func (r *SpeedtestRunner) Run(customServerID string) (*db.SpeedtestSample, error) {
	if !r.isRunning.CompareAndSwap(false, true) {
		return nil, fmt.Errorf("a speedtest is already in progress")
	}
	defer r.isRunning.Store(false)

	r.mu.Lock()
	defer r.mu.Unlock()

	log.Println("[SPEEDTEST] Starting network throughput test...")

	serverList, err := r.client.FetchServers()
	if err != nil {
		return nil, fmt.Errorf("failed to fetch speedtest servers: %w", err)
	}

	targets, err := serverList.FindServer([]int{})
	if err != nil || len(targets) == 0 {
		return nil, fmt.Errorf("no speedtest servers found: %v", err)
	}

	// Pick the closest server (index 0) or user-specified ID
	selected := targets[0]
	if customServerID != "" {
		for _, s := range targets {
			if s.ID == customServerID {
				selected = s
				break
			}
		}
	}

	log.Printf("[SPEEDTEST] Selected server: %s (%s, %s), Distance: %.1f km",
		selected.Name, selected.Sponsor, selected.Country, selected.Distance)

	// 1. Ping test
	if err := selected.PingTest(nil); err != nil {
		log.Printf("[SPEEDTEST] Ping test warning: %v", err)
	}

	// 2. Download test
	log.Println("[SPEEDTEST] Running download test...")
	if err := selected.DownloadTest(); err != nil {
		return nil, fmt.Errorf("download test failed: %w", err)
	}

	// 3. Upload test
	log.Println("[SPEEDTEST] Running upload test...")
	if err := selected.UploadTest(); err != nil {
		return nil, fmt.Errorf("upload test failed: %w", err)
	}

	latencyMs := float64(selected.Latency.Microseconds()) / 1000.0
	sample := &db.SpeedtestSample{
		Timestamp:      time.Now(),
		ServerID:       selected.ID,
		ServerName:     selected.Name,
		ServerSponsor:  selected.Sponsor,
		ServerDistance: selected.Distance,
		LatencyMs:      latencyMs,
		DownloadMbps:   selected.DLSpeed.Mbps(),
		UploadMbps:     selected.ULSpeed.Mbps(),
	}

	log.Printf("[SPEEDTEST] Result: Ping=%.1fms, Download=%.2f Mbps, Upload=%.2f Mbps",
		sample.LatencyMs, sample.DownloadMbps, sample.UploadMbps)

	// Clean up any temporary files or cache and trigger GC
	cleanSpeedtestTemp()
	runtime.GC()

	return sample, nil
}

func cleanSpeedtestTemp() {
	tempDir := os.TempDir()
	matches, err := filepath.Glob(filepath.Join(tempDir, "*speedtest*"))
	if err == nil {
		for _, m := range matches {
			_ = os.RemoveAll(m)
		}
	}
}
