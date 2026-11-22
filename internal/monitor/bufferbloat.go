package monitor

import (
	"context"
	"fmt"
	"log"
	"math"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/showwin/speedtest-go/speedtest"
	"netprobe/internal/db"
)

type BufferbloatRunner struct {
	mu        sync.Mutex
	isRunning atomic.Bool
	client    *speedtest.Speedtest
}

func NewBufferbloatRunner() *BufferbloatRunner {
	return &BufferbloatRunner{
		client: speedtest.New(),
	}
}

func (r *BufferbloatRunner) IsRunning() bool {
	return r.isRunning.Load()
}

func (r *BufferbloatRunner) Run(pingTarget string) (*db.BufferbloatSample, error) {
	if !r.isRunning.CompareAndSwap(false, true) {
		return nil, fmt.Errorf("badanie Bufferbloat lub Speedtest jest już w toku")
	}
	defer r.isRunning.Store(false)

	r.mu.Lock()
	defer r.mu.Unlock()

	defer func() {
		cleanSpeedtestTemp()
		runtime.GC()
		debug.FreeOSMemory()
	}()

	if pingTarget == "" {
		pingTarget = "8.8.8.8"
	}

	log.Printf("[BUFFERBLOAT] Rozpoczynanie zaawansowanego testu opóźnień pod obciążeniem (cel pingu: %s)...", pingTarget)

	// Krok 1: Badanie pingu spoczynkowego (Idle Latency)
	idleResult := RunPing(pingTarget, "idle", 5, 2*time.Second)
	idleRtt := idleResult.RttAvgMs
	if !idleResult.Success || idleRtt <= 0 {
		idleRtt = 12.0
	}
	log.Printf("[BUFFERBLOAT] Ping spoczynkowy (Idle): %.1f ms", idleRtt)

	// Krok 2: Wyszukanie najbliższego serwera transmisyjnego
	serverList, err := r.client.FetchServers()
	if err != nil {
		return nil, fmt.Errorf("błąd pobierania listy serwerów testowych: %w", err)
	}

	targets, err := serverList.FindServer([]int{})
	if err != nil || len(targets) == 0 {
		return nil, fmt.Errorf("brak serwerów testowych w pobliżu: %v", err)
	}
	selected := targets[0]
	log.Printf("[BUFFERBLOAT] Wybrany serwer przepustowości: %s (%s, %.1f km)", selected.Name, selected.Sponsor, selected.Distance)

	// Krok 3: Badanie pobierania (Download) z jednoczesnym próbkowaniem opóźnienia
	log.Println("[BUFFERBLOAT] Faza Download pod pełnym obciążeniem...")
	dlPings := make([]float64, 0, 30)
	var dlMu sync.Mutex
	dlCtx, dlCancel := context.WithCancel(context.Background())

	go func() {
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-dlCtx.Done():
				return
			case <-ticker.C:
				p := RunPing(pingTarget, "dl_probe", 1, 500*time.Millisecond)
				if p.Success && p.RttAvgMs > 0 {
					dlMu.Lock()
					dlPings = append(dlPings, p.RttAvgMs)
					dlMu.Unlock()
				}
			}
		}
	}()

	dlErr := selected.DownloadTest()
	dlCancel()

	if dlErr != nil {
		log.Printf("[BUFFERBLOAT] Ostrzeżenie przy teście downloadu: %v", dlErr)
	}

	dlMu.Lock()
	downloadRtt := idleRtt
	if len(dlPings) > 0 {
		sum := 0.0
		for _, v := range dlPings {
			sum += v
		}
		downloadRtt = sum / float64(len(dlPings))
	}
	dlMu.Unlock()
	downloadDelta := math.Max(0, downloadRtt-idleRtt)
	log.Printf("[BUFFERBLOAT] Ping podczas pobierania: %.1f ms (+%.1f ms)", downloadRtt, downloadDelta)

	// Krok 4: Badanie wysyłania (Upload) z jednoczesnym próbkowaniem opóźnienia
	log.Println("[BUFFERBLOAT] Faza Upload pod pełnym obciążeniem...")
	ulPings := make([]float64, 0, 30)
	var ulMu sync.Mutex
	ulCtx, ulCancel := context.WithCancel(context.Background())

	go func() {
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ulCtx.Done():
				return
			case <-ticker.C:
				p := RunPing(pingTarget, "ul_probe", 1, 500*time.Millisecond)
				if p.Success && p.RttAvgMs > 0 {
					ulMu.Lock()
					ulPings = append(ulPings, p.RttAvgMs)
					ulMu.Unlock()
				}
			}
		}
	}()

	ulErr := selected.UploadTest()
	ulCancel()

	if ulErr != nil {
		log.Printf("[BUFFERBLOAT] Ostrzeżenie przy teście uploadu: %v", ulErr)
	}

	ulMu.Lock()
	uploadRtt := idleRtt
	if len(ulPings) > 0 {
		sum := 0.0
		for _, v := range ulPings {
			sum += v
		}
		uploadRtt = sum / float64(len(ulPings))
	}
	ulMu.Unlock()
	uploadDelta := math.Max(0, uploadRtt-idleRtt)
	log.Printf("[BUFFERBLOAT] Ping podczas wysyłania: %.1f ms (+%.1f ms)", uploadRtt, uploadDelta)

	// Krok 5: Wyliczenie oceny (Grade)
	maxDelta := math.Max(downloadDelta, uploadDelta)
	var grade string
	var rec string

	switch {
	case maxDelta <= 5.0:
		grade = "A+"
		rec = "Perfekcyjne zarządzanie buforem. Brak wzrostu opóźnień pod obciążeniem – idealne dla graczy i streamingu."
	case maxDelta <= 15.0:
		grade = "A"
		rec = "Bardzo dobry wynik. Znikomy wzrost pingu (+15ms), niewyczuwalny w trakcie codziennej pracy."
	case maxDelta <= 30.0:
		grade = "B"
		rec = "Dobry wynik. Drobne wahania pingu przy wysyceniu łącza, akceptowalne dla większości zastosowań."
	case maxDelta <= 60.0:
		grade = "C"
		rec = fmt.Sprintf("Umiarkowany Bufferbloat (+%.0f ms). Gry sieciowe mogą przycinać, gdy ktoś w domu pobiera pliki.", maxDelta)
	case maxDelta <= 120.0:
		grade = "D"
		rec = fmt.Sprintf("Wysoki Bufferbloat (+%.0f ms). Zalecane włączenie SQM (CAKE / FQ-CoDel) w oprogramowaniu routera.", maxDelta)
	default:
		grade = "F"
		rec = fmt.Sprintf("Krytyczny Bufferbloat (+%.0f ms). Router dławi pakiety w buforze – telekonferencje i gry rwą przy wysyceniu łącza.", maxDelta)
	}

	sample := &db.BufferbloatSample{
		Timestamp:      time.Now(),
		Grade:          grade,
		IdleRtt:        idleRtt,
		DownloadRtt:    downloadRtt,
		DownloadDelta:  downloadDelta,
		UploadRtt:      uploadRtt,
		UploadDelta:    uploadDelta,
		DownloadMbps:   selected.DLSpeed.Mbps(),
		UploadMbps:     selected.ULSpeed.Mbps(),
		Recommendation: rec,
	}

	log.Printf("[BUFFERBLOAT] Wynik: Ocena %s (Pobieranie +%.1f ms, Wysyłanie +%.1f ms)",
		grade, downloadDelta, uploadDelta)

	return sample, nil
}
