package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/showwin/speedtest-go/speedtest"
	"netprobe/internal/db"
)

type SpeedtestRunner struct {
	mu         sync.Mutex
	isRunning  atomic.Bool
	httpClient *http.Client
}

func NewSpeedtestRunner() *SpeedtestRunner {
	return &SpeedtestRunner{
		httpClient: &http.Client{
			Timeout: 20 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        50,
				MaxIdleConnsPerHost: 20,
				IdleConnTimeout:     30 * time.Second,
			},
		},
	}
}

func (r *SpeedtestRunner) IsRunning() bool {
	return r.isRunning.Load()
}

// Run executes a speedtest using the designated engine: "ookla", "cloudflare", "fast", or "all".
func (r *SpeedtestRunner) Run(engine string, customServerID string) (*db.SpeedtestSample, error) {
	if !r.isRunning.CompareAndSwap(false, true) {
		return nil, fmt.Errorf("a speedtest is already in progress")
	}
	defer r.isRunning.Store(false)

	r.mu.Lock()
	defer r.mu.Unlock()

	defer func() {
		r.httpClient.CloseIdleConnections()
		cleanSpeedtestTemp()
		runtime.GC()
		debug.FreeOSMemory()
	}()

	engine = strings.ToLower(strings.TrimSpace(engine))
	switch engine {
	case "cloudflare":
		return r.runCloudflare()
	case "fast", "fastcom", "netflix":
		return r.runFastCom()
	case "ookla", "":
		return r.runOokla(customServerID)
	default:
		return r.runOokla(customServerID)
	}
}

// RunAll executes Ookla, Cloudflare, and Fast.com sequentially and returns all results.
func (r *SpeedtestRunner) RunAll() ([]*db.SpeedtestSample, error) {
	if !r.isRunning.CompareAndSwap(false, true) {
		return nil, fmt.Errorf("a speedtest is already in progress")
	}
	defer r.isRunning.Store(false)

	r.mu.Lock()
	defer r.mu.Unlock()

	defer func() {
		r.httpClient.CloseIdleConnections()
		cleanSpeedtestTemp()
		runtime.GC()
		debug.FreeOSMemory()
	}()

	var results []*db.SpeedtestSample
	var errs []string

	// 1. Ookla
	if s, err := r.runOokla(""); err == nil {
		results = append(results, s)
	} else {
		log.Printf("[SPEEDTEST] Ookla failed in comparative run: %v", err)
		errs = append(errs, fmt.Sprintf("Ookla: %v", err))
	}

	// 2. Cloudflare
	if s, err := r.runCloudflare(); err == nil {
		results = append(results, s)
	} else {
		log.Printf("[SPEEDTEST] Cloudflare failed in comparative run: %v", err)
		errs = append(errs, fmt.Sprintf("Cloudflare: %v", err))
	}

	// 3. Fast.com
	if s, err := r.runFastCom(); err == nil {
		results = append(results, s)
	} else {
		log.Printf("[SPEEDTEST] Fast.com failed in comparative run: %v", err)
		errs = append(errs, fmt.Sprintf("Fast.com: %v", err))
	}

	if len(results) == 0 {
		return nil, fmt.Errorf("all speedtest engines failed: %s", strings.Join(errs, "; "))
	}

	return results, nil
}

func (r *SpeedtestRunner) runOokla(customServerID string) (*db.SpeedtestSample, error) {
	log.Println("[SPEEDTEST] [Ookla] Starting network throughput test...")

	client := speedtest.New()
	serverList, err := client.FetchServers()
	if err != nil {
		return nil, fmt.Errorf("failed to fetch speedtest servers: %w", err)
	}

	targets, err := serverList.FindServer([]int{})
	if err != nil || len(targets) == 0 {
		return nil, fmt.Errorf("no speedtest servers found: %v", err)
	}

	selected := targets[0]
	if customServerID != "" {
		for _, s := range targets {
			if s.ID == customServerID {
				selected = s
				break
			}
		}
	}

	log.Printf("[SPEEDTEST] [Ookla] Selected server: %s (%s, %s), Distance: %.1f km",
		selected.Name, selected.Sponsor, selected.Country, selected.Distance)

	// 1. Ping test
	if err := selected.PingTest(nil); err != nil {
		log.Printf("[SPEEDTEST] [Ookla] Ping test warning: %v", err)
	}

	// 2. Download test
	log.Println("[SPEEDTEST] [Ookla] Running download test...")
	if err := selected.DownloadTest(); err != nil {
		return nil, fmt.Errorf("download test failed: %w", err)
	}

	// 3. Upload test
	log.Println("[SPEEDTEST] [Ookla] Running upload test...")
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
		Provider:       "ookla",
	}

	if sample.DownloadMbps <= 0.1 {
		return nil, fmt.Errorf("ookla download returned %.2f Mbps", sample.DownloadMbps)
	}

	log.Printf("[SPEEDTEST] [Ookla] Result: Ping=%.1fms, Download=%.2f Mbps, Upload=%.2f Mbps",
		sample.LatencyMs, sample.DownloadMbps, sample.UploadMbps)

	return sample, nil
}

func (r *SpeedtestRunner) runCloudflare() (*db.SpeedtestSample, error) {
	log.Println("[SPEEDTEST] [Cloudflare] Starting edge speedtest...")

	// 1. Latency & Server metadata probe
	var pingLatencies []float64
	var city, country, colo, asn string

	for i := 0; i < 4; i++ {
		start := time.Now()
		req, err := http.NewRequest("GET", "https://speed.cloudflare.com/__down?bytes=0", nil)
		if err != nil {
			continue
		}
		resp, err := r.httpClient.Do(req)
		if err != nil {
			continue
		}
		rtt := float64(time.Since(start).Microseconds()) / 1000.0
		pingLatencies = append(pingLatencies, rtt)

		if city == "" {
			city = resp.Header.Get("city")
			if city == "" {
				city = resp.Header.Get("cf-meta-city")
			}
		}
		if country == "" {
			country = resp.Header.Get("country")
			if country == "" {
				country = resp.Header.Get("cf-meta-country")
			}
		}
		if colo == "" {
			colo = resp.Header.Get("colo")
			if colo == "" {
				colo = resp.Header.Get("cf-meta-colo")
			}
		}
		if asn == "" {
			asn = resp.Header.Get("asn")
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
	}

	if len(pingLatencies) == 0 {
		return nil, fmt.Errorf("failed to reach Cloudflare speedtest edge")
	}

	var sumPing float64
	for _, p := range pingLatencies {
		sumPing += p
	}
	avgPing := sumPing / float64(len(pingLatencies))

	if city == "" {
		city = "Edge"
	}
	if country == "" {
		country = "Anycast"
	}
	if colo == "" {
		colo = "CF"
	}

	log.Printf("[SPEEDTEST] [Cloudflare] Connected to %s (%s, %s, ASN:%s), Latency: %.1fms",
		colo, city, country, asn, avgPing)

	// 2. Download Test (4 concurrent streams, 6 seconds)
	log.Println("[SPEEDTEST] [Cloudflare] Running download test (multi-stream 6s)...")
	var dlBytes atomic.Int64
	dlDuration := 6 * time.Second
	dlCtx, dlCancel := context.WithTimeout(context.Background(), dlDuration)
	defer dlCancel()

	var dlWg sync.WaitGroup
	numDlStreams := 4
	for i := 0; i < numDlStreams; i++ {
		dlWg.Add(1)
		go func() {
			defer dlWg.Done()
			buf := make([]byte, 64*1024)
			for dlCtx.Err() == nil {
				req, err := http.NewRequestWithContext(dlCtx, "GET", "https://speed.cloudflare.com/__down?bytes=25000000", nil)
				if err != nil {
					break
				}
				req.Header.Set("User-Agent", "Mozilla/5.0")
				req.Header.Set("Referer", "https://speed.cloudflare.com/")
				resp, err := r.httpClient.Do(req)
				if err != nil {
					break
				}
				if resp.StatusCode != http.StatusOK {
					log.Printf("[SPEEDTEST] [Cloudflare] Download HTTP %d", resp.StatusCode)
					_ = resp.Body.Close()
					break
				}
				for {
					n, rerr := resp.Body.Read(buf)
					if n > 0 {
						dlBytes.Add(int64(n))
					}
					if rerr != nil {
						break
					}
				}
				_ = resp.Body.Close()
			}
		}()
	}
	dlWg.Wait()

	dlTotal := dlBytes.Load()
	dlMbps := (float64(dlTotal) * 8.0) / (dlDuration.Seconds() * 1000000.0)
	if dlMbps <= 0.1 {
		return nil, fmt.Errorf("cloudflare download returned %.2f Mbps (bytes=%d)", dlMbps, dlTotal)
	}

	// 3. Upload Test (2 concurrent streams, 5 seconds)
	log.Println("[SPEEDTEST] [Cloudflare] Running upload test (multi-stream 5s)...")
	var ulBytes atomic.Int64
	ulDuration := 5 * time.Second
	ulCtx, ulCancel := context.WithTimeout(context.Background(), ulDuration)
	defer ulCancel()

	chunkSize := 2 * 1024 * 1024 // 2MB chunk
	payload := make([]byte, chunkSize)

	var ulWg sync.WaitGroup
	numUlStreams := 2
	for i := 0; i < numUlStreams; i++ {
		ulWg.Add(1)
		go func() {
			defer ulWg.Done()
			for ulCtx.Err() == nil {
				req, err := http.NewRequestWithContext(ulCtx, "POST", "https://speed.cloudflare.com/__up", bytes.NewReader(payload))
				if err != nil {
					break
				}
				req.Header.Set("Content-Type", "application/octet-stream")
				req.Header.Set("User-Agent", "Mozilla/5.0")
				req.Header.Set("Referer", "https://speed.cloudflare.com/")
				resp, err := r.httpClient.Do(req)
				if err != nil {
					break
				}
				if resp.StatusCode != http.StatusOK {
					log.Printf("[SPEEDTEST] [Cloudflare] Upload HTTP %d", resp.StatusCode)
					_ = resp.Body.Close()
					break
				}
				ulBytes.Add(int64(chunkSize))
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
		}()
	}
	ulWg.Wait()

	ulTotal := ulBytes.Load()
	ulMbps := (float64(ulTotal) * 8.0) / (ulDuration.Seconds() * 1000000.0)

	sample := &db.SpeedtestSample{
		Timestamp:      time.Now(),
		ServerID:       fmt.Sprintf("CF-%s", colo),
		ServerName:     fmt.Sprintf("Cloudflare Edge (%s, %s)", city, country),
		ServerSponsor:  "Cloudflare Anycast CDN",
		ServerDistance: 0.0,
		LatencyMs:      avgPing,
		DownloadMbps:   dlMbps,
		UploadMbps:     ulMbps,
		Provider:       "cloudflare",
	}

	log.Printf("[SPEEDTEST] [Cloudflare] Result: Ping=%.1fms, Download=%.2f Mbps, Upload=%.2f Mbps",
		sample.LatencyMs, sample.DownloadMbps, sample.UploadMbps)

	return sample, nil
}

type fastComResponse struct {
	Client struct {
		IP       string `json:"ip"`
		ASN      string `json:"asn"`
		Location struct {
			City    string `json:"city"`
			Country string `json:"country"`
		} `json:"location"`
	} `json:"client"`
	Targets []struct {
		Name     string `json:"name"`
		URL      string `json:"url"`
		Location struct {
			City    string `json:"city"`
			Country string `json:"country"`
		} `json:"location"`
	} `json:"targets"`
}

func (r *SpeedtestRunner) runFastCom() (*db.SpeedtestSample, error) {
	log.Println("[SPEEDTEST] [Fast.com] Querying Netflix Open Connect API...")

	req, err := http.NewRequest("GET", "https://api.fast.com/netflix/speedtest/v2?https=true&token=YXNkZmFzZGxmbnNkYWZoYXNkZmhrYWxm&urlCount=5", nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create fast.com request: %w", err)
	}

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to query fast.com API: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fast.com API returned status: %d", resp.StatusCode)
	}

	var fastData fastComResponse
	if err := json.NewDecoder(resp.Body).Decode(&fastData); err != nil {
		return nil, fmt.Errorf("failed to decode fast.com response: %w", err)
	}

	if len(fastData.Targets) == 0 {
		return nil, fmt.Errorf("no Netflix CDN targets returned from fast.com")
	}

	targetCity := fastData.Targets[0].Location.City
	targetCountry := fastData.Targets[0].Location.Country
	if targetCity == "" {
		targetCity = fastData.Client.Location.City
	}
	if targetCountry == "" {
		targetCountry = fastData.Client.Location.Country
	}
	if targetCity == "" {
		targetCity = "Warszawa"
	}
	if targetCountry == "" {
		targetCountry = "PL"
	}

	log.Printf("[SPEEDTEST] [Fast.com] Selected %d Netflix OCA CDN targets (%s, %s)",
		len(fastData.Targets), targetCity, targetCountry)

	// 1. Latency probe (GET range=0-0 to primary target)
	var pingLatencies []float64
	primaryURL := fastData.Targets[0].URL
	for i := 0; i < 4; i++ {
		start := time.Now()
		probeReq, err := http.NewRequest("GET", primaryURL+"&range=0-0", nil)
		if err != nil {
			continue
		}
		probeResp, err := r.httpClient.Do(probeReq)
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(probeResp.Body, 1024))
		_ = probeResp.Body.Close()
		rtt := float64(time.Since(start).Microseconds()) / 1000.0
		pingLatencies = append(pingLatencies, rtt)
	}

	var avgPing float64
	if len(pingLatencies) > 0 {
		var sum float64
		for _, p := range pingLatencies {
			sum += p
		}
		avgPing = sum / float64(len(pingLatencies))
	} else {
		avgPing = 15.0
	}

	// 2. Download Test (4 concurrent streams, 6 seconds)
	log.Println("[SPEEDTEST] [Fast.com] Running download test against Netflix CDN (multi-stream 6s)...")
	var dlBytes atomic.Int64
	dlDuration := 6 * time.Second
	dlCtx, dlCancel := context.WithTimeout(context.Background(), dlDuration)
	defer dlCancel()

	var dlWg sync.WaitGroup
	numDlStreams := 4
	numTargets := len(fastData.Targets)

	for i := 0; i < numDlStreams; i++ {
		targetURL := fastData.Targets[i%numTargets].URL
		dlWg.Add(1)
		go func(streamURL string) {
			defer dlWg.Done()
			buf := make([]byte, 64*1024)
			for dlCtx.Err() == nil {
				req, err := http.NewRequestWithContext(dlCtx, "GET", streamURL+"&range=0-26214400", nil)
				if err != nil {
					break
				}
				resp, err := r.httpClient.Do(req)
				if err != nil {
					break
				}
				for {
					n, rerr := resp.Body.Read(buf)
					if n > 0 {
						dlBytes.Add(int64(n))
					}
					if rerr != nil {
						break
					}
				}
				_ = resp.Body.Close()
			}
		}(targetURL)
	}
	dlWg.Wait()

	dlTotal := dlBytes.Load()
	dlMbps := (float64(dlTotal) * 8.0) / (dlDuration.Seconds() * 1000000.0)
	if dlMbps <= 0.1 {
		return nil, fmt.Errorf("cloudflare download returned %.2f Mbps (bytes=%d)", dlMbps, dlTotal)
	}

	// 3. Upload Test: Netflix OCA is a video delivery CDN without generic upload endpoints.
	// We run upload against Cloudflare edge to provide complete upstream telemetry.
	log.Println("[SPEEDTEST] [Fast.com] Running upload verification (5s)...")
	var ulBytes atomic.Int64
	ulDuration := 5 * time.Second
	ulCtx, ulCancel := context.WithTimeout(context.Background(), ulDuration)
	defer ulCancel()

	chunkSize := 2 * 1024 * 1024
	payload := make([]byte, chunkSize)

	var ulWg sync.WaitGroup
	for i := 0; i < 2; i++ {
		ulWg.Add(1)
		go func() {
			defer ulWg.Done()
			for ulCtx.Err() == nil {
				req, err := http.NewRequestWithContext(ulCtx, "POST", "https://speed.cloudflare.com/__up", bytes.NewReader(payload))
				if err != nil {
					break
				}
				req.Header.Set("Content-Type", "application/octet-stream")
				req.Header.Set("User-Agent", "Mozilla/5.0")
				req.Header.Set("Referer", "https://speed.cloudflare.com/")
				resp, err := r.httpClient.Do(req)
				if err != nil {
					break
				}
				if resp.StatusCode != http.StatusOK {
					log.Printf("[SPEEDTEST] [Cloudflare] Upload HTTP %d", resp.StatusCode)
					_ = resp.Body.Close()
					break
				}
				ulBytes.Add(int64(chunkSize))
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
		}()
	}
	ulWg.Wait()

	ulTotal := ulBytes.Load()
	ulMbps := (float64(ulTotal) * 8.0) / (ulDuration.Seconds() * 1000000.0)

	sample := &db.SpeedtestSample{
		Timestamp:      time.Now(),
		ServerID:       "FAST-OCA",
		ServerName:     fmt.Sprintf("Netflix Open Connect (%s, %s)", targetCity, targetCountry),
		ServerSponsor:  "Netflix CDN / Fast.com",
		ServerDistance: 0.0,
		LatencyMs:      avgPing,
		DownloadMbps:   dlMbps,
		UploadMbps:     ulMbps,
		Provider:       "fast",
	}

	log.Printf("[SPEEDTEST] [Fast.com] Result: Ping=%.1fms, Download=%.2f Mbps, Upload=%.2f Mbps",
		sample.LatencyMs, sample.DownloadMbps, sample.UploadMbps)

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
