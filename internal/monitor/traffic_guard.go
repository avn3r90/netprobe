package monitor

import (
	"fmt"
	"log"
	"time"
)

type TrafficGuardResult struct {
	Status        string  `json:"status"`         // "CLEAR", "BUSY", "DISABLED"
	TrafficMbps   float64 `json:"traffic_mbps"`   // Measured background traffic in Mbps
	ThresholdMbps float64 `json:"threshold_mbps"` // Configured threshold in Mbps (default 2.0)
	Mode          string  `json:"mode"`           // "warn" (default) or "strict"
	Passed        bool    `json:"passed"`         // true if safe to proceed (or allowed under warn mode)
	Message       string  `json:"message"`        // Diagnostic message
}

// CheckTrafficSilence samples the network interface for sampleWindow.
// If traffic is above thresholdMbps, it can retry up to maxRetries times.
func CheckTrafficSilence(thresholdMbps float64, mode string, maxRetries int) (*TrafficGuardResult, error) {
	return checkTrafficSilenceWithReader(thresholdMbps, mode, maxRetries, 1200*time.Millisecond, getSystemNetworkBytes)
}

func checkTrafficSilenceWithReader(thresholdMbps float64, mode string, maxRetries int, sampleWindow time.Duration, readBytes func() (uint64, error)) (*TrafficGuardResult, error) {
	if thresholdMbps <= 0 {
		thresholdMbps = 2.0
	}
	if mode == "" {
		mode = "warn"
	}
	if maxRetries <= 0 {
		maxRetries = 2
	}
	if sampleWindow <= 0 {
		sampleWindow = 1200 * time.Millisecond
	}

	var lastMbps float64
	for attempt := 1; attempt <= maxRetries; attempt++ {
		startBytes, err := readBytes()
		if err != nil {
			log.Printf("[TRAFFIC-GUARD] Warning: could not read system network bytes: %v", err)
			return &TrafficGuardResult{
				Status:        "CLEAR",
				TrafficMbps:   0,
				ThresholdMbps: thresholdMbps,
				Mode:          mode,
				Passed:        true,
				Message:       "Pominięto weryfikację ciszy (brak dostępu do liczników interfejsu)",
			}, nil
		}

		time.Sleep(sampleWindow)

		endBytes, err := readBytes()
		if err != nil {
			return &TrafficGuardResult{
				Status:        "CLEAR",
				TrafficMbps:   0,
				ThresholdMbps: thresholdMbps,
				Mode:          mode,
				Passed:        true,
				Message:       "Pominięto weryfikację ciszy",
			}, nil
		}

		var deltaBytes uint64
		if endBytes >= startBytes {
			deltaBytes = endBytes - startBytes
		}

		mbps := (float64(deltaBytes) * 8.0) / (sampleWindow.Seconds() * 1000000.0)
		lastMbps = mbps

		log.Printf("[TRAFFIC-GUARD] Próba %d/%d: Tło sieciowe: %.2f Mbps (próg: %.2f Mbps)",
			attempt, maxRetries, mbps, thresholdMbps)

		if mbps <= thresholdMbps {
			return &TrafficGuardResult{
				Status:        "CLEAR",
				TrafficMbps:   mbps,
				ThresholdMbps: thresholdMbps,
				Mode:          mode,
				Passed:        true,
				Message:       fmt.Sprintf("Cisza w sieci lokalnej potwierdzona (ruch w tle: %.2f Mbps <= próg: %.1f Mbps)", mbps, thresholdMbps),
			}, nil
		}

		if attempt < maxRetries {
			log.Printf("[TRAFFIC-GUARD] Wykryto aktywność (%.2f Mbps). Oczekiwanie na ciszę przed kolejną próbą...", mbps)
			time.Sleep(1500 * time.Millisecond)
		}
	}

	// Network remained busy after all retries
	if mode == "strict" {
		return &TrafficGuardResult{
			Status:        "BUSY",
			TrafficMbps:   lastMbps,
			ThresholdMbps: thresholdMbps,
			Mode:          mode,
			Passed:        false,
			Message:       fmt.Sprintf("Wstrzymano pomiar: Wykryto intensywny ruch w sieci lokalnej (%.2f Mbps > próg %.1f Mbps). Pomiar wymaga bezczynności łącza.", lastMbps, thresholdMbps),
		}, fmt.Errorf("pomiar zablokowany przez Traffic Guard: wykryto ruch w tle %.1f Mbps (próg: %.1f Mbps)", lastMbps, thresholdMbps)
	}

	// Mode "warn": allows speedtest to proceed but flags the sample as BUSY
	return &TrafficGuardResult{
		Status:        "BUSY",
		TrafficMbps:   lastMbps,
		ThresholdMbps: thresholdMbps,
		Mode:          mode,
		Passed:        true,
		Message:       fmt.Sprintf("Uwaga: Wykryto aktywność w sieci lokalnej (%.2f Mbps > próg %.1f Mbps). Pomiar oznaczono ostrzeżeniem (ruch w tle).", lastMbps, thresholdMbps),
	}, nil
}
