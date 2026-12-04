package monitor

import (
	"encoding/json"
	"fmt"
	"time"

	probing "github.com/prometheus-community/pro-bing"
	"netprobe/internal/db"
)

// PMTUDProbeDetail represents the result of a single DF-bit ICMP probe at a specific MTU.
type PMTUDProbeDetail struct {
	MTU          int     `json:"mtu"`
	PayloadBytes int     `json:"payload_bytes"`
	Success      bool    `json:"success"`
	RttMs        float64 `json:"rtt_ms"`
	Error        string  `json:"error,omitempty"`
}

// PMTUDResult holds the complete Path MTU Discovery & Blackhole analysis.
type PMTUDResult struct {
	Timestamp         time.Time          `json:"timestamp"`
	Target            string             `json:"target"`
	DetectedMTU       int                `json:"detected_mtu"`
	BaselineOK        bool               `json:"baseline_ok"`
	BlackholeDetected bool               `json:"blackhole_detected"`
	Status            string             `json:"status"`
	Diagnosis         string             `json:"diagnosis"`
	TestedMTUs        []PMTUDProbeDetail `json:"tested_mtus"`
}

// DefaultPMTUDCandidates lists standard IPv4 MTU thresholds in descending order:
// 1500 (Ethernet), 1492 (PPPoE), 1448 (WireGuard/GRE/DS-Lite), 1400 (IPsec/VPN), 1280 (Min IPv6/Tunnel fallback).
var DefaultPMTUDCandidates = []int{1500, 1492, 1448, 1400, 1280}

// RunPMTUDCheck probes the target using ICMP Echo with the Don't Fragment (DF) bit set
// to detect Path MTU limits (e.g. PPPoE 1492, VPN 1400) and PMTUD Blackholes.
func RunPMTUDCheck(target string, timeout time.Duration) PMTUDResult {
	if target == "" {
		target = "8.8.8.8"
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	// 1. Baseline sanity check with small packet (56B payload = 84B IP)
	baseProbe := probeSingleMTU(target, 84, false, timeout)
	if !baseProbe.Success {
		return EvaluatePMTUD(target, false, []PMTUDProbeDetail{baseProbe})
	}

	// 2. Step down candidate MTUs with DF=true until the largest passing MTU is found
	var probes []PMTUDProbeDetail
	for _, mtu := range DefaultPMTUDCandidates {
		p := probeSingleMTU(target, mtu, true, timeout)
		probes = append(probes, p)
		if p.Success {
			break
		}
	}

	return EvaluatePMTUD(target, true, probes)
}

func probeSingleMTU(target string, mtu int, df bool, timeout time.Duration) PMTUDProbeDetail {
	payload := mtu - 28 // 20B IPv4 header + 8B ICMP header
	if payload < 0 {
		payload = 0
	}

	detail := PMTUDProbeDetail{
		MTU:          mtu,
		PayloadBytes: payload,
	}

	pinger, err := probing.NewPinger(target)
	if err != nil {
		detail.Error = err.Error()
		return detail
	}
	defer pinger.Stop()

	pinger.Count = 2
	pinger.Interval = 80 * time.Millisecond
	pinger.Timeout = timeout
	pinger.Size = payload
	pinger.SetDoNotFragment(df)
	pinger.SetPrivileged(true)

	err = pinger.Run()
	if err != nil {
		// Fallback to unprivileged if privileged socket fails
		pinger2, err2 := probing.NewPinger(target)
		if err2 == nil {
			pinger2.Count = 2
			pinger2.Interval = 80 * time.Millisecond
			pinger2.Timeout = timeout
			pinger2.Size = payload
			pinger2.SetDoNotFragment(df)
			pinger2.SetPrivileged(false)
			if err2 = pinger2.Run(); err2 == nil {
				pinger = pinger2
				err = nil
			}
		}
	}

	if err != nil {
		detail.Error = err.Error()
		return detail
	}

	stats := pinger.Statistics()
	if stats.PacketsRecv > 0 {
		detail.Success = true
		detail.RttMs = float64(stats.AvgRtt.Microseconds()) / 1000.0
	} else {
		detail.Error = "fragmentation needed / timeout with DF bit"
	}
	return detail
}

// EvaluatePMTUD classifies the Path MTU result from baseline and DF probe outcomes.
func EvaluatePMTUD(target string, baselineOK bool, probes []PMTUDProbeDetail) PMTUDResult {
	res := PMTUDResult{
		Timestamp:  time.Now(),
		Target:     target,
		BaselineOK: baselineOK,
		TestedMTUs: probes,
	}

	if !baselineOK {
		res.Status = "UNREACHABLE"
		res.Diagnosis = fmt.Sprintf("Brak odpowiedzi bazowej ICMP od węzła %s – nie można określić Path MTU.", target)
		return res
	}

	maxPassingMTU := 0
	for _, p := range probes {
		if p.Success && p.MTU > maxPassingMTU {
			maxPassingMTU = p.MTU
		}
	}
	res.DetectedMTU = maxPassingMTU

	switch {
	case maxPassingMTU >= 1500:
		res.Status = "OPTIMAL_1500"
		res.BlackholeDetected = false
		res.Diagnosis = fmt.Sprintf("Pełne Ethernet MTU 1500 B do %s bez fragmentacji (brak PMTUD Blackhole).", target)
	case maxPassingMTU == 1492:
		res.Status = "PPPOE_1492"
		res.BlackholeDetected = true
		res.Diagnosis = fmt.Sprintf("Wykryto ograniczenie PPPoE: maksymalne MTU bez fragmentacji wynosi 1492 B (pakiety 1500 B z flagą DF odrzucane do %s).", target)
	case maxPassingMTU > 0:
		res.Status = "TUNNEL_REDUCED"
		res.BlackholeDetected = true
		res.Diagnosis = fmt.Sprintf("Obniżone Path MTU (%d B) do %s – prawdopodobny narzut tunelu VPN/CGNAT/DS-Lite lub blokada PMTUD.", maxPassingMTU, target)
	default:
		res.Status = "BLACKHOLE_DETECTED"
		res.BlackholeDetected = true
		res.Diagnosis = fmt.Sprintf("Krytyczny PMTUD Blackhole do %s: małe pakiety (84 B) przechodzą, ale wszystkie pakiety >=1280 B z flagą DF są wycinane.", target)
	}

	return res
}

func (r PMTUDResult) ToSample() db.PMTUDSample {
	detailsBytes, _ := json.Marshal(r.TestedMTUs)
	return db.PMTUDSample{
		Timestamp:         r.Timestamp,
		Target:            r.Target,
		DetectedMTU:       r.DetectedMTU,
		BaselineOK:        r.BaselineOK,
		BlackholeDetected: r.BlackholeDetected,
		Status:            r.Status,
		Diagnosis:         r.Diagnosis,
		DetailsJSON:       string(detailsBytes),
	}
}
