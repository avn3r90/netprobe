package monitor

import (
	"fmt"
	"net"
	"time"

	"netprobe/internal/db"
)

type DualStackResult struct {
	Timestamp      time.Time `json:"timestamp"`
	IPv6Configured bool      `json:"ipv6_configured"`
	IPv4OK         bool      `json:"ipv4_ok"`
	IPv4PingMs     float64   `json:"ipv4_ping_ms"`
	IPv4HTTPMs     float64   `json:"ipv4_http_ms"`
	IPv4DNSOk      bool      `json:"ipv4_dns_ok"`
	IPv6OK         bool      `json:"ipv6_ok"`
	IPv6PingMs     float64   `json:"ipv6_ping_ms"`
	IPv6HTTPMs     float64   `json:"ipv6_http_ms"`
	IPv6DNSOk      bool      `json:"ipv6_dns_ok"`
	Verdict        string    `json:"verdict"`
	Diagnosis      string    `json:"diagnosis"`
}

// DetectHostIPv6Support checks if any active non-loopback interface has a global unicast IPv6 address.
func DetectHostIPv6Support() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && ip.To4() == nil && ip.IsGlobalUnicast() {
				return true
			}
		}
	}
	return false
}

// RunDualStackCheck tests IPv4 and (when configured on host/container) IPv6 connectivity across DNS, Ping/TCP, and HTTP.
func RunDualStackCheck() DualStackResult {
	hasV6 := DetectHostIPv6Support()

	// 1. IPv4 path
	v4Ping := RunPing("8.8.8.8", "ipv4", 2, 1500*time.Millisecond)
	if !v4Ping.Success {
		if ok, _, tcpRtt := VerifyICMPRateLimit("8.8.8.8", 1500*time.Millisecond); ok {
			v4Ping.Success = true
			v4Ping.RttAvgMs = tcpRtt
		}
	}
	v4HTTP := RunHTTPCheckNetwork("https://www.google.com", "tcp4", 5*time.Second)
	v4DNS := RunDNSCheckByType("google.com", "8.8.8.8", "ip4")

	// 2. IPv6 path (DNS AAAA can be checked over IPv4 too, while Ping/HTTP requires host IPv6)
	v6DNS := RunDNSCheckByType("google.com", "8.8.8.8", "ip6")
	var v6Ping PingResult
	var v6HTTP HTTPResult

	if hasV6 {
		v6Ping = RunPing("2001:4860:4860::8888", "ipv6", 2, 1500*time.Millisecond)
		if !v6Ping.Success {
			if ok, _, tcpRtt := VerifyICMPRateLimit("2001:4860:4860::8888", 1500*time.Millisecond); ok {
				v6Ping.Success = true
				v6Ping.RttAvgMs = tcpRtt
			}
		}
		v6HTTP = RunHTTPCheckNetwork("https://www.google.com", "tcp6", 5*time.Second)
	}

	return EvaluateDualStack(
		hasV6,
		v4Ping.Success, v4Ping.RttAvgMs, v4HTTP.Success, v4HTTP.DurationMs, v4DNS.Success,
		v6Ping.Success, v6Ping.RttAvgMs, v6HTTP.Success, v6HTTP.DurationMs, v6DNS.Success,
	)
}

// EvaluateDualStack computes the Dual-Stack health verdict and diagnosis.
func EvaluateDualStack(
	ipv6Configured bool,
	v4PingOK bool, v4PingMs float64, v4HTTPOK bool, v4HTTPMs float64, v4DNSOk bool,
	v6PingOK bool, v6PingMs float64, v6HTTPOK bool, v6HTTPMs float64, v6DNSOk bool,
) DualStackResult {
	res := DualStackResult{
		Timestamp:      time.Now(),
		IPv6Configured: ipv6Configured,
		IPv4OK:         v4PingOK || v4HTTPOK,
		IPv4PingMs:     v4PingMs,
		IPv4HTTPMs:     v4HTTPMs,
		IPv4DNSOk:      v4DNSOk,
		IPv6OK:         ipv6Configured && (v6PingOK || v6HTTPOK),
		IPv6PingMs:     v6PingMs,
		IPv6HTTPMs:     v6HTTPMs,
		IPv6DNSOk:      v6DNSOk,
	}

	switch {
	case !ipv6Configured && res.IPv4OK:
		res.Verdict = "IPV4_ONLY_HOST"
		res.Diagnosis = fmt.Sprintf("Host/kontener bez globalnego adresu IPv6 – ścieżka IPv4 działa prawidłowo (Ping: %.1f ms, HTTP: %.1f ms).",
			v4PingMs, v4HTTPMs)
	case ipv6Configured && res.IPv4OK && res.IPv6OK:
		res.Verdict = "DUAL_STACK_OK"
		res.Diagnosis = fmt.Sprintf("Pełny Dual-Stack sprawny: IPv4 (%.1f ms) oraz IPv6 (%.1f ms) odpowiadają bez zakłóceń.",
			v4PingMs, v6PingMs)
	case ipv6Configured && res.IPv4OK && !res.IPv6OK:
		res.Verdict = "IPV6_HANGING"
		res.Diagnosis = "WYKRYTO ZAWIESZONE IPv6 (IPv6 Blackhole): IPv4 działa poprawnie, ale host ma przypisany adres IPv6 bez wyjścia na świat (np. uszkodzony DS-Lite lub Router Advertisement u ISP)."
	case ipv6Configured && !res.IPv4OK && res.IPv6OK:
		res.Verdict = "IPV4_DEGRADED_IPV6_OK"
		res.Diagnosis = fmt.Sprintf("Awaria ścieżki IPv4 przy działającym IPv6 (%.1f ms) – możliwy problem z CGNAT lub routingiem IPv4 u operatora.",
			v6PingMs)
	default:
		res.Verdict = "BOTH_DOWN"
		res.Diagnosis = "Brak łączności zarówno po IPv4, jak i po IPv6."
	}

	return res
}

func (r DualStackResult) ToSample() db.DualStackSample {
	return db.DualStackSample{
		Timestamp:      r.Timestamp,
		IPv6Configured: r.IPv6Configured,
		IPv4OK:         r.IPv4OK,
		IPv4PingMs:     r.IPv4PingMs,
		IPv4HTTPMs:     r.IPv4HTTPMs,
		IPv4DNSOk:      r.IPv4DNSOk,
		IPv6OK:         r.IPv6OK,
		IPv6PingMs:     r.IPv6PingMs,
		IPv6HTTPMs:     r.IPv6HTTPMs,
		IPv6DNSOk:      r.IPv6DNSOk,
		Verdict:        r.Verdict,
		Diagnosis:      r.Diagnosis,
	}
}
