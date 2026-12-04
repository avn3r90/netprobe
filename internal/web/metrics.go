package web

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

func escapePromLabel(val string) string {
	val = strings.ReplaceAll(val, `\`, `\\`)
	val = strings.ReplaceAll(val, `"`, `\"`)
	val = strings.ReplaceAll(val, "\n", `\n`)
	return val
}

func (s *Server) handlePrometheusMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")

	var b strings.Builder

	b.WriteString("# HELP netprobe_up Indicates whether NetProbe is running (1 = up).\n")
	b.WriteString("# TYPE netprobe_up gauge\n")
	b.WriteString("netprobe_up 1\n")

	// 1. 24h Summary KPIs
	if stats, err := s.store.GetSummaryStats(time.Now().Add(-24 * time.Hour)); err == nil {
		b.WriteString("# HELP netprobe_summary_avg_ping_ms 24h average ping RTT in milliseconds.\n")
		b.WriteString("# TYPE netprobe_summary_avg_ping_ms gauge\n")
		fmt.Fprintf(&b, "netprobe_summary_avg_ping_ms %.3f\n", stats.AvgPingMs)

		b.WriteString("# HELP netprobe_summary_avg_jitter_ms 24h average jitter in milliseconds.\n")
		b.WriteString("# TYPE netprobe_summary_avg_jitter_ms gauge\n")
		fmt.Fprintf(&b, "netprobe_summary_avg_jitter_ms %.3f\n", stats.AvgJitterMs)

		b.WriteString("# HELP netprobe_summary_packet_loss_percent 24h average packet loss percentage.\n")
		b.WriteString("# TYPE netprobe_summary_packet_loss_percent gauge\n")
		fmt.Fprintf(&b, "netprobe_summary_packet_loss_percent %.3f\n", stats.AvgPacketLoss)

		b.WriteString("# HELP netprobe_summary_uptime_percent 24h uptime percentage.\n")
		b.WriteString("# TYPE netprobe_summary_uptime_percent gauge\n")
		fmt.Fprintf(&b, "netprobe_summary_uptime_percent %.3f\n", stats.UptimePercent)

		b.WriteString("# HELP netprobe_summary_mos_score 24h ITU-T G.107 MOS quality score (1.0 - 4.5).\n")
		b.WriteString("# TYPE netprobe_summary_mos_score gauge\n")
		fmt.Fprintf(&b, "netprobe_summary_mos_score %.2f\n", stats.MOSScore)

		b.WriteString("# HELP netprobe_summary_burst_ratio 24h packet loss burst ratio (BurstR >= 1.0).\n")
		b.WriteString("# TYPE netprobe_summary_burst_ratio gauge\n")
		fmt.Fprintf(&b, "netprobe_summary_burst_ratio %.2f\n", stats.BurstRatio)

		b.WriteString("# HELP netprobe_summary_dns_duration_ms 24h average DNS resolution time in milliseconds.\n")
		b.WriteString("# TYPE netprobe_summary_dns_duration_ms gauge\n")
		fmt.Fprintf(&b, "netprobe_summary_dns_duration_ms %.3f\n", stats.AvgDNSDurationMs)

		if stats.LatestSpeedtest != nil {
			prov := escapePromLabel(stats.LatestSpeedtest.Provider)
			b.WriteString("# HELP netprobe_speedtest_download_mbps Latest measured download speed in Mbps.\n")
			b.WriteString("# TYPE netprobe_speedtest_download_mbps gauge\n")
			fmt.Fprintf(&b, "netprobe_speedtest_download_mbps{provider=\"%s\"} %.2f\n", prov, stats.LatestSpeedtest.DownloadMbps)

			b.WriteString("# HELP netprobe_speedtest_upload_mbps Latest measured upload speed in Mbps.\n")
			b.WriteString("# TYPE netprobe_speedtest_upload_mbps gauge\n")
			fmt.Fprintf(&b, "netprobe_speedtest_upload_mbps{provider=\"%s\"} %.2f\n", prov, stats.LatestSpeedtest.UploadMbps)

			b.WriteString("# HELP netprobe_speedtest_latency_ms Latest speedtest latency in milliseconds.\n")
			b.WriteString("# TYPE netprobe_speedtest_latency_ms gauge\n")
			fmt.Fprintf(&b, "netprobe_speedtest_latency_ms{provider=\"%s\"} %.2f\n", prov, stats.LatestSpeedtest.LatencyMs)
		}

		if stats.LatestBufferbloat != nil {
			b.WriteString("# HELP netprobe_bufferbloat_download_delta_ms Latest bufferbloat download latency delta in ms.\n")
			b.WriteString("# TYPE netprobe_bufferbloat_download_delta_ms gauge\n")
			fmt.Fprintf(&b, "netprobe_bufferbloat_download_delta_ms %.2f\n", stats.LatestBufferbloat.DownloadDelta)
		}
	}

	// 2. Per-target aggregates from in-memory RingBuffer
	if rb := s.engine.GetRingBuffer(); rb != nil {
		aggs := rb.GetAllAggregates()
		if len(aggs) > 0 {
			targets := make([]string, 0, len(aggs))
			for k := range aggs {
				targets = append(targets, k)
			}
			sort.Strings(targets)

			b.WriteString("# HELP netprobe_target_rtt_avg_ms Recent average RTT per target in milliseconds.\n")
			b.WriteString("# TYPE netprobe_target_rtt_avg_ms gauge\n")
			for _, t := range targets {
				fmt.Fprintf(&b, "netprobe_target_rtt_avg_ms{target=\"%s\"} %.3f\n", escapePromLabel(t), aggs[t].AvgRtt)
			}

			b.WriteString("# HELP netprobe_target_packet_loss_percent Recent packet loss percentage per target.\n")
			b.WriteString("# TYPE netprobe_target_packet_loss_percent gauge\n")
			for _, t := range targets {
				fmt.Fprintf(&b, "netprobe_target_packet_loss_percent{target=\"%s\"} %.2f\n", escapePromLabel(t), aggs[t].PacketLoss)
			}

			b.WriteString("# HELP netprobe_target_jitter_ms Recent jitter per target in milliseconds.\n")
			b.WriteString("# TYPE netprobe_target_jitter_ms gauge\n")
			for _, t := range targets {
				fmt.Fprintf(&b, "netprobe_target_jitter_ms{target=\"%s\"} %.3f\n", escapePromLabel(t), aggs[t].Jitter)
			}
		}
	}

	// 3. Latest HTTP cold-probe phase timings
	if httpSamples, err := s.store.GetLatestHTTPSamples(5); err == nil && len(httpSamples) > 0 {
		seenURL := make(map[string]bool)
		b.WriteString("# HELP netprobe_http_phase_ms Latest cold HTTP/TLS probe phase duration in milliseconds.\n")
		b.WriteString("# TYPE netprobe_http_phase_ms gauge\n")
		for _, hs := range httpSamples {
			if seenURL[hs.URL] {
				continue
			}
			seenURL[hs.URL] = true
			u := escapePromLabel(hs.URL)
			fmt.Fprintf(&b, "netprobe_http_phase_ms{url=\"%s\",phase=\"dns\"} %.3f\n", u, hs.DNSMs)
			fmt.Fprintf(&b, "netprobe_http_phase_ms{url=\"%s\",phase=\"tcp\"} %.3f\n", u, hs.TCPConnectMs)
			fmt.Fprintf(&b, "netprobe_http_phase_ms{url=\"%s\",phase=\"tls\"} %.3f\n", u, hs.TLSHandshakeMs)
			fmt.Fprintf(&b, "netprobe_http_phase_ms{url=\"%s\",phase=\"ttfb\"} %.3f\n", u, hs.TTFBMs)
		}
	}

	// 4. Latest PMTUD status
	if pmtud, err := s.store.GetLatestPMTUDSample(); err == nil && pmtud != nil {
		t := escapePromLabel(pmtud.Target)
		b.WriteString("# HELP netprobe_pmtud_detected_mtu Latest detected Path MTU in bytes.\n")
		b.WriteString("# TYPE netprobe_pmtud_detected_mtu gauge\n")
		fmt.Fprintf(&b, "netprobe_pmtud_detected_mtu{target=\"%s\"} %d\n", t, pmtud.DetectedMTU)

		bh := 0
		if pmtud.BlackholeDetected {
			bh = 1
		}
		b.WriteString("# HELP netprobe_pmtud_blackhole_detected 1 if Path MTU reduction or blackhole was detected.\n")
		b.WriteString("# TYPE netprobe_pmtud_blackhole_detected gauge\n")
		fmt.Fprintf(&b, "netprobe_pmtud_blackhole_detected{target=\"%s\"} %d\n", t, bh)
	}

	// 4b. Latest Dual-Stack (IPv4 / IPv6) status
	if ds, err := s.store.GetLatestDualStackSample(); err == nil && ds != nil {
		v4ok, v6cfg, v6ok, v6hang := 0, 0, 0, 0
		if ds.IPv4OK {
			v4ok = 1
		}
		if ds.IPv6Configured {
			v6cfg = 1
		}
		if ds.IPv6OK {
			v6ok = 1
		}
		if ds.Verdict == "IPV6_HANGING" {
			v6hang = 1
		}
		b.WriteString("# HELP netprobe_dualstack_ipv4_ok 1 if IPv4 path is healthy.\n")
		b.WriteString("# TYPE netprobe_dualstack_ipv4_ok gauge\n")
		fmt.Fprintf(&b, "netprobe_dualstack_ipv4_ok %d\n", v4ok)

		b.WriteString("# HELP netprobe_dualstack_ipv6_configured 1 if host/container has a global IPv6 address.\n")
		b.WriteString("# TYPE netprobe_dualstack_ipv6_configured gauge\n")
		fmt.Fprintf(&b, "netprobe_dualstack_ipv6_configured %d\n", v6cfg)

		b.WriteString("# HELP netprobe_dualstack_ipv6_ok 1 if IPv6 path is healthy.\n")
		b.WriteString("# TYPE netprobe_dualstack_ipv6_ok gauge\n")
		fmt.Fprintf(&b, "netprobe_dualstack_ipv6_ok %d\n", v6ok)

		b.WriteString("# HELP netprobe_dualstack_ipv6_hanging 1 if host has IPv6 configured but IPv6 connectivity fails while IPv4 works.\n")
		b.WriteString("# TYPE netprobe_dualstack_ipv6_hanging gauge\n")
		fmt.Fprintf(&b, "netprobe_dualstack_ipv6_hanging %d\n", v6hang)
	}

	// 4c. Latest DNS Security Audit (DNSSEC & Hijacking)
	if dnsSec, err := s.store.GetLatestDNSSecurityAudit(); err == nil && dnsSec != nil {
		secOK, hij := 0, 0
		if dnsSec.DNSSECSupported {
			secOK = 1
		}
		if dnsSec.HijackDetected {
			hij = 1
		}
		b.WriteString("# HELP netprobe_dns_dnssec_ok 1 if DNSSEC AuthenticData (AD) flag was verified.\n")
		b.WriteString("# TYPE netprobe_dns_dnssec_ok gauge\n")
		fmt.Fprintf(&b, "netprobe_dns_dnssec_ok %d\n", secOK)

		b.WriteString("# HELP netprobe_dns_hijack_detected 1 if NXDOMAIN hijacking or captive portal interception was detected.\n")
		b.WriteString("# TYPE netprobe_dns_hijack_detected gauge\n")
		fmt.Fprintf(&b, "netprobe_dns_hijack_detected %d\n", hij)
	}

	// 4d. Latest SNMP router telemetry (when enabled)
	if snmpSt := s.engine.GetLatestSNMP(); snmpSt != nil && snmpSt.Reachable {
		h := escapePromLabel(snmpSt.Host)
		b.WriteString("# HELP netprobe_snmp_if_in_errors Router interface inbound errors counter.\n")
		b.WriteString("# TYPE netprobe_snmp_if_in_errors counter\n")
		fmt.Fprintf(&b, "netprobe_snmp_if_in_errors{host=\"%s\",if_index=\"%d\"} %d\n", h, snmpSt.InterfaceIdx, snmpSt.IfInErrors)

		b.WriteString("# HELP netprobe_snmp_if_out_errors Router interface outbound errors counter.\n")
		b.WriteString("# TYPE netprobe_snmp_if_out_errors counter\n")
		fmt.Fprintf(&b, "netprobe_snmp_if_out_errors{host=\"%s\",if_index=\"%d\"} %d\n", h, snmpSt.InterfaceIdx, snmpSt.IfOutErrors)
	}

	// 5. Incident & Watchdog state
	incVal := 0
	if s.engine.HasActiveIncident() {
		incVal = 1
	}
	b.WriteString("# HELP netprobe_active_incident 1 if a network incident is currently active.\n")
	b.WriteString("# TYPE netprobe_active_incident gauge\n")
	fmt.Fprintf(&b, "netprobe_active_incident %d\n", incVal)

	if wd := s.engine.GetWatchdog(); wd != nil {
		st := wd.GetStatus()
		hp := 0
		if st.IsHighPressure {
			hp = 1
		}
		b.WriteString("# HELP netprobe_watchdog_memory_usage_bytes Current working memory usage in bytes.\n")
		b.WriteString("# TYPE netprobe_watchdog_memory_usage_bytes gauge\n")
		fmt.Fprintf(&b, "netprobe_watchdog_memory_usage_bytes %d\n", st.UsageBytes)

		b.WriteString("# HELP netprobe_watchdog_memory_limit_bytes Configured memory limit in bytes.\n")
		b.WriteString("# TYPE netprobe_watchdog_memory_limit_bytes gauge\n")
		fmt.Fprintf(&b, "netprobe_watchdog_memory_limit_bytes %d\n", st.LimitBytes)

		b.WriteString("# HELP netprobe_watchdog_high_pressure 1 if memory self-defense load-shedding is active.\n")
		b.WriteString("# TYPE netprobe_watchdog_high_pressure gauge\n")
		fmt.Fprintf(&b, "netprobe_watchdog_high_pressure %d\n", hp)
	}

	_, _ = w.Write([]byte(b.String()))
}
