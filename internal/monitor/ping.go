package monitor

import (
	"context"
	"fmt"
	"math"
	"net"
	"runtime"
	"sort"
	"strconv"
	"time"

	probing "github.com/prometheus-community/pro-bing"
	"netprobe/internal/db"
)

type PingResult struct {
	Target          string
	TargetType      string
	RttMinMs        float64
	RttAvgMs        float64
	RttMaxMs        float64
	RttP50Ms        float64
	RttP95Ms        float64
	JitterMs        float64
	PacketLoss      float64
	Success         bool
	Error           error
	TCPVerified     bool
	TCPPort         int
	TCPRttMs        float64
	ICMPRateLimited bool
}

func RunPing(target string, targetType string, count int, timeout time.Duration) PingResult {
	res := PingResult{
		Target:     target,
		TargetType: targetType,
		PacketLoss: 100.0,
	}

	pinger, err := probing.NewPinger(target)
	if err != nil {
		res.Error = err
		return res
	}
	defer pinger.Stop()

	pinger.Count = count
	pinger.Interval = 100 * time.Millisecond
	pinger.Timeout = timeout

	// On Windows, pro-bing can run unprivileged, or privileged if admin.
	// On Linux (especially inside Docker container), SetPrivileged(true) works out of the box.
	if runtime.GOOS == "windows" {
		pinger.SetPrivileged(true)
	} else {
		pinger.SetPrivileged(true)
	}

	err = pinger.Run()
	if err != nil {
		// Try fallback to unprivileged if privileged failed
		pinger2, err2 := probing.NewPinger(target)
		if err2 == nil {
			pinger2.Count = count
			pinger2.Interval = 100 * time.Millisecond
			pinger2.Timeout = timeout
			pinger2.SetPrivileged(false)
			if err2 = pinger2.Run(); err2 == nil {
				pinger = pinger2
				err = nil
			}
		}
	}

	if err != nil {
		res.Error = err
		return res
	}

	stats := pinger.Statistics()
	res.PacketLoss = stats.PacketLoss
	res.Success = (stats.PacketsRecv > 0)

	if res.Success {
		res.RttMinMs = float64(stats.MinRtt.Microseconds()) / 1000.0
		res.RttAvgMs = float64(stats.AvgRtt.Microseconds()) / 1000.0
		res.RttMaxMs = float64(stats.MaxRtt.Microseconds()) / 1000.0
		res.JitterMs = float64(stats.StdDevRtt.Microseconds()) / 1000.0

		if len(stats.Rtts) > 0 {
			rtts := make([]float64, len(stats.Rtts))
			for i, d := range stats.Rtts {
				rtts[i] = float64(d.Microseconds()) / 1000.0
			}
			sort.Float64s(rtts)
			res.RttMinMs = rtts[0]
			res.RttMaxMs = rtts[len(rtts)-1]
			res.RttP50Ms = rtts[len(rtts)/2]

			p95Idx := int(math.Ceil(float64(len(rtts))*0.95)) - 1
			if p95Idx < 0 {
				p95Idx = 0
			}
			if p95Idx >= len(rtts) {
				p95Idx = len(rtts) - 1
			}
			res.RttP95Ms = rtts[p95Idx]
		} else {
			res.RttP50Ms = res.RttAvgMs
			res.RttP95Ms = res.RttMaxMs
		}

		// Jitter fallback if stddev is 0 but we have min/max diff
		if res.JitterMs == 0 && stats.PacketsRecv > 1 {
			res.JitterMs = math.Abs(res.RttMaxMs - res.RttMinMs) / 2.0
		}
	}

	return res
}

func (res PingResult) ToSample() db.PingSample {
	return db.PingSample{
		Timestamp:  time.Now(),
		Target:     res.Target,
		TargetType: res.TargetType,
		RttMin:     res.RttMinMs,
		RttAvg:     res.RttAvgMs,
		RttMax:     res.RttMaxMs,
		RttP50:     res.RttP50Ms,
		RttP95:     res.RttP95Ms,
		Jitter:     res.JitterMs,
		PacketLoss: res.PacketLoss,
		Success:    res.Success,
	}
}

func (res PingResult) String() string {
	if !res.Success {
		return fmt.Sprintf("Ping %s (%s): FAILED (100%% loss)", res.Target, res.TargetType)
	}
	return fmt.Sprintf("Ping %s (%s): avg=%.1fms, min=%.1fms, max=%.1fms, loss=%.1f%%, jitter=%.2fms",
		res.Target, res.TargetType, res.RttAvgMs, res.RttMinMs, res.RttMaxMs, res.PacketLoss, res.JitterMs)
}

// RunTCPPing performs a TCP 3-way handshake latency & packet-loss probe on the given ports.
// Useful when routers/firewalls apply ICMP rate-limiting (CoPP) or block ICMP Echo.
func RunTCPPing(target string, ports []int, count int, timeout time.Duration) PingResult {
	res := PingResult{
		Target:     target,
		TargetType: "tcp",
		PacketLoss: 100.0,
	}

	if count <= 0 {
		count = 3
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}

	// If target already has host:port, probe that port directly
	host := target
	if h, pStr, err := net.SplitHostPort(target); err == nil && h != "" {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 {
			host = h
			ports = []int{p}
		}
	}

	if len(ports) == 0 {
		ports = []int{443, 80, 53}
	}

	// Find first responsive TCP port
	activePort := 0
	var rtts []float64
	dialer := net.Dialer{Timeout: timeout}

	for _, port := range ports {
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		start := time.Now()
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		elapsed := float64(time.Since(start).Microseconds()) / 1000.0
		cancel()
		if err == nil {
			_ = conn.Close()
			activePort = port
			rtts = append(rtts, elapsed)
			break
		}
	}

	if activePort == 0 {
		res.Error = fmt.Errorf("no reachable TCP ports among %v", ports)
		return res
	}

	res.TCPPort = activePort
	res.TCPVerified = true

	// Run remaining probes against activePort
	addr := net.JoinHostPort(host, strconv.Itoa(activePort))
	for i := 1; i < count; i++ {
		time.Sleep(50 * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		start := time.Now()
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		elapsed := float64(time.Since(start).Microseconds()) / 1000.0
		cancel()
		if err == nil {
			_ = conn.Close()
			rtts = append(rtts, elapsed)
		}
	}

	received := len(rtts)
	res.PacketLoss = (float64(count-received) / float64(count)) * 100.0
	res.Success = received > 0

	if received > 0 {
		sort.Float64s(rtts)
		var sum float64
		for _, r := range rtts {
			sum += r
		}
		res.RttMinMs = rtts[0]
		res.RttMaxMs = rtts[received-1]
		res.RttAvgMs = sum / float64(received)
		res.RttP50Ms = rtts[received/2]
		res.TCPRttMs = res.RttAvgMs

		p95Idx := int(math.Ceil(float64(received)*0.95)) - 1
		if p95Idx < 0 {
			p95Idx = 0
		}
		if p95Idx >= received {
			p95Idx = received - 1
		}
		res.RttP95Ms = rtts[p95Idx]

		if received > 1 {
			var sqDiffSum float64
			for _, r := range rtts {
				d := r - res.RttAvgMs
				sqDiffSum += d * d
			}
			res.JitterMs = math.Sqrt(sqDiffSum / float64(received))
		}
	}

	return res
}

// VerifyICMPRateLimit checks whether an external host that failed ICMP is actually reachable via TCP (443/80/53).
// Returns (true, port, avgRttMs) if TCP handshake succeeds, indicating ICMP rate-limiting/blocking rather than an outage.
func VerifyICMPRateLimit(target string, timeout time.Duration) (bool, int, float64) {
	tcpRes := RunTCPPing(target, []int{443, 80, 53}, 2, timeout)
	if tcpRes.Success && tcpRes.PacketLoss < 50.0 {
		return true, tcpRes.TCPPort, tcpRes.RttAvgMs
	}
	return false, 0, 0
}
