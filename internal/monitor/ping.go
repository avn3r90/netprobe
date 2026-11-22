package monitor

import (
	"fmt"
	"math"
	"runtime"
	"sort"
	"time"

	probing "github.com/prometheus-community/pro-bing"
	"netprobe/internal/db"
)

type PingResult struct {
	Target     string
	TargetType string
	RttMinMs   float64
	RttAvgMs   float64
	RttMaxMs   float64
	RttP50Ms   float64
	RttP95Ms   float64
	JitterMs   float64
	PacketLoss float64
	Success    bool
	Error      error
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
