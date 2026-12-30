package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"netprobe/internal/db"
)

type MTRService struct{}

func NewMTRService() *MTRService {
	return &MTRService{}
}

func (s *MTRService) RunMTR(target string, triggerReason string) (*db.MTRRun, error) {
	log.Printf("[MTR] Running traceroute/MTR to %s (reason: %s)...", target, triggerReason)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	run := &db.MTRRun{
		Timestamp:     time.Now(),
		Target:        target,
		TriggerReason: triggerReason,
	}

	var hops []db.MTRHop
	var err error

	if runtime.GOOS == "linux" {
		// Default to traceroute on Linux to avoid a cgroup v2 pids.current leak
		// observed with Alpine's mtr/mtr-packet on kernels such as 7.3.9-0-lts.
		// Users can explicitly opt in to mtr via MTR_BACKEND=mtr.
		backend := strings.ToLower(strings.TrimSpace(os.Getenv("MTR_BACKEND")))
		if backend == "mtr" {
			hops, err = s.runLinuxMTR(ctx, target)
			if err != nil || len(hops) == 0 {
				log.Printf("[MTR] mtr json failed, trying traceroute: %v", err)
				hops, err = s.runLinuxTraceroute(ctx, target)
			}
		} else {
			hops, err = s.runLinuxTraceroute(ctx, target)
		}
	} else if runtime.GOOS == "windows" {
		hops, err = s.runWindowsTracert(ctx, target)
	} else {
		hops, err = s.runLinuxTraceroute(ctx, target)
	}

	if err != nil && len(hops) == 0 {
		return nil, fmt.Errorf("traceroute/MTR failed: %w", err)
	}

	run.Hops = hops
	if len(hops) > 0 {
		lastHop := hops[len(hops)-1]
		run.Summary = fmt.Sprintf("Reached %s in %d hops (last hop loss: %.1f%%, avg: %.1fms)",
			target, len(hops), lastHop.LossPercent, lastHop.AvgRtt)
	} else {
		run.Summary = "No hops recorded"
	}

	return run, nil
}

type mtrJSONReport struct {
	Report struct {
		Hubs []struct {
			Count interface{} `json:"count"`
			Host  string      `json:"host"`
			Loss  interface{} `json:"Loss%"`
			Snt   interface{} `json:"Snt"`
			Avg   interface{} `json:"Avg"`
			Best  interface{} `json:"Best"`
			Wrst  interface{} `json:"Wrst"`
			StDev interface{} `json:"StDev"`
		} `json:"hubs"`
	} `json:"report"`
}

func runCommandOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return nil, fmt.Errorf("%w: %s", err, errMsg)
		}
		return nil, err
	}
	return stdout.Bytes(), nil
}

func (s *MTRService) runLinuxMTR(ctx context.Context, target string) ([]db.MTRHop, error) {
	out, err := runCommandOutput(ctx, "mtr", "--report", "--report-cycles", "3", "--json", target)
	if err != nil {
		return nil, err
	}

	var data mtrJSONReport
	if err := json.Unmarshal(out, &data); err != nil {
		return nil, err
	}

	var hops []db.MTRHop
	for _, hub := range data.Report.Hubs {
		hopNum := toInt(hub.Count)
		loss := toFloat(hub.Loss)
		sent := toInt(hub.Snt)
		avg := toFloat(hub.Avg)
		best := toFloat(hub.Best)
		worst := toFloat(hub.Wrst)
		stdev := toFloat(hub.StDev)

		hops = append(hops, db.MTRHop{
			HopNum:      hopNum,
			Host:        hub.Host,
			IP:          hub.Host,
			LossPercent: loss,
			Sent:        sent,
			AvgRtt:      avg,
			BestRtt:     best,
			WorstRtt:    worst,
			StDev:       stdev,
		})
	}

	return hops, nil
}

func (s *MTRService) runLinuxTraceroute(ctx context.Context, target string) ([]db.MTRHop, error) {
	out, err := runCommandOutput(ctx, "traceroute", "-n", "-w", "1", "-q", "3", target)
	if err != nil {
		return nil, err
	}
	return s.parseTracerouteOutput(string(out)), nil
}

func (s *MTRService) runWindowsTracert(ctx context.Context, target string) ([]db.MTRHop, error) {
	cmd := exec.CommandContext(ctx, "tracert", "-d", "-w", "500", "-h", "20", target)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}

	lines := strings.Split(string(out), "\n")
	hopRegex := regexp.MustCompile(`^\s*(\d+)\s+(.+)$`)
	timeRegex := regexp.MustCompile(`(?:<\s*)?(\d+)\s*ms`)
	ipRegex := regexp.MustCompile(`(\d+\.\d+\.\d+\.\d+)`)

	var hops []db.MTRHop
	for _, line := range lines {
		line = strings.TrimSpace(line)
		m := hopRegex.FindStringSubmatch(line)
		if len(m) > 2 {
			hopNum, _ := strconv.Atoi(m[1])
			rest := m[2]

			ipMatch := ipRegex.FindString(rest)
			ip := ipMatch
			if ip == "" {
				ip = "*"
			}

			timeMatches := timeRegex.FindAllStringSubmatch(rest, -1)
			var total float64
			var minRtt = 999999.0
			var maxRtt = 0.0
			var count int

			for _, tm := range timeMatches {
				if len(tm) > 1 {
					v, _ := strconv.ParseFloat(tm[1], 64)
					total += v
					if v < minRtt {
						minRtt = v
					}
					if v > maxRtt {
						maxRtt = v
					}
					count++
				}
			}

			loss := (1.0 - float64(count)/3.0) * 100.0
			avg := 0.0
			if count > 0 {
				avg = total / float64(count)
			} else {
				minRtt = 0
				maxRtt = 0
			}

			hops = append(hops, db.MTRHop{
				HopNum:      hopNum,
				Host:        ip,
				IP:          ip,
				LossPercent: loss,
				Sent:        3,
				AvgRtt:      avg,
				BestRtt:     minRtt,
				WorstRtt:    maxRtt,
			})
		}
	}
	return hops, nil
}

func (s *MTRService) parseTracerouteOutput(out string) []db.MTRHop {
	lines := strings.Split(out, "\n")
	hopRegex := regexp.MustCompile(`^\s*(\d+)\s+(.+)$`)
	ipRegex := regexp.MustCompile(`(\d+\.\d+\.\d+\.\d+)`)
	timeRegex := regexp.MustCompile(`(\d+\.?\d*)\s*ms`)

	var hops []db.MTRHop
	for _, line := range lines {
		m := hopRegex.FindStringSubmatch(line)
		if len(m) > 2 {
			hopNum, _ := strconv.Atoi(m[1])
			rest := m[2]
			ip := ipRegex.FindString(rest)
			if ip == "" {
				ip = "*"
			}

			tMatches := timeRegex.FindAllStringSubmatch(rest, -1)
			var total float64
			var rtts []float64
			var minRtt = 999999.0
			var maxRtt = 0.0

			for _, tm := range tMatches {
				if len(tm) > 1 {
					v, _ := strconv.ParseFloat(tm[1], 64)
					rtts = append(rtts, v)
					total += v
					if v < minRtt {
						minRtt = v
					}
					if v > maxRtt {
						maxRtt = v
					}
				}
			}

			count := len(rtts)
			avg := 0.0
			stdev := 0.0
			loss := (1.0 - float64(count)/3.0) * 100.0
			if count > 0 {
				avg = total / float64(count)
				if count > 1 {
					var sqDiffSum float64
					for _, v := range rtts {
						d := v - avg
						sqDiffSum += d * d
					}
					stdev = math.Sqrt(sqDiffSum / float64(count-1))
				}
			} else {
				minRtt = 0
				maxRtt = 0
			}

			hops = append(hops, db.MTRHop{
				HopNum:      hopNum,
				Host:        ip,
				IP:          ip,
				LossPercent: loss,
				Sent:        3,
				AvgRtt:      avg,
				BestRtt:     minRtt,
				WorstRtt:    maxRtt,
				StDev:       stdev,
			})
		}
	}
	return hops
}

func toInt(v interface{}) int {
	switch val := v.(type) {
	case float64:
		return int(val)
	case int:
		return val
	case string:
		i, _ := strconv.Atoi(val)
		return i
	default:
		return 0
	}
}

func toFloat(v interface{}) float64 {
	switch val := v.(type) {
	case float64:
		return val
	case int:
		return float64(val)
	case string:
		f, _ := strconv.ParseFloat(val, 64)
		return f
	default:
		return 0
	}
}
