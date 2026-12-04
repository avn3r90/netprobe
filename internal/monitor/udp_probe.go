package monitor

import (
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"strconv"
	"time"
)

// UDPProbeResult holds the telemetry from a high-frequency UDP / TWAMP-lite micro-burst stream.
type UDPProbeResult struct {
	Timestamp         time.Time `json:"timestamp"`
	Target            string    `json:"target"`
	Mode              string    `json:"mode"` // "udp_echo" or "udp_dns_53"
	PacketsSent       int       `json:"packets_sent"`
	PacketsReceived   int       `json:"packets_received"`
	PacketLossPercent float64   `json:"packet_loss_percent"`
	OutOfOrderCount   int       `json:"out_of_order_count"`
	MaxBurstLoss      int       `json:"max_burst_loss"`
	MinRttMs          float64   `json:"min_rtt_ms"`
	AvgRttMs          float64   `json:"avg_rtt_ms"`
	MaxRttMs          float64   `json:"max_rtt_ms"`
	JitterMs          float64   `json:"jitter_ms"` // RFC 3550 smoothed inter-arrival jitter
	Error             string    `json:"error,omitempty"`
}

// RunUDPJitterProbe sends a rapid stream of UDP packets (default: 25 packets at 20ms intervals)
// to measure microburst packet loss, out-of-order delivery, and RFC 3550 jitter.
// If target has no port, it uses port 53 with a minimal DNS-header probe (works against 8.8.8.8 / 9.9.9.9).
// If target has an explicit host:port, it uses a sequence-tagged UDP echo payload.
func RunUDPJitterProbe(target string, count int, interval time.Duration) UDPProbeResult {
	if target == "" {
		target = "8.8.8.8"
	}
	if count <= 0 || count > 100 {
		count = 25
	}
	if interval <= 0 {
		interval = 20 * time.Millisecond
	}

	mode := "udp_echo"
	addr := target
	if _, portStr, err := net.SplitHostPort(target); err != nil || portStr == "" {
		addr = net.JoinHostPort(target, "53")
		mode = "udp_dns_53"
	} else if portStr == "53" {
		mode = "udp_dns_53"
	}

	res := UDPProbeResult{
		Timestamp:   time.Now(),
		Target:      addr,
		Mode:        mode,
		PacketsSent: count,
	}

	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		res.PacketLossPercent = 100.0
		res.Error = err.Error()
		return res
	}
	defer conn.Close()

	sendTimes := make([]time.Time, count)
	recvFlags := make([]bool, count)
	rtts := make([]float64, 0, count)

	// Send probes at fixed cadence and collect responses
	type recvPkt struct {
		seq int
		at  time.Time
	}
	recvCh := make(chan recvPkt, count)
	doneCh := make(chan struct{})

	// Reader goroutine with bounded deadline
	_ = conn.SetReadDeadline(time.Now().Add(time.Duration(count)*interval + 1200*time.Millisecond))
	go func() {
		defer close(doneCh)
		buf := make([]byte, 1024)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			now := time.Now()
			seq := -1
			if mode == "udp_dns_53" && n >= 2 {
				seq = int(binary.BigEndian.Uint16(buf[:2]))
			} else if mode == "udp_echo" && n >= 8 && string(buf[:4]) == "NPU1" {
				seq = int(binary.BigEndian.Uint32(buf[4:8]))
			}
			if seq >= 0 && seq < count {
				select {
				case recvCh <- recvPkt{seq: seq, at: now}:
				default:
				}
			}
		}
	}()

	for i := 0; i < count; i++ {
		var pkt []byte
		if mode == "udp_dns_53" {
			pkt = buildMinimalDNSProbePacket(uint16(i))
		} else {
			pkt = make([]byte, 16)
			copy(pkt[:4], "NPU1")
			binary.BigEndian.PutUint32(pkt[4:8], uint32(i))
			binary.BigEndian.PutUint64(pkt[8:16], uint64(time.Now().UnixNano()))
		}
		sendTimes[i] = time.Now()
		_, _ = conn.Write(pkt)
		if i < count-1 {
			time.Sleep(interval)
		}
	}

	<-doneCh
	close(recvCh)

	lastSeq := -1
	var prevRtt float64
	var rfcJitter float64
	hasPrev := false

	for p := range recvCh {
		if recvFlags[p.seq] {
			continue // duplicate
		}
		recvFlags[p.seq] = true
		if p.seq < lastSeq {
			res.OutOfOrderCount++
		}
		lastSeq = p.seq

		rttMs := float64(p.at.Sub(sendTimes[p.seq]).Microseconds()) / 1000.0
		if rttMs < 0 {
			rttMs = 0
		}
		rtts = append(rtts, rttMs)

		if hasPrev {
			diff := math.Abs(rttMs - prevRtt)
			rfcJitter += (diff - rfcJitter) / 16.0
		}
		prevRtt = rttMs
		hasPrev = true
	}

	res.PacketsReceived = len(rtts)
	res.PacketLossPercent = (float64(count-res.PacketsReceived) / float64(count)) * 100.0
	res.JitterMs = rfcJitter

	// Compute max consecutive burst loss
	curBurst := 0
	for _, ok := range recvFlags {
		if !ok {
			curBurst++
			if curBurst > res.MaxBurstLoss {
				res.MaxBurstLoss = curBurst
			}
		} else {
			curBurst = 0
		}
	}

	if len(rtts) > 0 {
		minV, maxV, sumV := rtts[0], rtts[0], 0.0
		for _, r := range rtts {
			if r < minV {
				minV = r
			}
			if r > maxV {
				maxV = r
			}
			sumV += r
		}
		res.MinRttMs = minV
		res.MaxRttMs = maxV
		res.AvgRttMs = sumV / float64(len(rtts))
	}

	return res
}

// buildMinimalDNSProbePacket builds a 29-byte standard A query for "a.root-servers.net."
// with the given 16-bit transaction ID for lightweight UDP/53 RTT & jitter probing.
func buildMinimalDNSProbePacket(txID uint16) []byte {
	// Header (12 bytes) + QNAME "." (1 byte) + QTYPE NS/A (2 bytes) + QCLASS IN (2 bytes) = 17 bytes
	pkt := make([]byte, 17)
	binary.BigEndian.PutUint16(pkt[0:2], txID)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // Standard query, RD=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1
	pkt[12] = 0                                  // Root "."
	binary.BigEndian.PutUint16(pkt[13:15], 2)    // QTYPE=NS
	binary.BigEndian.PutUint16(pkt[15:17], 1)    // QCLASS=IN
	return pkt
}

func formatUDPPortTarget(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func (r UDPProbeResult) Summary() string {
	return fmt.Sprintf("UDP %s (%s): sent=%d recv=%d loss=%.1f%% burst=%d ooo=%d avg=%.2fms jitter=%.2fms",
		r.Target, r.Mode, r.PacketsSent, r.PacketsReceived, r.PacketLossPercent, r.MaxBurstLoss, r.OutOfOrderCount, r.AvgRttMs, r.JitterMs)
}
