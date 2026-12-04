package monitor

import (
	"net"
	"testing"
	"time"

	"netprobe/internal/config"
	"netprobe/internal/db"
)

func TestRunTCPPingSuccess(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer ln.Close()

	// Accept connections in background
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	res := RunTCPPing(ln.Addr().String(), nil, 3, 1*time.Second)
	if !res.Success {
		t.Fatalf("expected RunTCPPing success, got err=%v", res.Error)
	}
	if !res.TCPVerified {
		t.Errorf("expected TCPVerified=true")
	}
	if res.PacketLoss != 0 {
		t.Errorf("expected 0%% packet loss, got %.1f%%", res.PacketLoss)
	}
	if res.RttAvgMs < 0 {
		t.Errorf("expected non-negative RttAvgMs, got %.2f", res.RttAvgMs)
	}
	t.Logf("TCP Ping result: port=%d avg=%.2fms loss=%.1f%%", res.TCPPort, res.RttAvgMs, res.PacketLoss)
}

func TestRunTCPPingUnreachable(t *testing.T) {
	// Bind and immediately close to get an unused port
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	res := RunTCPPing(addr, nil, 2, 200*time.Millisecond)
	if res.Success {
		t.Fatalf("expected RunTCPPing to fail on closed port, but succeeded")
	}
	if res.PacketLoss != 100.0 {
		t.Errorf("expected 100%% packet loss, got %.1f%%", res.PacketLoss)
	}
}

func TestEvaluateIncidentSkipsICMPRateLimitedHosts(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := db.NewStore(tmpDir)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	defer store.Close()

	eng := NewEngine(&config.Config{}, store, nil)

	router := &PingResult{
		Target:     "192.168.50.1",
		TargetType: "router",
		RttAvgMs:   1.0,
		PacketLoss: 0,
		Success:    true,
	}
	wan := &PingResult{
		Target:          "8.8.8.8",
		TargetType:      "dns",
		RttAvgMs:        4.2,
		PacketLoss:      0,
		Success:         true,
		TCPVerified:     true,
		TCPPort:         443,
		TCPRttMs:        4.2,
		ICMPRateLimited: true,
	}
	results := []PingResult{*router, *wan}

	eng.evaluateIncident(results, router, wan)

	if eng.activeIncident != nil {
		t.Fatalf("expected no active incident when host is only ICMP rate-limited, got: %+v", eng.activeIncident)
	}
}
