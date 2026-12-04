package monitor

import (
	"net"
	"testing"
	"time"

	"netprobe/internal/config"
	"netprobe/internal/db"
)

func TestRunUDPJitterProbeEchoServer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen udp: %v", err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()

	res := RunUDPJitterProbe(pc.LocalAddr().String(), 10, 10*time.Millisecond)
	if res.PacketsReceived != 10 || res.PacketLossPercent != 0 {
		t.Fatalf("expected 10/10 UDP packets received, got %+v", res)
	}
	if res.OutOfOrderCount != 0 || res.MaxBurstLoss != 0 {
		t.Errorf("expected 0 OOO and 0 burst loss, got ooo=%d burst=%d", res.OutOfOrderCount, res.MaxBurstLoss)
	}
	t.Logf("UDP probe: %s", res.Summary())
}

func TestSNMPv2cEncodeDecode(t *testing.T) {
	req := encodeSNMPv2cGetRequest("public", 42, [][]int{{1, 3, 6, 1, 2, 1, 1, 3, 0}})
	if len(req) == 0 || req[0] != 0x30 {
		t.Fatalf("expected valid BER sequence")
	}

	// Construct minimal valid GetResponse-PDU for OID 1.3.6.1.2.1.1.3.0 = 12345
	vb := append(encodeBEROID([]int{1, 3, 6, 1, 2, 1, 1, 3, 0}), encodeTLV(0x43, []byte{0x30, 0x39})...) // TimeTicks 12345
	vbList := encodeTLV(0x30, encodeTLV(0x30, vb))
	pduBody := append(encodeBERInt(42), encodeBERInt(0)...)
	pduBody = append(pduBody, encodeBERInt(0)...)
	pduBody = append(pduBody, vbList...)
	pdu := encodeTLV(0xA2, pduBody)
	msgBody := append(encodeBERInt(1), encodeTLV(0x04, []byte("public"))...)
	msgBody = append(msgBody, pdu...)
	resp := encodeTLV(0x30, msgBody)

	vals, err := decodeSNMPv2cResponse(resp)
	if err != nil {
		t.Fatalf("decodeSNMPv2cResponse failed: %v", err)
	}
	if vals["1.3.6.1.2.1.1.3.0"] != 12345 {
		t.Errorf("expected 12345, got %d", vals["1.3.6.1.2.1.1.3.0"])
	}
}

func TestPublicIPChangeDetection(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := db.NewStore(tmpDir)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	defer store.Close()

	eng := NewEngine(&config.Config{}, store, nil)
	eng.checkPublicIPChange("198.51.100.10")
	eng.checkPublicIPChange("203.0.113.20")

	incidents, err := store.GetRecentIncidents(10, "all")
	if err != nil {
		t.Fatalf("GetRecentIncidents failed: %v", err)
	}
	found := false
	for _, inc := range incidents {
		if inc.IncidentType == "IP_CHANGE" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected IP_CHANGE incident in database, got %+v", incidents)
	}
}
