package monitor

import (
	"net"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
	"netprobe/internal/db"
)

func TestIsBogonOrPrivateIP(t *testing.T) {
	cases := []struct {
		ip       string
		expected bool
	}{
		{"192.168.1.1", true},
		{"10.0.0.1", true},
		{"172.16.5.4", true},
		{"127.0.0.1", true},
		{"100.64.0.1", true}, // CGNAT
		{"8.8.8.8", false},
		{"1.1.1.1", false},
	}
	for _, c := range cases {
		if got := IsBogonOrPrivateIP(c.ip); got != c.expected {
			t.Errorf("IsBogonOrPrivateIP(%q) = %v, want %v", c.ip, got, c.expected)
		}
	}
}

func TestEvaluateDNSSecurityVerdicts(t *testing.T) {
	if r := EvaluateDNSSecurity(true, false, false); r.Verdict != "DNS_HEALTHY" || r.HijackDetected {
		t.Errorf("expected DNS_HEALTHY, got %+v", r)
	}
	if r := EvaluateDNSSecurity(false, false, false); r.Verdict != "DNSSEC_UNVERIFIED" || r.HijackDetected {
		t.Errorf("expected DNSSEC_UNVERIFIED, got %+v", r)
	}
	if r := EvaluateDNSSecurity(true, true, false); r.Verdict != "DNS_HIJACK_DETECTED" || !r.HijackDetected {
		t.Errorf("expected DNS_HIJACK_DETECTED, got %+v", r)
	}
	if r := EvaluateDNSSecurity(true, false, true); r.Verdict != "CAPTIVE_PORTAL_SUSPECTED" || !r.HijackDetected {
		t.Errorf("expected CAPTIVE_PORTAL_SUSPECTED, got %+v", r)
	}
}

func TestRunDNSWireCheckMockServer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen udp: %v", err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 2048)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(buf[:n])
		if err != nil {
			return
		}
		q, err := p.Question()
		if err != nil {
			return
		}

		respHdr := dnsmessage.Header{
			ID:                 hdr.ID,
			Response:           true,
			RecursionDesired:   hdr.RecursionDesired,
			RecursionAvailable: true,
			AuthenticData:      true,
			RCode:              dnsmessage.RCodeSuccess,
		}
		b := dnsmessage.NewBuilder(nil, respHdr)
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		_ = b.AResource(
			dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}},
		)
		out, _ := b.Finish()
		_, _ = pc.WriteTo(out, addr)
	}()

	res := RunDNSWireCheck("example.com", pc.LocalAddr().String(), dnsmessage.TypeA)
	if !res.Success {
		t.Fatalf("expected RunDNSWireCheck success, got err=%s rcode=%s", res.Error, res.RCode)
	}
	if res.RCode != "NOERROR" || !res.DNSSEC {
		t.Errorf("expected RCode=NOERROR and DNSSEC=true, got RCode=%s DNSSEC=%v", res.RCode, res.DNSSEC)
	}
	if len(res.ResolvedIPs) != 1 || res.ResolvedIPs[0] != "93.184.216.34" {
		t.Errorf("unexpected resolved IPs: %v", res.ResolvedIPs)
	}
}

func TestDNSSecurityAuditPersistence(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := db.NewStore(tmpDir)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	defer store.Close()

	audit := EvaluateDNSSecurity(true, false, false).ToSample()
	if err := store.SaveDNSSecurityAudit(audit); err != nil {
		t.Fatalf("SaveDNSSecurityAudit failed: %v", err)
	}

	got, err := store.GetLatestDNSSecurityAudit()
	if err != nil {
		t.Fatalf("GetLatestDNSSecurityAudit failed: %v", err)
	}
	if got.Verdict != "DNS_HEALTHY" || !got.DNSSECSupported || got.HijackDetected {
		t.Errorf("unexpected persisted DNSSecurityAudit: %+v", got)
	}
}
