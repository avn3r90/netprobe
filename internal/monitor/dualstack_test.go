package monitor

import (
	"testing"

	"netprobe/internal/db"
)

func TestEvaluateDualStackVerdicts(t *testing.T) {
	// 1. IPv4-only host
	res := EvaluateDualStack(false, true, 4.2, true, 45.0, true, false, 0, false, 0, true)
	if res.Verdict != "IPV4_ONLY_HOST" || !res.IPv4OK || res.IPv6OK {
		t.Errorf("expected IPV4_ONLY_HOST, got %+v", res)
	}

	// 2. Dual-Stack OK
	res = EvaluateDualStack(true, true, 4.2, true, 45.0, true, true, 5.1, true, 48.0, true)
	if res.Verdict != "DUAL_STACK_OK" || !res.IPv4OK || !res.IPv6OK {
		t.Errorf("expected DUAL_STACK_OK, got %+v", res)
	}

	// 3. IPv6 Hanging (Blackhole)
	res = EvaluateDualStack(true, true, 4.2, true, 45.0, true, false, 0, false, 0, true)
	if res.Verdict != "IPV6_HANGING" || !res.IPv4OK || res.IPv6OK {
		t.Errorf("expected IPV6_HANGING, got %+v", res)
	}

	// 4. IPv4 Degraded, IPv6 OK
	res = EvaluateDualStack(true, false, 0, false, 0, false, true, 5.5, true, 50.0, true)
	if res.Verdict != "IPV4_DEGRADED_IPV6_OK" || res.IPv4OK || !res.IPv6OK {
		t.Errorf("expected IPV4_DEGRADED_IPV6_OK, got %+v", res)
	}

	// 5. Both down
	res = EvaluateDualStack(true, false, 0, false, 0, false, false, 0, false, 0, false)
	if res.Verdict != "BOTH_DOWN" || res.IPv4OK || res.IPv6OK {
		t.Errorf("expected BOTH_DOWN, got %+v", res)
	}
}

func TestDualStackSamplePersistence(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := db.NewStore(tmpDir)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	defer store.Close()

	res := EvaluateDualStack(true, true, 3.8, true, 40.0, true, false, 0, false, 0, true)
	if err := store.SaveDualStackSample(res.ToSample()); err != nil {
		t.Fatalf("SaveDualStackSample failed: %v", err)
	}

	got, err := store.GetLatestDualStackSample()
	if err != nil {
		t.Fatalf("GetLatestDualStackSample failed: %v", err)
	}
	if got.Verdict != "IPV6_HANGING" || !got.IPv6Configured || !got.IPv4OK || got.IPv6OK {
		t.Errorf("unexpected persisted DualStackSample: %+v", got)
	}
}

func TestDNSResultRecordTypeMapping(t *testing.T) {
	r4 := DNSResult{Domain: "google.com", Resolver: "8.8.8.8", RecordType: "A", DurationMs: 5.0, Success: true}
	r6 := DNSResult{Domain: "google.com", Resolver: "8.8.8.8", RecordType: "AAAA", DurationMs: 6.0, Success: true}
	if r4.ToSample().RecordType != "A" {
		t.Errorf("expected RecordType A, got %s", r4.ToSample().RecordType)
	}
	if r6.ToSample().RecordType != "AAAA" {
		t.Errorf("expected RecordType AAAA, got %s", r6.ToSample().RecordType)
	}
}
