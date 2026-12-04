package monitor

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRunHTTPCheckPhaseTiming(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(15 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	res := RunHTTPCheck(srv.URL, 5*time.Second)
	if !res.Success {
		t.Fatalf("expected RunHTTPCheck success, got err=%s status=%d", res.Error, res.StatusCode)
	}
	if res.StatusCode != http.StatusOK {
		t.Errorf("expected status 200, got %d", res.StatusCode)
	}
	if res.DurationMs < 10.0 {
		t.Errorf("expected DurationMs >= 10ms, got %.2f", res.DurationMs)
	}
	if res.TTFBMs <= 0 {
		t.Errorf("expected TTFBMs > 0, got %.2f", res.TTFBMs)
	}
	if res.TCPConnectMs < 0 {
		t.Errorf("expected TCPConnectMs >= 0, got %.2f", res.TCPConnectMs)
	}
	t.Logf("HTTP check result: %s", res.String())
}

func TestHTTPResultToSampleMapping(t *testing.T) {
	res := HTTPResult{
		URL:            "https://example.com",
		StatusCode:     200,
		DurationMs:     120.5,
		DNSMs:          12.3,
		TCPConnectMs:   18.4,
		TLSHandshakeMs: 34.1,
		TTFBMs:         55.7,
		Success:        true,
	}

	sample := res.ToSample()
	if sample.URL != res.URL || sample.StatusCode != 200 || !sample.Success {
		t.Fatalf("unexpected base sample fields: %+v", sample)
	}
	if sample.DNSMs != 12.3 || sample.TCPConnectMs != 18.4 || sample.TLSHandshakeMs != 34.1 || sample.TTFBMs != 55.7 {
		t.Errorf("phase timings not mapped properly: %+v", sample)
	}
}
