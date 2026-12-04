package monitor

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"time"

	"netprobe/internal/db"
)

type HTTPResult struct {
	URL            string
	StatusCode     int
	DurationMs     float64
	DNSMs          float64
	TCPConnectMs   float64
	TLSHandshakeMs float64
	TTFBMs         float64
	Success        bool
	Error          string
}

// Cold-probe HTTP transport (DisableKeepAlives: true) ensures every check
// measures real DNS, TCP Connect, TLS Handshake, and TTFB without reusing stale sockets.
var coldHTTPTransport = &http.Transport{
	Proxy: http.ProxyFromEnvironment,
	DialContext: (&net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: -1,
	}).DialContext,
	DisableKeepAlives:     true,
	ForceAttemptHTTP2:     true,
	TLSHandshakeTimeout:   5 * time.Second,
	ResponseHeaderTimeout: 5 * time.Second,
	ExpectContinueTimeout: 1 * time.Second,
}

var coldHTTPClient = &http.Client{
	Transport: coldHTTPTransport,
	Timeout:   10 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return http.ErrUseLastResponse
		}
		return nil
	},
}

// RunHTTPCheckNetwork runs a cold HTTP/TLS probe forced over "tcp4" (IPv4) or "tcp6" (IPv6).
func RunHTTPCheckNetwork(targetURL string, network string, timeout time.Duration) HTTPResult {
	if network != "tcp4" && network != "tcp6" {
		return RunHTTPCheck(targetURL, timeout)
	}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second, KeepAlive: -1}
			return d.DialContext(ctx, network, addr)
		},
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	defer transport.CloseIdleConnections()
	return runHTTPWithClient(client, targetURL, timeout)
}

func RunHTTPCheck(targetURL string, timeout time.Duration) HTTPResult {
	return runHTTPWithClient(coldHTTPClient, targetURL, timeout)
}

func runHTTPWithClient(client *http.Client, targetURL string, timeout time.Duration) HTTPResult {
	start := time.Now()
	res := HTTPResult{
		URL: targetURL,
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var (
		mu                                             sync.Mutex
		dnsStart, connectStart, tlsStart, wroteReqTime time.Time
		dnsMs, tcpMs, tlsMs, ttfbMs                    float64
	)

	trace := &httptrace.ClientTrace{
		DNSStart: func(_ httptrace.DNSStartInfo) {
			mu.Lock()
			dnsStart = time.Now()
			mu.Unlock()
		},
		DNSDone: func(_ httptrace.DNSDoneInfo) {
			mu.Lock()
			if !dnsStart.IsZero() {
				dnsMs += float64(time.Since(dnsStart).Microseconds()) / 1000.0
				dnsStart = time.Time{}
			}
			mu.Unlock()
		},
		ConnectStart: func(_, _ string) {
			mu.Lock()
			if connectStart.IsZero() {
				connectStart = time.Now()
			}
			mu.Unlock()
		},
		ConnectDone: func(_, _ string, err error) {
			mu.Lock()
			if !connectStart.IsZero() && err == nil {
				tcpMs += float64(time.Since(connectStart).Microseconds()) / 1000.0
				connectStart = time.Time{}
			}
			mu.Unlock()
		},
		TLSHandshakeStart: func() {
			mu.Lock()
			tlsStart = time.Now()
			mu.Unlock()
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			mu.Lock()
			if !tlsStart.IsZero() && err == nil {
				tlsMs += float64(time.Since(tlsStart).Microseconds()) / 1000.0
				tlsStart = time.Time{}
			}
			mu.Unlock()
		},
		WroteRequest: func(_ httptrace.WroteRequestInfo) {
			mu.Lock()
			wroteReqTime = time.Now()
			mu.Unlock()
		},
		GotFirstResponseByte: func() {
			mu.Lock()
			if !wroteReqTime.IsZero() {
				ttfbMs = float64(time.Since(wroteReqTime).Microseconds()) / 1000.0
			} else {
				ttfbMs = float64(time.Since(start).Microseconds()) / 1000.0
			}
			mu.Unlock()
		},
	}

	reqCtx := httptrace.WithClientTrace(ctx, trace)
	req, err := http.NewRequestWithContext(reqCtx, "GET", targetURL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("User-Agent", "NetProbe/1.0 (+network-health-monitor)")

	resp, err := client.Do(req)
	duration := time.Since(start)
	res.DurationMs = float64(duration.Microseconds()) / 1000.0

	mu.Lock()
	res.DNSMs = dnsMs
	res.TCPConnectMs = tcpMs
	res.TLSHandshakeMs = tlsMs
	res.TTFBMs = ttfbMs
	mu.Unlock()

	if err != nil {
		res.Success = false
		res.Error = err.Error()
		return res
	}

	// Drain up to 64KB and close immediately to release the socket cleanly
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()

	res.StatusCode = resp.StatusCode
	res.Success = (resp.StatusCode >= 200 && resp.StatusCode < 400)
	return res
}

func (res HTTPResult) ToSample() db.HTTPSample {
	return db.HTTPSample{
		Timestamp:      time.Now(),
		URL:            res.URL,
		StatusCode:     res.StatusCode,
		DurationMs:     res.DurationMs,
		DNSMs:          res.DNSMs,
		TCPConnectMs:   res.TCPConnectMs,
		TLSHandshakeMs: res.TLSHandshakeMs,
		TTFBMs:         res.TTFBMs,
		Success:        res.Success,
		Error:          res.Error,
	}
}

func (res HTTPResult) String() string {
	if !res.Success {
		return fmt.Sprintf("HTTP %s: FAILED (status=%d, err=%s) in %.1fms (DNS=%.1fms TCP=%.1fms TLS=%.1fms TTFB=%.1fms)",
			res.URL, res.StatusCode, res.Error, res.DurationMs, res.DNSMs, res.TCPConnectMs, res.TLSHandshakeMs, res.TTFBMs)
	}
	return fmt.Sprintf("HTTP %s: %d OK in %.1fms (DNS=%.1fms TCP=%.1fms TLS=%.1fms TTFB=%.1fms)",
		res.URL, res.StatusCode, res.DurationMs, res.DNSMs, res.TCPConnectMs, res.TLSHandshakeMs, res.TTFBMs)
}
