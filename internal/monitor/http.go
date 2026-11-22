package monitor

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"netprobe/internal/db"
)

type HTTPResult struct {
	URL        string
	StatusCode int
	DurationMs float64
	Success    bool
	Error      string
}

// Shared connection-pooled HTTP transport and client to prevent goroutine and socket leaks
var sharedHTTPTransport = &http.Transport{
	Proxy: http.ProxyFromEnvironment,
	DialContext: (&net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}).DialContext,
	ForceAttemptHTTP2:     true,
	MaxIdleConns:          20,
	MaxIdleConnsPerHost:   5,
	IdleConnTimeout:       30 * time.Second,
	TLSHandshakeTimeout:   5 * time.Second,
	ResponseHeaderTimeout: 5 * time.Second,
	ExpectContinueTimeout: 1 * time.Second,
}

var sharedHTTPClient = &http.Client{
	Transport: sharedHTTPTransport,
	Timeout:   10 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return http.ErrUseLastResponse
		}
		return nil
	},
}

func RunHTTPCheck(targetURL string, timeout time.Duration) HTTPResult {
	start := time.Now()
	res := HTTPResult{
		URL: targetURL,
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("User-Agent", "NetProbe/1.0 (+network-health-monitor)")

	resp, err := sharedHTTPClient.Do(req)
	duration := time.Since(start)
	res.DurationMs = float64(duration.Microseconds()) / 1000.0

	if err != nil {
		res.Success = false
		res.Error = err.Error()
		return res
	}

	// Always ensure body is drained up to 64KB and closed immediately to reuse TCP connection
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()

	res.StatusCode = resp.StatusCode
	res.Success = (resp.StatusCode >= 200 && resp.StatusCode < 400)
	return res
}

func (res HTTPResult) ToSample() db.HTTPSample {
	return db.HTTPSample{
		Timestamp:  time.Now(),
		URL:        res.URL,
		StatusCode: res.StatusCode,
		DurationMs: res.DurationMs,
		Success:    res.Success,
		Error:      res.Error,
	}
}

func (res HTTPResult) String() string {
	if !res.Success {
		return fmt.Sprintf("HTTP %s: FAILED (status=%d, err=%s) in %.1fms", res.URL, res.StatusCode, res.Error, res.DurationMs)
	}
	return fmt.Sprintf("HTTP %s: %d OK in %.1fms", res.URL, res.StatusCode, res.DurationMs)
}
