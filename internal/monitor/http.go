package monitor

import (
	"context"
	"fmt"
	"io"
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

	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	resp, err := client.Do(req)
	duration := time.Since(start)
	res.DurationMs = float64(duration.Microseconds()) / 1000.0

	if err != nil {
		res.Success = false
		res.Error = err.Error()
		return res
	}
	// Drain response body immediately to discard to ensure no disk or memory leak
	_, _ = io.Copy(io.Discard, resp.Body)
	defer resp.Body.Close()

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
