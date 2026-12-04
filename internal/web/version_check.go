package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const defaultGitHubRepo = "avn3r90/netprobe"

type VersionCheckResult struct {
	CurrentVersion  string    `json:"current_version"`
	LatestVersion   string    `json:"latest_version"`
	UpdateAvailable bool      `json:"update_available"`
	ReleaseURL      string    `json:"release_url"`
	ReleaseName     string    `json:"release_name,omitempty"`
	CheckedAt       time.Time `json:"checked_at"`
	Error           string    `json:"error,omitempty"`
}

type VersionChecker struct {
	currentVersion string
	apiBaseURL     string
	repo           string
	httpClient     *http.Client

	mu          sync.Mutex
	cached      *VersionCheckResult
	lastChecked time.Time
	cacheTTL    time.Duration
}

func NewVersionChecker(currentVersion string) *VersionChecker {
	return &VersionChecker{
		currentVersion: strings.TrimPrefix(strings.TrimSpace(currentVersion), "v"),
		apiBaseURL:     "https://api.github.com",
		repo:           defaultGitHubRepo,
		httpClient: &http.Client{
			Timeout: 4 * time.Second,
			Transport: &http.Transport{
				DisableKeepAlives: true,
			},
		},
		cacheTTL: 1 * time.Hour,
	}
}

func (vc *VersionChecker) Check() VersionCheckResult {
	vc.mu.Lock()
	if vc.cached != nil && time.Since(vc.lastChecked) < vc.cacheTTL {
		cp := *vc.cached
		vc.mu.Unlock()
		return cp
	}
	vc.mu.Unlock()

	res := vc.fetchLatestFromGitHub()

	vc.mu.Lock()
	if res.Error == "" {
		vc.cached = &res
		vc.lastChecked = time.Now()
	}
	vc.mu.Unlock()

	return res
}

func (vc *VersionChecker) fetchLatestFromGitHub() VersionCheckResult {
	res := VersionCheckResult{
		CurrentVersion: vc.currentVersion,
		LatestVersion:  vc.currentVersion,
		ReleaseURL:     fmt.Sprintf("https://github.com/%s/releases", vc.repo),
		CheckedAt:      time.Now(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	// 1. Try /releases/latest first
	relURL := fmt.Sprintf("%s/repos/%s/releases/latest", vc.apiBaseURL, vc.repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, relURL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "NetProbe-UpdateChecker/1.0")

	resp, err := vc.httpClient.Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		var rel struct {
			TagName string `json:"tag_name"`
			Name    string `json:"name"`
			HTMLURL string `json:"html_url"`
		}
		if err := json.Unmarshal(bodyBytes, &rel); err == nil && rel.TagName != "" {
			latest := strings.TrimPrefix(strings.TrimSpace(rel.TagName), "v")
			res.LatestVersion = latest
			res.ReleaseName = rel.Name
			if rel.HTMLURL != "" {
				res.ReleaseURL = rel.HTMLURL
			}
			res.UpdateAvailable = CompareSemver(latest, vc.currentVersion) > 0
			return res
		}
	}

	// 2. Fallback to /tags?per_page=1 if no GitHub Release exists yet
	tagsURL := fmt.Sprintf("%s/repos/%s/tags?per_page=1", vc.apiBaseURL, vc.repo)
	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, tagsURL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req2.Header.Set("Accept", "application/vnd.github+json")
	req2.Header.Set("User-Agent", "NetProbe-UpdateChecker/1.0")

	resp2, err := vc.httpClient.Do(req2)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	bodyBytes2, _ := io.ReadAll(io.LimitReader(resp2.Body, 64*1024))
	_ = resp2.Body.Close()

	if resp2.StatusCode == http.StatusOK {
		var tags []struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(bodyBytes2, &tags); err == nil && len(tags) > 0 && tags[0].Name != "" {
			latest := strings.TrimPrefix(strings.TrimSpace(tags[0].Name), "v")
			res.LatestVersion = latest
			res.ReleaseURL = fmt.Sprintf("https://github.com/%s/releases/tag/%s", vc.repo, tags[0].Name)
			res.UpdateAvailable = CompareSemver(latest, vc.currentVersion) > 0
			return res
		}
	}

	res.Error = fmt.Sprintf("GitHub API status %d", resp.StatusCode)
	return res
}

// CompareSemver compares two semantic version strings (e.g. "0.11.0" vs "0.10.1").
// Returns 1 if a > b, -1 if a < b, 0 if equal.
func CompareSemver(a, b string) int {
	pa := parseSemverParts(a)
	pb := parseSemverParts(b)
	for i := 0; i < 3; i++ {
		if pa[i] > pb[i] {
			return 1
		}
		if pa[i] < pb[i] {
			return -1
		}
	}
	return 0
}

func parseSemverParts(v string) [3]int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if idx := strings.IndexAny(v, "-+"); idx != -1 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	var out [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		if n, err := strconv.Atoi(parts[i]); err == nil {
			out[i] = n
		}
	}
	return out
}
