package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.11.0", "0.10.1", 1},
		{"v1.0.0", "0.10.1", 1},
		{"0.10.1", "0.10.1", 0},
		{"0.10.0", "0.10.1", -1},
		{"0.9.9", "0.10.0", -1},
	}
	for _, c := range cases {
		if got := CompareSemver(c.a, c.b); got != c.want {
			t.Errorf("CompareSemver(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestVersionCheckerGitHubRelease(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/avn3r90/netprobe/releases/latest" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tag_name":"v0.11.0","name":"NetProbe v0.11.0","html_url":"https://github.com/avn3r90/netprobe/releases/tag/v0.11.0"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	vc := NewVersionChecker("0.10.1")
	vc.apiBaseURL = srv.URL
	vc.cacheTTL = 10 * time.Minute

	res := vc.Check()
	if res.Error != "" {
		t.Fatalf("unexpected error: %s", res.Error)
	}
	if !res.UpdateAvailable || res.LatestVersion != "0.11.0" {
		t.Fatalf("expected UpdateAvailable=true and LatestVersion=0.11.0, got %+v", res)
	}
}
