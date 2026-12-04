package monitor

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"netprobe/internal/db"
)

func TestDetectWebhookProvider(t *testing.T) {
	cases := []struct {
		url      string
		explicit string
		expected string
	}{
		{"https://discord.com/api/webhooks/123/abc", "auto", "discord"},
		{"https://hooks.slack.com/services/T00/B00/XXX", "auto", "slack"},
		{"https://api.telegram.org/bot123:ABC/sendMessage?chat_id=999", "auto", "telegram"},
		{"https://ntfy.sh/my-netprobe", "auto", "ntfy"},
		{"https://example.com/hook", "auto", "generic"},
		{"https://example.com/hook", "ntfy", "ntfy"},
	}
	for _, c := range cases {
		got := DetectWebhookProvider(c.url, c.explicit)
		if got != c.expected {
			t.Errorf("DetectWebhookProvider(%q, %q) = %q, want %q", c.url, c.explicit, got, c.expected)
		}
	}
}

func TestBuildWebhookRequestTelegramAndNtfy(t *testing.T) {
	evt := AlertEvent{
		Type:      "INCIDENT_PERSISTENT",
		Severity:  "critical",
		Title:     "Awaria #1",
		Message:   "Brak wyjścia na świat",
		Timestamp: time.Now(),
	}

	tgURL, tgHeaders, tgBody, err := BuildWebhookRequest("telegram", "https://api.telegram.org/bot123:XYZ/sendMessage?chat_id=-100123", evt)
	if err != nil {
		t.Fatalf("telegram build error: %v", err)
	}
	if strings.Contains(tgURL, "chat_id") {
		t.Errorf("expected chat_id stripped from Telegram URL, got %s", tgURL)
	}
	if tgHeaders["Content-Type"] != "application/json" || !strings.Contains(string(tgBody), "-100123") {
		t.Errorf("unexpected telegram payload: %s", string(tgBody))
	}

	_, ntfyHeaders, ntfyBody, err := BuildWebhookRequest("ntfy", "https://ntfy.sh/netprobe", evt)
	if err != nil {
		t.Fatalf("ntfy build error: %v", err)
	}
	if ntfyHeaders["Priority"] != "high" || ntfyHeaders["Title"] != "Awaria #1" || string(ntfyBody) != "Brak wyjścia na świat" {
		t.Errorf("unexpected ntfy headers/body: headers=%v body=%s", ntfyHeaders, string(ntfyBody))
	}
}

func TestAlertManagerCooldownHysteresis(t *testing.T) {
	var hitCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	store, err := db.NewStore(tmpDir)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	defer store.Close()

	_ = store.SetSetting("webhook_enabled", "1")
	_ = store.SetSetting("webhook_url", srv.URL)
	_ = store.SetSetting("webhook_cooldown_sec", "60")

	am := NewAlertManager(store)
	evt := AlertEvent{
		Type:      "INCIDENT_PERSISTENT",
		Severity:  "critical",
		Title:     "Test",
		Message:   "Test",
		Timestamp: time.Now(),
	}

	am.NotifyAsync(evt)
	am.NotifyAsync(evt) // Should be skipped due to 60s cooldown

	time.Sleep(150 * time.Millisecond)
	if got := hitCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 webhook delivery due to cooldown, got %d", got)
	}
}
