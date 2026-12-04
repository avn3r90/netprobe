package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"netprobe/internal/db"
)

type AlertEvent struct {
	Type      string    `json:"event"`
	Severity  string    `json:"severity"` // "critical", "warning", "resolved", "info"
	Title     string    `json:"title"`
	Message   string    `json:"message"`
	Timestamp time.Time `json:"timestamp"`
}

// AlertManager dispatches push notifications to ntfy, Discord, Slack, Telegram, or generic webhooks
// with per-event-type cooldown hysteresis to prevent alert storms on transient micro-spikes.
type AlertManager struct {
	store      *db.Store
	httpClient *http.Client

	mu       sync.Mutex
	lastSent map[string]time.Time
}

func NewAlertManager(store *db.Store) *AlertManager {
	return &AlertManager{
		store: store,
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DisableKeepAlives: true,
			},
		},
		lastSent: make(map[string]time.Time),
	}
}

// DetectWebhookProvider determines the target provider from explicit config or URL pattern.
func DetectWebhookProvider(rawURL, explicit string) string {
	exp := strings.ToLower(strings.TrimSpace(explicit))
	if exp != "" && exp != "auto" {
		return exp
	}
	lower := strings.ToLower(rawURL)
	switch {
	case strings.Contains(lower, "discord.com/api/webhooks") || strings.Contains(lower, "discordapp.com/api/webhooks"):
		return "discord"
	case strings.Contains(lower, "hooks.slack.com"):
		return "slack"
	case strings.Contains(lower, "api.telegram.org"):
		return "telegram"
	case strings.Contains(lower, "ntfy.sh") || strings.Contains(lower, "/ntfy"):
		return "ntfy"
	default:
		return "generic"
	}
}

// BuildWebhookRequest constructs the HTTP endpoint, headers, and payload for the given provider.
func BuildWebhookRequest(provider, rawURL string, evt AlertEvent) (targetURL string, headers map[string]string, body []byte, err error) {
	headers = map[string]string{
		"User-Agent": "NetProbe-Alerter/1.0",
	}
	targetURL = rawURL

	switch provider {
	case "discord":
		color := 3447003 // blue
		switch evt.Severity {
		case "critical":
			color = 15158332 // red
		case "warning":
			color = 15105570 // orange
		case "resolved":
			color = 3066993 // green
		}
		payload := map[string]interface{}{
			"username": "NetProbe NOC",
			"embeds": []map[string]interface{}{
				{
					"title":       evt.Title,
					"description": evt.Message,
					"color":       color,
					"timestamp":   evt.Timestamp.Format(time.RFC3339),
				},
			},
		}
		headers["Content-Type"] = "application/json"
		body, err = json.Marshal(payload)

	case "slack":
		icon := ":information_source:"
		switch evt.Severity {
		case "critical":
			icon = ":rotating_light:"
		case "warning":
			icon = ":warning:"
		case "resolved":
			icon = ":white_check_mark:"
		}
		payload := map[string]interface{}{
			"text": fmt.Sprintf("%s *%s*\n%s", icon, evt.Title, evt.Message),
		}
		headers["Content-Type"] = "application/json"
		body, err = json.Marshal(payload)

	case "telegram":
		u, parseErr := url.Parse(rawURL)
		if parseErr != nil {
			return "", nil, nil, parseErr
		}
		q := u.Query()
		chatID := q.Get("chat_id")
		q.Del("chat_id")
		u.RawQuery = q.Encode()
		targetURL = u.String()

		payload := map[string]interface{}{
			"chat_id": chatID,
			"text":    fmt.Sprintf("*%s*\n%s", evt.Title, evt.Message),
		}
		headers["Content-Type"] = "application/json"
		body, err = json.Marshal(payload)

	case "ntfy":
		priority := "default"
		tags := "satellite"
		switch evt.Severity {
		case "critical":
			priority = "high"
			tags = "rotating_light"
		case "warning":
			priority = "default"
			tags = "warning"
		case "resolved":
			priority = "low"
			tags = "white_check_mark"
		}
		headers["Content-Type"] = "text/plain; charset=utf-8"
		headers["Title"] = evt.Title
		headers["Priority"] = priority
		headers["Tags"] = tags
		body = []byte(evt.Message)

	default: // generic JSON webhook
		headers["Content-Type"] = "application/json"
		body, err = json.Marshal(evt)
	}

	return targetURL, headers, body, err
}

func (a *AlertManager) resolveConfig() (enabled bool, webhookURL string, webhookType string, cooldown time.Duration) {
	cooldown = 120 * time.Second

	if a.store != nil {
		webhookURL = strings.TrimSpace(a.store.GetSetting("webhook_url", ""))
		webhookType = a.store.GetSetting("webhook_type", "auto")
		enabled = a.store.GetSetting("webhook_enabled", "0") == "1"
		if cdStr := a.store.GetSetting("webhook_cooldown_sec", "120"); cdStr != "" {
			if sec, err := strconv.Atoi(cdStr); err == nil && sec >= 0 {
				cooldown = time.Duration(sec) * time.Second
			}
		}
	}

	if webhookURL == "" {
		if envURL := strings.TrimSpace(os.Getenv("WEBHOOK_URL")); envURL != "" {
			webhookURL = envURL
			enabled = true
		}
	}
	if webhookType == "" {
		webhookType = "auto"
	}
	return enabled, webhookURL, webhookType, cooldown
}

// NotifyAsync dispatches an alert asynchronously if webhooks are enabled and cooldown has elapsed.
func (a *AlertManager) NotifyAsync(evt AlertEvent) {
	enabled, webhookURL, webhookType, cooldown := a.resolveConfig()
	if !enabled || webhookURL == "" {
		return
	}

	if evt.Type != "TEST" && cooldown > 0 {
		a.mu.Lock()
		// Bound map size
		if len(a.lastSent) > 32 {
			for k, t := range a.lastSent {
				if time.Since(t) > cooldown {
					delete(a.lastSent, k)
				}
			}
		}
		if prev, ok := a.lastSent[evt.Type]; ok && time.Since(prev) < cooldown {
			a.mu.Unlock()
			log.Printf("[ALERTS] Pominięto powiadomienie %s (aktywny cooldown %v)", evt.Type, cooldown)
			return
		}
		a.lastSent[evt.Type] = time.Now()
		a.mu.Unlock()
	}

	go func() {
		if err := a.sendSync(webhookURL, webhookType, evt); err != nil {
			log.Printf("[ALERTS] Błąd wysyłania powiadomienia (%s): %v", evt.Type, err)
		} else {
			log.Printf("[ALERTS] Wysłano powiadomienie %s (%s)", evt.Type, DetectWebhookProvider(webhookURL, webhookType))
		}
	}()
}

// SendTest dispatches a synchronous test notification to verify webhook configuration.
func (a *AlertManager) SendTest() error {
	_, webhookURL, webhookType, _ := a.resolveConfig()
	if webhookURL == "" {
		return fmt.Errorf("brak skonfigurowanego adresu webhook_url (ustaw w Ustawieniach lub zmiennej WEBHOOK_URL)")
	}
	evt := AlertEvent{
		Type:      "TEST",
		Severity:  "info",
		Title:     "NetProbe NOC // Test powiadomień",
		Message:   "Połączenie webhook działa poprawnie. Alerty o awariach trwałych i spadkach przepustowości będą dostarczane na ten kanał.",
		Timestamp: time.Now(),
	}
	return a.sendSync(webhookURL, webhookType, evt)
}

func (a *AlertManager) sendSync(webhookURL, webhookType string, evt AlertEvent) error {
	provider := DetectWebhookProvider(webhookURL, webhookType)
	targetURL, headers, body, err := BuildWebhookRequest(provider, webhookURL, evt)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16*1024))
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}
