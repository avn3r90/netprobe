package monitor

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSpeedtestRunnerInitialization(t *testing.T) {
	runner := NewSpeedtestRunner()
	if runner == nil {
		t.Fatal("expected non-nil runner")
	}
	if runner.IsRunning() {
		t.Errorf("expected isRunning to be false initially")
	}
	if runner.httpClient == nil {
		t.Errorf("expected non-nil httpClient")
	}
}

func TestFastComJSONDecoding(t *testing.T) {
	sampleJSON := `{
		"client": {
			"ip": "194.15.122.104",
			"asn": "207156",
			"location": {"city": "Warsaw", "country": "PL"}
		},
		"targets": [
			{
				"name": "https://waw001.oca.nflxvideo.net/speedtest",
				"url": "https://waw001.oca.nflxvideo.net/speedtest?c=pl",
				"location": {"city": "Warsaw", "country": "PL"}
			}
		]
	}`

	var data fastComResponse
	err := json.NewDecoder(strings.NewReader(sampleJSON)).Decode(&data)
	if err != nil {
		t.Fatalf("failed to decode fast.com json: %v", err)
	}

	if data.Client.Location.City != "Warsaw" {
		t.Errorf("expected city Warsaw, got %s", data.Client.Location.City)
	}
	if len(data.Targets) != 1 {
		t.Fatalf("expected 1 target, got %d", len(data.Targets))
	}
	if !strings.Contains(data.Targets[0].URL, "nflxvideo.net") {
		t.Errorf("unexpected target URL: %s", data.Targets[0].URL)
	}
}

func TestSpeedtestCleanTemp(t *testing.T) {
	cleanSpeedtestTemp()
}
