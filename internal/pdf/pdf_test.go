package pdf

import (
	"os"
	"testing"
	"time"

	"netprobe/internal/config"
	"netprobe/internal/db"
	"netprobe/internal/geo"
)

func TestGenerateAuditReportPDF(t *testing.T) {
	audit := &db.AuditRun{
		ID:                    1,
		Timestamp:             time.Now(),
		Reason:                "Audyt testowy",
		AvgPingMs:             12.4,
		MinPingMs:             9.2,
		MaxPingMs:             18.1,
		JitterMs:              1.2,
		PacketLoss:            0.0,
		MOSScore:              4.41,
		MOSQuality:            "KRYSTALICZNA (Idealny VoIP/E-sport)",
		DownloadMbps:          289.4,
		UploadMbps:            49.1,
		SLARealizationPercent: 96.5,
		BufferbloatGrade:      "A",
		BufferbloatIdleRtt:    11.2,
		BufferbloatDlDelta:    3.5,
		BufferbloatUlDelta:    5.1,
		FastestDNS:            "Google DNS (8.8.8.8)",
		FastestDNSMs:          8.4,
		MTRTarget:             "8.8.8.8",
		MTRHopsCount:          9,
		MTRMaxLoss:            0.0,
		MTRWorstHop:           0,
		OverallStatus:         "OPTYMALNE (Zgodne z umową)",
		Summary:               "Download 289.4 Mbps, Upload 49.1 Mbps. Ping: 12.4ms, Jitter: 1.2ms. MOS 4.41.",
	}

	geoInfo := &geo.Info{
		PublicIP: "89.64.12.34",
		ISP:      "Orange Polska S.A.",
		City:     "Warszawa",
		Country:  "Polska",
	}

	cfg := &config.Config{
		RouterIP: "192.168.1.1",
	}

	data, err := GenerateAuditReportPDF(audit, geoInfo, cfg, 300, 50)
	if err != nil {
		t.Fatalf("GenerateAuditReportPDF failed: %v", err)
	}
	if len(data) < 1000 {
		t.Fatalf("PDF byte slice suspiciously short: %d bytes", len(data))
	}
}

func TestGenerateHistoryReportPDF(t *testing.T) {
	audits := []db.AuditRun{
		{
			ID:                    1,
			Timestamp:             time.Now().Add(-1 * time.Hour),
			Reason:                "Cykl 15 min",
			AvgPingMs:             14.2,
			MOSScore:              4.38,
			MOSQuality:            "KRYSTALICZNA",
			DownloadMbps:          285.0,
			UploadMbps:            48.0,
			SLARealizationPercent: 95.0,
			BufferbloatGrade:      "A",
			FastestDNS:            "Google DNS (8.8.8.8)",
			OverallStatus:         "OPTYMALNE",
		},
	}

	incidents := []db.Incident{
		{
			ID:              1,
			StartTime:       time.Now().Add(-2 * time.Hour),
			DurationSeconds: 120,
			IncidentType:    "PACKET_LOSS",
			IncidentClass:   "PERSISTENT",
			RootCause:       "ISP_WAN",
			Description:     "Utrata pakietów na węźle operatora",
		},
	}

	summary := &db.SummaryStats{
		TotalSamples:       500,
		AvgPingMs:          13.1,
		AvgJitterMs:        1.1,
		AvgPacketLoss:      0.1,
		UptimePercent:      99.85,
		TotalOutageSeconds: 120,
		MOSScore:           4.39,
		MOSQuality:         "KRYSTALICZNA",
	}

	geoInfo := &geo.Info{
		PublicIP: "89.64.12.34",
		ISP:      "Orange Polska S.A.",
		City:     "Warszawa",
		Country:  "Polska",
	}

	cfg := &config.Config{
		RouterIP: "192.168.1.1",
	}

	data, err := GenerateHistoryReportPDF(audits, incidents, nil, nil, summary, geoInfo, cfg, 300, 50, 1)
	if err != nil {
		t.Fatalf("GenerateHistoryReportPDF failed: %v", err)
	}
	if len(data) < 1000 {
		t.Fatalf("History PDF byte slice suspiciously short: %d bytes", len(data))
	}
	_ = os.WriteFile("C:/Users/avn3r/.gemini/antigravity/brain/abbaf5ef-a926-4d0d-8382-52ae153b5bf3/sample_history_fixed.pdf", data, 0644)
}

func TestGenerateAuditReportPDF_UserCase(t *testing.T) {
	audit := &db.AuditRun{
		ID:                    1,
		Timestamp:             time.Now(),
		Reason:                "Na zadanie uzytkownika (z interfejsu Web)",
		AvgPingMs:             2.5,
		MinPingMs:             2.1,
		MaxPingMs:             3.2,
		JitterMs:              0.3,
		PacketLoss:            0.0,
		MOSScore:              4.41,
		MOSQuality:            "KRYSTALICZNA",
		DownloadMbps:          577.6,
		UploadMbps:            404.6,
		SLARealizationPercent: 96.3,
		BufferbloatGrade:      "B",
		BufferbloatIdleRtt:    3.0,
		BufferbloatDlDelta:    23.0,
		BufferbloatUlDelta:    0.0,
		FastestDNS:            "Google DNS (8.8.8.8)",
		FastestDNSMs:          2.8,
		MTRTarget:             "8.8.8.8",
		MTRHopsCount:          9,
		MTRMaxLoss:            0.0,
		MTRWorstHop:           0,
		OverallStatus:         "OPTYMALNE (Zgodne z umową)",
		Summary:               "Download: 577.6 Mbps (96.3% SLA), Upload: 404.6 Mbps. Ping: 2.5ms.",
	}

	geoInfo := &geo.Info{
		PublicIP: "194.15.122.104",
		ISP:      "LAITO Sp. z o.o.",
		City:     "Warsaw",
		Country:  "PL",
	}

	cfg := &config.Config{
		RouterIP: "192.168.50.1",
	}

	data, err := GenerateAuditReportPDF(audit, geoInfo, cfg, 600, 200)
	if err != nil {
		t.Fatalf("GenerateAuditReportPDF failed: %v", err)
	}
	if len(data) < 5000 {
		t.Fatalf("PDF unexpectedly small: %d bytes", len(data))
	}

	_ = os.WriteFile("C:/Users/avn3r/.gemini/antigravity/brain/abbaf5ef-a926-4d0d-8382-52ae153b5bf3/sample_audit_fixed.pdf", data, 0644)
}

func TestGenerateEventsReportPDF(t *testing.T) {
	now := time.Now()
	incidents := []db.Incident{
		{
			ID:              1,
			StartTime:       now.Add(-2 * time.Hour),
			DurationSeconds: 20,
			IncidentType:    "SPEED_DEGRADATION",
			IncidentClass:   "PERSISTENT",
			RootCause:       "ISP_WAN",
			Description:     "Przepustowość pobierania drastycznie spadła do 18.9 Mbps (6.3% SLA).",
			IsActive:        false,
		},
		{
			ID:              2,
			StartTime:       now.Add(-1 * time.Hour),
			DurationSeconds: 182,
			IncidentType:    "PACKET_LOSS",
			IncidentClass:   "PERSISTENT",
			RootCause:       "ISP_WAN",
			Description:     "Wykryto stratę pakietów 50.0% na węzłach zewnętrznych 8.8.8.8, 9.9.9.9.",
			IsActive:        false,
		},
		{
			ID:              3,
			StartTime:       now.Add(-30 * time.Minute),
			DurationSeconds: 25,
			IncidentType:    "HIGH_LATENCY",
			IncidentClass:   "TRANSIENT",
			RootCause:       "ISP_WAN",
			Description:     "Drastyczny skok opóźnień: 8.8.8.8 (120ms).",
			IsActive:        false,
		},
		{
			ID:              4,
			StartTime:       now.Add(-5 * time.Minute),
			DurationSeconds: 0,
			IncidentType:    "OUTAGE",
			IncidentClass:   "PERSISTENT",
			RootCause:       "ISP_WAN",
			Description:     "Całkowity brak wyjścia na świat.",
			IsActive:        true,
		},
	}

	summary := &db.SummaryStats{
		TotalSamples:       1420,
		AvgPingMs:          14.2,
		AvgPacketLoss:      0.45,
		UptimePercent:      99.78,
		TotalOutageSeconds: 377,
		OutageIncidents:    2,
	}

	geoInfo := &geo.Info{
		PublicIP: "194.15.122.104",
		ISP:      "LAITO Sp. z o.o.",
		City:     "Warszawa",
		Country:  "PL",
	}

	cfg := &config.Config{
		RouterIP: "192.168.50.1",
	}

	pdfBytes, err := GenerateEventsReportPDF(incidents, summary, geoInfo, cfg, 300, 50, "all", "", 1)
	if err != nil {
		t.Fatalf("GenerateEventsReportPDF failed: %v", err)
	}
	if len(pdfBytes) < 3000 {
		t.Fatalf("Events PDF too small: %d bytes", len(pdfBytes))
	}

	_ = os.WriteFile("C:/Users/avn3r/.gemini/antigravity/brain/abbaf5ef-a926-4d0d-8382-52ae153b5bf3/sample_events_fixed.pdf", pdfBytes, 0644)
}
