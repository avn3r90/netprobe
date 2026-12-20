package db

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
}

type PingSample struct {
	ID         int64     `json:"id"`
	Timestamp  time.Time `json:"timestamp"`
	Target     string    `json:"target"`
	TargetType string    `json:"target_type"` // "router", "nearest", "dns", "custom"
	RttMin     float64   `json:"rtt_min"`
	RttAvg     float64   `json:"rtt_avg"`
	RttMax     float64   `json:"rtt_max"`
	RttP50     float64   `json:"rtt_p50"`
	RttP95     float64   `json:"rtt_p95"`
	Jitter     float64   `json:"jitter"`
	PacketLoss float64   `json:"packet_loss"`
	Success    bool      `json:"success"`
}

type DNSSample struct {
	ID          int64     `json:"id"`
	Timestamp   time.Time `json:"timestamp"`
	Domain      string    `json:"domain"`
	Resolver    string    `json:"resolver"`
	RecordType  string    `json:"record_type"`
	DurationMs  float64   `json:"duration_ms"`
	Success     bool      `json:"success"`
	RCode       string    `json:"rcode"`
	DNSSEC      bool      `json:"dnssec"`
	ResolvedIPs string    `json:"resolved_ips"`
	Error       string    `json:"error"`
}

type DNSSecurityAudit struct {
	ID                     int64     `json:"id"`
	Timestamp              time.Time `json:"timestamp"`
	DNSSECSupported        bool      `json:"dnssec_supported"`
	NXDOMAINHijack         bool      `json:"nxdomain_hijack"`
	CaptivePortalSuspected bool      `json:"captive_portal_suspected"`
	HijackDetected         bool      `json:"hijack_detected"`
	Verdict                string    `json:"verdict"`
	Diagnosis              string    `json:"diagnosis"`
}

type HTTPSample struct {
	ID             int64     `json:"id"`
	Timestamp      time.Time `json:"timestamp"`
	URL            string    `json:"url"`
	StatusCode     int       `json:"status_code"`
	DurationMs     float64   `json:"duration_ms"`
	DNSMs          float64   `json:"dns_ms"`
	TCPConnectMs   float64   `json:"tcp_connect_ms"`
	TLSHandshakeMs float64   `json:"tls_handshake_ms"`
	TTFBMs         float64   `json:"ttfb_ms"`
	Success        bool      `json:"success"`
	Error          string    `json:"error"`
}

type PMTUDSample struct {
	ID                int64     `json:"id"`
	Timestamp         time.Time `json:"timestamp"`
	Target            string    `json:"target"`
	DetectedMTU       int       `json:"detected_mtu"`
	BaselineOK        bool      `json:"baseline_ok"`
	BlackholeDetected bool      `json:"blackhole_detected"`
	Status            string    `json:"status"`
	Diagnosis         string    `json:"diagnosis"`
	DetailsJSON       string    `json:"details_json,omitempty"`
}

type DualStackSample struct {
	ID             int64     `json:"id"`
	Timestamp      time.Time `json:"timestamp"`
	IPv6Configured bool      `json:"ipv6_configured"`
	IPv4OK         bool      `json:"ipv4_ok"`
	IPv4PingMs     float64   `json:"ipv4_ping_ms"`
	IPv4HTTPMs     float64   `json:"ipv4_http_ms"`
	IPv4DNSOk      bool      `json:"ipv4_dns_ok"`
	IPv6OK         bool      `json:"ipv6_ok"`
	IPv6PingMs     float64   `json:"ipv6_ping_ms"`
	IPv6HTTPMs     float64   `json:"ipv6_http_ms"`
	IPv6DNSOk      bool      `json:"ipv6_dns_ok"`
	Verdict        string    `json:"verdict"`
	Diagnosis      string    `json:"diagnosis"`
}

type SpeedtestSample struct {
	ID             int64     `json:"id"`
	Timestamp      time.Time `json:"timestamp"`
	ServerID       string    `json:"server_id"`
	ServerName     string    `json:"server_name"`
	ServerSponsor  string    `json:"server_sponsor"`
	ServerDistance float64   `json:"server_distance"`
	LatencyMs      float64   `json:"latency_ms"`
	DownloadMbps   float64   `json:"download_mbps"`
	UploadMbps            float64   `json:"upload_mbps"`
	Provider              string    `json:"provider"` // "ookla", "cloudflare", "fast"
	TrafficGuardStatus    string    `json:"traffic_guard_status"` // "CLEAR", "BUSY", "DISABLED"
	BackgroundTrafficMbps float64   `json:"background_traffic_mbps"`
}

type MTRRun struct {
	ID              int64     `json:"id"`
	Timestamp       time.Time `json:"timestamp"`
	Target          string    `json:"target"`
	TriggerReason   string    `json:"trigger_reason"`
	Summary         string    `json:"summary"`
	ASPath          string    `json:"as_path,omitempty"`
	ASPathHash      string    `json:"as_path_hash,omitempty"`
	RerouteDetected bool      `json:"reroute_detected,omitempty"`
	Hops            []MTRHop  `json:"hops,omitempty"`
}

type MTRHop struct {
	ID          int64   `json:"id"`
	RunID       int64   `json:"run_id"`
	HopNum      int     `json:"hop_num"`
	Host        string  `json:"host"`
	IP          string  `json:"ip"`
	ASN         string  `json:"asn,omitempty"`
	ASOrg       string  `json:"as_org,omitempty"`
	LossPercent float64 `json:"loss_percent"`
	Sent        int     `json:"sent"`
	AvgRtt      float64 `json:"avg_rtt"`
	BestRtt     float64 `json:"best_rtt"`
	WorstRtt    float64 `json:"worst_rtt"`
	StDev       float64 `json:"stdev"`
}

type Incident struct {
	ID              int64      `json:"id"`
	StartTime       time.Time  `json:"start_time"`
	EndTime         *time.Time `json:"end_time"`
	DurationSeconds int64      `json:"duration_seconds"`
	IncidentType    string     `json:"incident_type"` // "OUTAGE", "PACKET_LOSS", "HIGH_LATENCY", "DNS_FAILURE", "SPEED_DEGRADATION"
	IncidentClass   string     `json:"incident_class"` // "PERSISTENT" (>=60s), "TRANSIENT" (<60s)
	RootCause       string     `json:"root_cause"`    // "LOCAL_ROUTER", "ISP_WAN", "DNS_SERVER"
	Description     string     `json:"description"`
	IsActive        bool       `json:"is_active"`
}

type BufferbloatSample struct {
	ID             int64     `json:"id"`
	Timestamp      time.Time `json:"timestamp"`
	Grade          string    `json:"grade"` // A+, A, B, C, D, F
	IdleRtt        float64   `json:"idle_rtt"`
	DownloadRtt    float64   `json:"download_rtt"`
	DownloadDelta  float64   `json:"download_delta"`
	UploadRtt      float64   `json:"upload_rtt"`
	UploadDelta    float64   `json:"upload_delta"`
	DownloadMbps   float64   `json:"download_mbps"`
	UploadMbps     float64   `json:"upload_mbps"`
	Recommendation string    `json:"recommendation"`
}

type DNSResolverStats struct {
	Resolver      string  `json:"resolver"`
	Label         string  `json:"label"`
	AvgDurationMs float64 `json:"avg_duration_ms"`
	MinDurationMs float64 `json:"min_duration_ms"`
	MaxDurationMs float64 `json:"max_duration_ms"`
	TotalQueries  int     `json:"total_queries"`
	SuccessRate   float64 `json:"success_rate"`
	IsFastest     bool    `json:"is_fastest"`
}

type CustomTarget struct {
	ID        int64     `json:"id"`
	Host      string    `json:"host"`
	Label     string    `json:"label"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
}

type SummaryStats struct {
	TotalSamples        int64              `json:"total_samples"`
	AvgPingMs           float64            `json:"avg_ping_ms"`
	MinPingMs           float64            `json:"min_ping_ms"`
	MaxPingMs           float64            `json:"max_ping_ms"`
	AvgJitterMs         float64            `json:"avg_jitter_ms"`
	AvgPacketLoss       float64            `json:"avg_packet_loss"`
	TotalOutageSeconds  int64              `json:"total_outage_seconds"`
	OutageIncidents     int                `json:"outage_incidents"`
	DegradationCount    int                `json:"degradation_count"`
	UptimePercent       float64            `json:"uptime_percent"`
	LatestSpeedtest     *SpeedtestSample   `json:"latest_speedtest,omitempty"`
	AvgDNSDurationMs    float64            `json:"avg_dns_duration_ms"`
	LastPingAt          *time.Time         `json:"last_ping_at,omitempty"`
	LastDNSAt           *time.Time         `json:"last_dns_at,omitempty"`
	MOSScore            float64            `json:"mos_score"`
	MOSQuality          string             `json:"mos_quality"`
	MOSRating           float64            `json:"mos_rating"`
	BurstRatio          float64            `json:"burst_ratio"`
	LatestBufferbloat   *BufferbloatSample `json:"latest_bufferbloat,omitempty"`
}

type AuditRun struct {
	ID                    int64     `json:"id"`
	Timestamp             time.Time `json:"timestamp"`
	Reason                string    `json:"reason"`
	AvgPingMs             float64   `json:"avg_ping_ms"`
	MinPingMs             float64   `json:"min_ping_ms"`
	MaxPingMs             float64   `json:"max_ping_ms"`
	JitterMs              float64   `json:"jitter_ms"`
	PacketLoss            float64   `json:"packet_loss"`
	MOSScore              float64   `json:"mos_score"`
	MOSQuality            string    `json:"mos_quality"`
	DownloadMbps          float64   `json:"download_mbps"`
	UploadMbps            float64   `json:"upload_mbps"`
	SLARealizationPercent float64   `json:"sla_realization_percent"`
	BufferbloatGrade      string    `json:"bufferbloat_grade"`
	BufferbloatIdleRtt    float64   `json:"bufferbloat_idle_rtt"`
	BufferbloatDlDelta    float64   `json:"bufferbloat_dl_delta"`
	BufferbloatUlDelta    float64   `json:"bufferbloat_ul_delta"`
	FastestDNS            string    `json:"fastest_dns"`
	FastestDNSMs          float64   `json:"fastest_dns_ms"`
	MTRTarget             string    `json:"mtr_target"`
	MTRHopsCount          int       `json:"mtr_hops_count"`
	MTRMaxLoss            float64   `json:"mtr_max_loss"`
	MTRWorstHop           int       `json:"mtr_worst_hop"`
	OverallStatus         string    `json:"overall_status"`
	Summary               string    `json:"summary"`
	DetailsJSON           string    `json:"details_json,omitempty"`
}

type AuditDetails struct {
	PingSeries      []PingSeriesDetail `json:"ping_series,omitempty"`
	SpeedtestRuns   []SpeedRunDetail   `json:"speedtest_runs,omitempty"`
	BufferbloatRuns []BBRunDetail      `json:"bufferbloat_runs,omitempty"`
	DNSRuns         []DNSRunDetail     `json:"dns_runs,omitempty"`
	MTRRuns         []MTRRunDetail     `json:"mtr_runs,omitempty"`
}

type PingSeriesDetail struct {
	SeriesNum  int     `json:"series"`
	AvgRttMs   float64 `json:"avg_rtt_ms"`
	JitterMs   float64 `json:"jitter_ms"`
	PacketLoss float64 `json:"packet_loss"`
}

type SpeedRunDetail struct {
	RunNum       int     `json:"run"`
	DownloadMbps float64 `json:"download_mbps"`
	UploadMbps   float64 `json:"upload_mbps"`
}

type BBRunDetail struct {
	RunNum   int     `json:"run"`
	Grade    string  `json:"grade"`
	IdleRtt  float64 `json:"idle_rtt"`
	DlDelta  float64 `json:"dl_delta"`
	UlDelta  float64 `json:"ul_delta"`
}

type DNSRunDetail struct {
	Resolver string  `json:"resolver"`
	AvgMs    float64 `json:"avg_ms"`
}

type MTRRunDetail struct {
	RunNum     int     `json:"run"`
	Target     string  `json:"target"`
	HopsCount  int     `json:"hops_count"`
	TargetLoss float64 `json:"target_loss"`
	MaxHopLoss float64 `json:"max_hop_loss"`
	WorstHop   int     `json:"worst_hop"`
}

type SeriesPoint struct {
	Timestamp  string  `json:"time"`
	TargetType string  `json:"target_type"`
	Target     string  `json:"target"`
	RttMin     float64 `json:"rtt_min"`
	AvgRtt     float64 `json:"avg_rtt"`
	RttMax     float64 `json:"rtt_max"`
	RttP50     float64 `json:"rtt_p50"`
	RttP95     float64 `json:"rtt_p95"`
	PacketLoss float64 `json:"packet_loss"`
	Jitter     float64 `json:"jitter"`
}

func NewStore(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create data dir: %w", err)
	}

	dbPath := filepath.Join(dataDir, "netprobe.db")
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-2000)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open sqlite: %w", err)
	}

	// Bounded connection pooling for memory containment
	db.SetMaxOpenConns(5)
	db.SetMaxIdleConns(3)
	db.SetConnMaxLifetime(10 * time.Minute)

	store := &Store{db: db}
	if err := store.initSchema(); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to init schema: %w", err)
	}

	return store, nil
}

func (s *Store) Close() error {
	_, _ = s.db.Exec("PRAGMA optimize")
	_ = s.FlushAndTruncateWAL()
	return s.db.Close()
}

// CheckpointWAL triggers a passive SQLite WAL checkpoint to release disk/memory journal.
func (s *Store) CheckpointWAL() error {
	_, err := s.db.Exec("PRAGMA wal_checkpoint(PASSIVE)")
	return err
}

// FlushAndTruncateWAL flushes and truncates WAL journal completely.
func (s *Store) FlushAndTruncateWAL() error {
	_, err := s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	return err
}

func (s *Store) Ping() error {
	return s.db.Ping()
}

func (s *Store) initSchema() error {
	schema := `
	CREATE TABLE IF NOT EXISTS ping_samples (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME NOT NULL,
		target TEXT NOT NULL,
		target_type TEXT NOT NULL,
		rtt_min REAL NOT NULL,
		rtt_avg REAL NOT NULL,
		rtt_max REAL NOT NULL,
		rtt_p50 REAL DEFAULT 0,
		rtt_p95 REAL DEFAULT 0,
		jitter REAL NOT NULL,
		packet_loss REAL NOT NULL,
		success INTEGER NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_ping_samples_time ON ping_samples(timestamp);
	CREATE INDEX IF NOT EXISTS idx_ping_samples_target ON ping_samples(target_type, timestamp);

	CREATE TABLE IF NOT EXISTS dns_samples (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME NOT NULL,
		domain TEXT NOT NULL,
		resolver TEXT NOT NULL,
		duration_ms REAL NOT NULL,
		success INTEGER NOT NULL,
		error TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_dns_samples_time ON dns_samples(timestamp);

	CREATE TABLE IF NOT EXISTS http_samples (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME NOT NULL,
		url TEXT NOT NULL,
		status_code INTEGER NOT NULL,
		duration_ms REAL NOT NULL,
		dns_ms REAL DEFAULT 0,
		tcp_connect_ms REAL DEFAULT 0,
		tls_handshake_ms REAL DEFAULT 0,
		ttfb_ms REAL DEFAULT 0,
		success INTEGER NOT NULL,
		error TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_http_samples_time ON http_samples(timestamp);

	CREATE TABLE IF NOT EXISTS pmtud_samples (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME NOT NULL,
		target TEXT NOT NULL,
		detected_mtu INTEGER NOT NULL,
		baseline_ok INTEGER NOT NULL,
		blackhole_detected INTEGER NOT NULL,
		status TEXT NOT NULL,
		diagnosis TEXT NOT NULL,
		details_json TEXT DEFAULT ''
	);
	CREATE INDEX IF NOT EXISTS idx_pmtud_samples_time ON pmtud_samples(timestamp);

	CREATE TABLE IF NOT EXISTS dualstack_samples (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME NOT NULL,
		ipv6_configured INTEGER NOT NULL,
		ipv4_ok INTEGER NOT NULL,
		ipv4_ping_ms REAL DEFAULT 0,
		ipv4_http_ms REAL DEFAULT 0,
		ipv4_dns_ok INTEGER NOT NULL,
		ipv6_ok INTEGER NOT NULL,
		ipv6_ping_ms REAL DEFAULT 0,
		ipv6_http_ms REAL DEFAULT 0,
		ipv6_dns_ok INTEGER NOT NULL,
		verdict TEXT NOT NULL,
		diagnosis TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_dualstack_samples_time ON dualstack_samples(timestamp);

	CREATE TABLE IF NOT EXISTS dns_security_audits (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME NOT NULL,
		dnssec_supported INTEGER NOT NULL,
		nxdomain_hijack INTEGER NOT NULL,
		captive_portal_suspected INTEGER NOT NULL,
		hijack_detected INTEGER NOT NULL,
		verdict TEXT NOT NULL,
		diagnosis TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_dns_sec_time ON dns_security_audits(timestamp);

	CREATE TABLE IF NOT EXISTS speedtest_samples (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME NOT NULL,
		server_id TEXT NOT NULL,
		server_name TEXT NOT NULL,
		server_sponsor TEXT NOT NULL,
		server_distance REAL NOT NULL,
		latency_ms REAL NOT NULL,
		download_mbps REAL NOT NULL,
		upload_mbps REAL NOT NULL,
		provider TEXT DEFAULT 'ookla',
		traffic_guard_status TEXT DEFAULT 'CLEAR',
		background_traffic_mbps REAL DEFAULT 0
	);
	CREATE INDEX IF NOT EXISTS idx_speedtest_time ON speedtest_samples(timestamp);

	CREATE TABLE IF NOT EXISTS mtr_runs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME NOT NULL,
		target TEXT NOT NULL,
		trigger_reason TEXT NOT NULL,
		summary TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_mtr_runs_time ON mtr_runs(timestamp);

	CREATE TABLE IF NOT EXISTS mtr_hops (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		run_id INTEGER NOT NULL,
		hop_num INTEGER NOT NULL,
		host TEXT NOT NULL,
		ip TEXT NOT NULL,
		loss_percent REAL NOT NULL,
		sent INTEGER NOT NULL,
		avg_rtt REAL NOT NULL,
		best_rtt REAL NOT NULL,
		worst_rtt REAL NOT NULL,
		stdev REAL NOT NULL,
		FOREIGN KEY(run_id) REFERENCES mtr_runs(id) ON DELETE CASCADE
	);
	CREATE INDEX IF NOT EXISTS idx_mtr_hops_run ON mtr_hops(run_id);

	CREATE TABLE IF NOT EXISTS incidents (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		start_time DATETIME NOT NULL,
		end_time DATETIME,
		duration_seconds INTEGER DEFAULT 0,
		incident_type TEXT NOT NULL,
		incident_class TEXT DEFAULT 'TRANSIENT',
		root_cause TEXT NOT NULL,
		description TEXT NOT NULL,
		is_active INTEGER NOT NULL DEFAULT 1
	);
	CREATE INDEX IF NOT EXISTS idx_incidents_time ON incidents(start_time);
	CREATE INDEX IF NOT EXISTS idx_incidents_active ON incidents(is_active);

	CREATE TABLE IF NOT EXISTS geo_history (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME NOT NULL,
		public_ip TEXT NOT NULL,
		isp TEXT NOT NULL,
		city TEXT NOT NULL,
		country TEXT NOT NULL,
		lat REAL NOT NULL,
		lon REAL NOT NULL,
		nearest_server TEXT NOT NULL,
		nearest_distance REAL NOT NULL
	);

	CREATE TABLE IF NOT EXISTS custom_targets (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		host TEXT UNIQUE NOT NULL,
		label TEXT NOT NULL,
		enabled INTEGER NOT NULL DEFAULT 1,
		created_at DATETIME NOT NULL
	);

	CREATE TABLE IF NOT EXISTS bufferbloat_samples (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME NOT NULL,
		grade TEXT NOT NULL,
		idle_rtt REAL NOT NULL,
		download_rtt REAL NOT NULL,
		download_delta REAL NOT NULL,
		upload_rtt REAL NOT NULL,
		upload_delta REAL NOT NULL,
		download_mbps REAL NOT NULL,
		upload_mbps REAL NOT NULL,
		recommendation TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_bufferbloat_time ON bufferbloat_samples(timestamp);

	CREATE TABLE IF NOT EXISTS audit_runs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME NOT NULL,
		reason TEXT,
		avg_ping_ms REAL,
		min_ping_ms REAL,
		max_ping_ms REAL,
		jitter_ms REAL,
		packet_loss REAL,
		mos_score REAL,
		mos_quality TEXT,
		download_mbps REAL,
		upload_mbps REAL,
		sla_realization_percent REAL,
		bufferbloat_grade TEXT,
		bufferbloat_idle_rtt REAL,
		bufferbloat_dl_delta REAL,
		bufferbloat_ul_delta REAL,
		fastest_dns TEXT,
		fastest_dns_ms REAL,
		mtr_target TEXT,
		mtr_hops_count INTEGER,
		mtr_max_loss REAL,
		mtr_worst_hop INTEGER,
		overall_status TEXT,
		summary TEXT,
		details_json TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_audit_runs_time ON audit_runs(timestamp);

	CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);
	INSERT OR IGNORE INTO settings (key, value) VALUES 
		('nominal_download_mbps', '300'),
		('nominal_upload_mbps', '50'),
		('ping_interval_sec', '180'),
		('night_sampling_enabled', '1'),
		('night_start_hour', '23'),
		('night_end_hour', '7'),
		('night_interval_sec', '60'),
		('ping_threshold_ms', '60'),
		('packet_loss_threshold_percent', '5'),
		('speed_threshold_percent', '70'),
		('outage_threshold_min', '1'),
		('speedtest_default_engine', 'ookla'),
		('test_mode', 'all'),
		('audit_interval_min', '15'),
		('mtr_default_target', '8.8.8.8'),
		('auto_mtr_mode', 'failed'),
		('data_retention_days', '14'),
		('traffic_guard_enabled', '1'),
		('traffic_guard_threshold_mbps', '2.0'),
		('traffic_guard_mode', 'warn'),
		('is_configured', '0');
	`
	_, err := s.db.Exec(schema)
	if err != nil {
		return err
	}
	// Migration: add incident_class column if existing DB didn't have it
	_, _ = s.db.Exec(`ALTER TABLE incidents ADD COLUMN incident_class TEXT DEFAULT 'TRANSIENT'`)
	_, _ = s.db.Exec(`INSERT OR IGNORE INTO settings (key, value) VALUES ('outage_threshold_min', '1')`)
	// Migration: add details_json column to audit_runs if existing DB didn't have it
	_, _ = s.db.Exec(`ALTER TABLE audit_runs ADD COLUMN details_json TEXT DEFAULT ''`)
	// Migration: ensure is_configured setting exists
	_, _ = s.db.Exec(`INSERT OR IGNORE INTO settings (key, value) VALUES ('is_configured', '0')`)
	// Migration: add provider column to speedtest_samples if existing DB didn't have it
	_, _ = s.db.Exec(`ALTER TABLE speedtest_samples ADD COLUMN provider TEXT DEFAULT 'ookla'`)
	_, _ = s.db.Exec(`INSERT OR IGNORE INTO settings (key, value) VALUES ('speedtest_default_engine', 'ookla')`)
	// Migration: add traffic guard columns to speedtest_samples and default settings
	_, _ = s.db.Exec(`ALTER TABLE speedtest_samples ADD COLUMN traffic_guard_status TEXT DEFAULT 'CLEAR'`)
	_, _ = s.db.Exec(`ALTER TABLE speedtest_samples ADD COLUMN background_traffic_mbps REAL DEFAULT 0`)
	_, _ = s.db.Exec(`INSERT OR IGNORE INTO settings (key, value) VALUES ('traffic_guard_enabled', '1')`)
	_, _ = s.db.Exec(`INSERT OR IGNORE INTO settings (key, value) VALUES ('traffic_guard_threshold_mbps', '2.0')`)
	_, _ = s.db.Exec(`INSERT OR IGNORE INTO settings (key, value) VALUES ('traffic_guard_mode', 'warn')`)
	// Migration: add rtt_p50 and rtt_p95 columns to ping_samples if existing DB didn't have them
	_, _ = s.db.Exec(`ALTER TABLE ping_samples ADD COLUMN rtt_p50 REAL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE ping_samples ADD COLUMN rtt_p95 REAL DEFAULT 0`)
	// Migration: add HTTP/TLS phase timing columns to http_samples
	_, _ = s.db.Exec(`ALTER TABLE http_samples ADD COLUMN dns_ms REAL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE http_samples ADD COLUMN tcp_connect_ms REAL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE http_samples ADD COLUMN tls_handshake_ms REAL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE http_samples ADD COLUMN ttfb_ms REAL DEFAULT 0`)
	// Migration: add record_type, rcode, dnssec, resolved_ips to dns_samples
	_, _ = s.db.Exec(`ALTER TABLE dns_samples ADD COLUMN record_type TEXT DEFAULT 'A'`)
	_, _ = s.db.Exec(`ALTER TABLE dns_samples ADD COLUMN rcode TEXT DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE dns_samples ADD COLUMN dnssec INTEGER DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE dns_samples ADD COLUMN resolved_ips TEXT DEFAULT ''`)
	// Migration: add ASN & AS-path columns to mtr_runs and mtr_hops
	_, _ = s.db.Exec(`ALTER TABLE mtr_runs ADD COLUMN as_path TEXT DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE mtr_runs ADD COLUMN as_path_hash TEXT DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE mtr_runs ADD COLUMN reroute_detected INTEGER DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE mtr_hops ADD COLUMN asn TEXT DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE mtr_hops ADD COLUMN as_org TEXT DEFAULT ''`)
	// Migration: auto-close any erroneous SPEED_DEGRADATION or stale orphaned incidents
	_ = s.CloseStaleActiveIncidents()
	return nil
}

func (s *Store) SavePingSample(sample PingSample) error {
	p50 := sample.RttP50
	if p50 <= 0 {
		p50 = sample.RttAvg
	}
	p95 := sample.RttP95
	if p95 <= 0 {
		p95 = sample.RttMax
	}
	query := `INSERT INTO ping_samples 
		(timestamp, target, target_type, rtt_min, rtt_avg, rtt_max, rtt_p50, rtt_p95, jitter, packet_loss, success)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	successInt := 0
	if sample.Success {
		successInt = 1
	}
	_, err := s.db.Exec(query,
		sample.Timestamp.Format(time.RFC3339),
		sample.Target,
		sample.TargetType,
		sample.RttMin,
		sample.RttAvg,
		sample.RttMax,
		p50,
		p95,
		sample.Jitter,
		sample.PacketLoss,
		successInt,
	)
	return err
}

func (s *Store) SaveDNSSample(sample DNSSample) error {
	recType := sample.RecordType
	if recType == "" {
		recType = "A"
	}
	query := `INSERT INTO dns_samples (timestamp, domain, resolver, record_type, duration_ms, success, rcode, dnssec, resolved_ips, error)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.db.Exec(query,
		sample.Timestamp.Format(time.RFC3339),
		sample.Domain,
		sample.Resolver,
		recType,
		sample.DurationMs,
		boolToInt(sample.Success),
		sample.RCode,
		boolToInt(sample.DNSSEC),
		sample.ResolvedIPs,
		sample.Error,
	)
	return err
}

func (s *Store) SaveDNSSecurityAudit(audit DNSSecurityAudit) error {
	query := `INSERT INTO dns_security_audits (timestamp, dnssec_supported, nxdomain_hijack, captive_portal_suspected, hijack_detected, verdict, diagnosis)
		VALUES (?, ?, ?, ?, ?, ?, ?)`
	_, err := s.db.Exec(query,
		audit.Timestamp.Format(time.RFC3339),
		boolToInt(audit.DNSSECSupported),
		boolToInt(audit.NXDOMAINHijack),
		boolToInt(audit.CaptivePortalSuspected),
		boolToInt(audit.HijackDetected),
		audit.Verdict,
		audit.Diagnosis,
	)
	return err
}

func (s *Store) GetLatestDNSSecurityAudit() (*DNSSecurityAudit, error) {
	row := s.db.QueryRow(`SELECT id, timestamp, dnssec_supported, nxdomain_hijack, captive_portal_suspected, hijack_detected, verdict, diagnosis
		FROM dns_security_audits ORDER BY id DESC LIMIT 1`)
	var a DNSSecurityAudit
	var tsStr string
	var dnssecInt, nxdInt, capInt, hijInt int
	if err := row.Scan(&a.ID, &tsStr, &dnssecInt, &nxdInt, &capInt, &hijInt, &a.Verdict, &a.Diagnosis); err != nil {
		return nil, err
	}
	a.Timestamp, _ = time.Parse(time.RFC3339, tsStr)
	a.DNSSECSupported = (dnssecInt == 1)
	a.NXDOMAINHijack = (nxdInt == 1)
	a.CaptivePortalSuspected = (capInt == 1)
	a.HijackDetected = (hijInt == 1)
	return &a, nil
}

func (s *Store) SaveHTTPSample(sample HTTPSample) error {
	query := `INSERT INTO http_samples (timestamp, url, status_code, duration_ms, dns_ms, tcp_connect_ms, tls_handshake_ms, ttfb_ms, success, error)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	successInt := 0
	if sample.Success {
		successInt = 1
	}
	_, err := s.db.Exec(query,
		sample.Timestamp.Format(time.RFC3339),
		sample.URL,
		sample.StatusCode,
		sample.DurationMs,
		sample.DNSMs,
		sample.TCPConnectMs,
		sample.TLSHandshakeMs,
		sample.TTFBMs,
		successInt,
		sample.Error,
	)
	return err
}

func (s *Store) GetLatestHTTPSamples(limit int) ([]HTTPSample, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	query := `SELECT id, timestamp, url, status_code, duration_ms,
		COALESCE(dns_ms, 0), COALESCE(tcp_connect_ms, 0), COALESCE(tls_handshake_ms, 0), COALESCE(ttfb_ms, 0),
		success, COALESCE(error, '')
		FROM http_samples ORDER BY id DESC LIMIT ?`
	rows, err := s.db.Query(query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var samples []HTTPSample
	for rows.Next() {
		var h HTTPSample
		var tsStr string
		var successInt int
		if err := rows.Scan(&h.ID, &tsStr, &h.URL, &h.StatusCode, &h.DurationMs,
			&h.DNSMs, &h.TCPConnectMs, &h.TLSHandshakeMs, &h.TTFBMs,
			&successInt, &h.Error); err != nil {
			continue
		}
		h.Timestamp, _ = time.Parse(time.RFC3339, tsStr)
		h.Success = (successInt == 1)
		samples = append(samples, h)
	}
	return samples, nil
}

func (s *Store) SavePMTUDSample(sample PMTUDSample) error {
	query := `INSERT INTO pmtud_samples (timestamp, target, detected_mtu, baseline_ok, blackhole_detected, status, diagnosis, details_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	baseInt := 0
	if sample.BaselineOK {
		baseInt = 1
	}
	bhInt := 0
	if sample.BlackholeDetected {
		bhInt = 1
	}
	_, err := s.db.Exec(query,
		sample.Timestamp.Format(time.RFC3339),
		sample.Target,
		sample.DetectedMTU,
		baseInt,
		bhInt,
		sample.Status,
		sample.Diagnosis,
		sample.DetailsJSON,
	)
	return err
}

func (s *Store) GetLatestPMTUDSample() (*PMTUDSample, error) {
	row := s.db.QueryRow(`SELECT id, timestamp, target, detected_mtu, baseline_ok, blackhole_detected, status, diagnosis, COALESCE(details_json, '')
		FROM pmtud_samples ORDER BY id DESC LIMIT 1`)
	var p PMTUDSample
	var tsStr string
	var baseInt, bhInt int
	if err := row.Scan(&p.ID, &tsStr, &p.Target, &p.DetectedMTU, &baseInt, &bhInt, &p.Status, &p.Diagnosis, &p.DetailsJSON); err != nil {
		return nil, err
	}
	p.Timestamp, _ = time.Parse(time.RFC3339, tsStr)
	p.BaselineOK = (baseInt == 1)
	p.BlackholeDetected = (bhInt == 1)
	return &p, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Store) SaveDualStackSample(sample DualStackSample) error {
	query := `INSERT INTO dualstack_samples (
		timestamp, ipv6_configured, ipv4_ok, ipv4_ping_ms, ipv4_http_ms, ipv4_dns_ok,
		ipv6_ok, ipv6_ping_ms, ipv6_http_ms, ipv6_dns_ok, verdict, diagnosis
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.db.Exec(query,
		sample.Timestamp.Format(time.RFC3339),
		boolToInt(sample.IPv6Configured),
		boolToInt(sample.IPv4OK),
		sample.IPv4PingMs,
		sample.IPv4HTTPMs,
		boolToInt(sample.IPv4DNSOk),
		boolToInt(sample.IPv6OK),
		sample.IPv6PingMs,
		sample.IPv6HTTPMs,
		boolToInt(sample.IPv6DNSOk),
		sample.Verdict,
		sample.Diagnosis,
	)
	return err
}

func (s *Store) GetLatestDualStackSample() (*DualStackSample, error) {
	row := s.db.QueryRow(`SELECT id, timestamp, ipv6_configured, ipv4_ok, ipv4_ping_ms, ipv4_http_ms, ipv4_dns_ok,
		ipv6_ok, ipv6_ping_ms, ipv6_http_ms, ipv6_dns_ok, verdict, diagnosis
		FROM dualstack_samples ORDER BY id DESC LIMIT 1`)
	var d DualStackSample
	var tsStr string
	var v6Cfg, v4OK, v4DNS, v6OK, v6DNS int
	if err := row.Scan(&d.ID, &tsStr, &v6Cfg, &v4OK, &d.IPv4PingMs, &d.IPv4HTTPMs, &v4DNS,
		&v6OK, &d.IPv6PingMs, &d.IPv6HTTPMs, &v6DNS, &d.Verdict, &d.Diagnosis); err != nil {
		return nil, err
	}
	d.Timestamp, _ = time.Parse(time.RFC3339, tsStr)
	d.IPv6Configured = (v6Cfg == 1)
	d.IPv4OK = (v4OK == 1)
	d.IPv4DNSOk = (v4DNS == 1)
	d.IPv6OK = (v6OK == 1)
	d.IPv6DNSOk = (v6DNS == 1)
	return &d, nil
}

func (s *Store) SaveSpeedtestSample(sample SpeedtestSample) error {
	provider := sample.Provider
	if provider == "" {
		provider = "ookla"
	}
	tgStatus := sample.TrafficGuardStatus
	if tgStatus == "" {
		tgStatus = "CLEAR"
	}
	query := `INSERT INTO speedtest_samples 
		(timestamp, server_id, server_name, server_sponsor, server_distance, latency_ms, download_mbps, upload_mbps, provider, traffic_guard_status, background_traffic_mbps)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.db.Exec(query,
		sample.Timestamp.Format(time.RFC3339),
		sample.ServerID,
		sample.ServerName,
		sample.ServerSponsor,
		sample.ServerDistance,
		sample.LatencyMs,
		sample.DownloadMbps,
		sample.UploadMbps,
		provider,
		tgStatus,
		sample.BackgroundTrafficMbps,
	)
	return err
}

func (s *Store) SaveMTRRun(run MTRRun) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	res, err := tx.Exec(`INSERT INTO mtr_runs (timestamp, target, trigger_reason, summary, as_path, as_path_hash, reroute_detected) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		run.Timestamp.Format(time.RFC3339), run.Target, run.TriggerReason, run.Summary, run.ASPath, run.ASPathHash, boolToInt(run.RerouteDetected))
	if err != nil {
		return 0, err
	}

	runID, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}

	stmt, err := tx.Prepare(`INSERT INTO mtr_hops 
		(run_id, hop_num, host, ip, asn, as_org, loss_percent, sent, avg_rtt, best_rtt, worst_rtt, stdev)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()

	for _, hop := range run.Hops {
		_, err = stmt.Exec(runID, hop.HopNum, hop.Host, hop.IP, hop.ASN, hop.ASOrg, hop.LossPercent, hop.Sent, hop.AvgRtt, hop.BestRtt, hop.WorstRtt, hop.StDev)
		if err != nil {
			return 0, err
		}
	}

	return runID, tx.Commit()
}

func (s *Store) CloseStaleActiveIncidents() error {
	// 1. Any SPEED_DEGRADATION is a point-in-time sample and must never remain active
	_, err1 := s.db.Exec(`UPDATE incidents 
		SET is_active = 0, 
		    duration_seconds = CASE WHEN duration_seconds > 0 THEN duration_seconds ELSE 20 END, 
		    end_time = COALESCE(end_time, datetime(start_time, '+20 seconds')) 
		WHERE incident_type = 'SPEED_DEGRADATION' AND is_active = 1`)

	// 2. Any active continuous incident older than 2 hours is stale (daemon crash/host reboot)
	_, err2 := s.db.Exec(`UPDATE incidents 
		SET is_active = 0, 
		    duration_seconds = CASE WHEN duration_seconds > 0 THEN duration_seconds ELSE 120 END, 
		    end_time = COALESCE(end_time, datetime(start_time, '+120 seconds')) 
		WHERE is_active = 1 AND datetime(start_time) < datetime('now', '-2 hours')`)

	if err1 != nil {
		return err1
	}
	return err2
}

func (s *Store) GetActiveIncident() (*Incident, error) {
	query := `SELECT id, start_time, end_time, duration_seconds, incident_type, COALESCE(incident_class, 'TRANSIENT'), root_cause, description, is_active
		FROM incidents 
		WHERE is_active = 1 
		  AND incident_type != 'SPEED_DEGRADATION' 
		  AND datetime(start_time) >= datetime('now', '-2 hours') 
		ORDER BY id DESC LIMIT 1`
	row := s.db.QueryRow(query)

	var inc Incident
	var startStr string
	var endStr sql.NullString
	var isActiveInt int

	err := row.Scan(&inc.ID, &startStr, &endStr, &inc.DurationSeconds, &inc.IncidentType, &inc.IncidentClass, &inc.RootCause, &inc.Description, &isActiveInt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	inc.StartTime, _ = time.Parse(time.RFC3339, startStr)
	if endStr.Valid {
		t, _ := time.Parse(time.RFC3339, endStr.String)
		inc.EndTime = &t
	}
	inc.IsActive = (isActiveInt == 1)
	return &inc, nil
}

func (s *Store) StartIncident(inc Incident) (int64, error) {
	if inc.IncidentClass == "" {
		inc.IncidentClass = "TRANSIENT"
	}
	isActiveInt := 1
	if !inc.IsActive {
		isActiveInt = 0
	}
	var endStr *string
	if inc.EndTime != nil {
		formatted := inc.EndTime.Format(time.RFC3339)
		endStr = &formatted
	}
	query := `INSERT INTO incidents (start_time, end_time, duration_seconds, incident_type, incident_class, root_cause, description, is_active)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	res, err := s.db.Exec(query, inc.StartTime.Format(time.RFC3339), endStr, inc.DurationSeconds, inc.IncidentType, inc.IncidentClass, inc.RootCause, inc.Description, isActiveInt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ResolveIncident(id int64, endTime time.Time, durationSec int64) error {
	threshMin := 1
	if val := s.GetSetting("outage_threshold_min", "1"); val != "" {
		if m, err := strconv.Atoi(val); err == nil && m > 0 {
			threshMin = m
		}
	}
	threshSec := int64(threshMin * 60)
	incidentClass := "TRANSIENT"
	if durationSec >= threshSec {
		incidentClass = "PERSISTENT"
	}
	query := `UPDATE incidents SET end_time = ?, duration_seconds = ?, incident_class = ?, is_active = 0 WHERE id = ?`
	_, err := s.db.Exec(query, endTime.Format(time.RFC3339), durationSec, incidentClass, id)
	return err
}

func (s *Store) ReclassifyIncidentsThreshold(threshMin int) error {
	if threshMin <= 0 {
		threshMin = 1
	}
	threshSec := int64(threshMin * 60)
	_, err1 := s.db.Exec(`UPDATE incidents SET incident_class = 'PERSISTENT' WHERE duration_seconds >= ? AND is_active = 0 AND incident_type != 'SPEED_DEGRADATION'`, threshSec)
	_, err2 := s.db.Exec(`UPDATE incidents SET incident_class = 'TRANSIENT' WHERE duration_seconds < ? AND is_active = 0 AND incident_type != 'SPEED_DEGRADATION'`, threshSec)
	if err1 != nil {
		return err1
	}
	return err2
}

func (s *Store) UpdateActiveIncidentClass(id int64, incidentClass string) error {
	query := `UPDATE incidents SET incident_class = ? WHERE id = ? AND is_active = 1`
	_, err := s.db.Exec(query, incidentClass, id)
	return err
}

func (s *Store) GetSummaryStats(since time.Time) (SummaryStats, error) {
	var stats SummaryStats
	sinceStr := since.Format(time.RFC3339)

	// Ping stats
	pingQuery := `SELECT 
		COUNT(*), 
		COALESCE(AVG(rtt_avg), 0),
		COALESCE(MIN(CASE WHEN success=1 AND rtt_min > 0 THEN rtt_min END), 0),
		COALESCE(MAX(rtt_max), 0),
		COALESCE(AVG(jitter), 0),
		COALESCE(AVG(packet_loss), 0)
		FROM ping_samples WHERE timestamp >= ?`
	row := s.db.QueryRow(pingQuery, sinceStr)
	err := row.Scan(&stats.TotalSamples, &stats.AvgPingMs, &stats.MinPingMs, &stats.MaxPingMs, &stats.AvgJitterMs, &stats.AvgPacketLoss)
	if err != nil {
		return stats, err
	}

	// Calculate uptime percent
	if stats.TotalSamples > 0 {
		var successfulSamples int64
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM ping_samples WHERE timestamp >= ? AND success = 1 AND packet_loss < 50`, sinceStr).Scan(&successfulSamples)
		stats.UptimePercent = (float64(successfulSamples) / float64(stats.TotalSamples)) * 100.0
	} else {
		stats.UptimePercent = 100.0
	}

	// Incidents stats
	incQuery := `SELECT 
		COUNT(*),
		COALESCE(SUM(duration_seconds), 0)
		FROM incidents WHERE start_time >= ?`
	_ = s.db.QueryRow(incQuery, sinceStr).Scan(&stats.OutageIncidents, &stats.TotalOutageSeconds)

	// Latest Speedtest
	var st SpeedtestSample
	var stTimeStr string
	stRow := s.db.QueryRow(`SELECT id, timestamp, server_id, server_name, server_sponsor, server_distance, latency_ms, download_mbps, upload_mbps, COALESCE(provider, 'ookla'), COALESCE(traffic_guard_status, 'CLEAR'), COALESCE(background_traffic_mbps, 0)
		FROM speedtest_samples WHERE timestamp >= ? ORDER BY id DESC LIMIT 1`, sinceStr)
	if err := stRow.Scan(&st.ID, &stTimeStr, &st.ServerID, &st.ServerName, &st.ServerSponsor, &st.ServerDistance, &st.LatencyMs, &st.DownloadMbps, &st.UploadMbps, &st.Provider, &st.TrafficGuardStatus, &st.BackgroundTrafficMbps); err == nil {
		st.Timestamp, _ = time.Parse(time.RFC3339, stTimeStr)
		stats.LatestSpeedtest = &st
	}

	// Latest Ping timestamp
	var lastPingStr sql.NullString
	if err := s.db.QueryRow(`SELECT MAX(timestamp) FROM ping_samples WHERE timestamp >= ?`, sinceStr).Scan(&lastPingStr); err == nil && lastPingStr.Valid {
		if t, perr := time.Parse(time.RFC3339, lastPingStr.String); perr == nil {
			stats.LastPingAt = &t
		}
	}

	// DNS avg and latest timestamp
	_ = s.db.QueryRow(`SELECT COALESCE(AVG(duration_ms), 0) FROM dns_samples WHERE timestamp >= ? AND success = 1`, sinceStr).Scan(&stats.AvgDNSDurationMs)
	var lastDNSStr sql.NullString
	if err := s.db.QueryRow(`SELECT MAX(timestamp) FROM dns_samples WHERE timestamp >= ? AND success = 1`, sinceStr).Scan(&lastDNSStr); err == nil && lastDNSStr.Valid {
		if t, perr := time.Parse(time.RFC3339, lastDNSStr.String); perr == nil {
			stats.LastDNSAt = &t
		}
	}

	// Burst ratio (BurstR) from recent ping samples for ITU-T G.107 E-Model
	stats.BurstRatio = 1.0
	if stats.AvgPacketLoss > 0 {
		bRows, bErr := s.db.Query(`SELECT packet_loss FROM ping_samples WHERE timestamp >= ? ORDER BY id DESC LIMIT 200`, sinceStr)
		if bErr == nil {
			var losses []float64
			for bRows.Next() {
				var l float64
				if err := bRows.Scan(&l); err == nil {
					losses = append(losses, l)
				}
			}
			bRows.Close()
			stats.BurstRatio = CalculateBurstRatio(losses)
		}
	}

	// MOS Calculation (ITU-T G.107 with BurstR)
	mos, quality, rating := CalculateMOSWithBurst(stats.AvgPingMs, stats.AvgJitterMs, stats.AvgPacketLoss, stats.BurstRatio)
	stats.MOSScore = mos
	stats.MOSQuality = quality
	stats.MOSRating = rating

	// Latest Bufferbloat
	if bb, err := s.GetLatestBufferbloatSample(); err == nil && bb != nil {
		stats.LatestBufferbloat = bb
	}

	return stats, nil
}

func (s *Store) GetPingSeries(since time.Time) ([]SeriesPoint, error) {
	sinceStr := since.Format(time.RFC3339)
	duration := time.Since(since)

	// For very short intervals (<= 15 minutes), return raw samples with bound
	if duration <= 15*time.Minute {
		query := `SELECT timestamp, target_type, target, rtt_min, rtt_avg, rtt_max,
			CASE WHEN rtt_p50 > 0 THEN rtt_p50 ELSE rtt_avg END,
			CASE WHEN rtt_p95 > 0 THEN rtt_p95 ELSE rtt_max END,
			packet_loss, jitter 
			FROM ping_samples 
			WHERE timestamp >= ? AND target_type != 'audit'
			ORDER BY timestamp ASC
			LIMIT 500`
		rows, err := s.db.Query(query, sinceStr)
		if err != nil {
			return nil, err
		}
		defer rows.Close()

		var points []SeriesPoint
		for rows.Next() {
			var p SeriesPoint
			if err := rows.Scan(&p.Timestamp, &p.TargetType, &p.Target, &p.RttMin, &p.AvgRtt, &p.RttMax, &p.RttP50, &p.RttP95, &p.PacketLoss, &p.Jitter); err != nil {
				continue
			}
			points = append(points, p)
		}
		return points, nil
	}

	// For ranges > 15m, aggregate into downsampled buckets to eliminate memory spikes
	bucketSeconds := 30
	switch {
	case duration <= 1*time.Hour:
		bucketSeconds = 30
	case duration <= 6*time.Hour:
		bucketSeconds = 120
	case duration <= 24*time.Hour:
		bucketSeconds = 300
	case duration <= 7*24*time.Hour:
		bucketSeconds = 1800
	default:
		bucketSeconds = 7200
	}

	query := `SELECT 
		strftime('%Y-%m-%dT%H:%M:%SZ', (strftime('%s', timestamp) / ?) * ?, 'unixepoch') AS bucket_time,
		target_type,
		target,
		MIN(rtt_min) AS rtt_min,
		AVG(rtt_avg) AS avg_rtt,
		MAX(rtt_max) AS rtt_max,
		AVG(CASE WHEN rtt_p50 > 0 THEN rtt_p50 ELSE rtt_avg END) AS rtt_p50,
		MAX(CASE WHEN rtt_p95 > 0 THEN rtt_p95 ELSE rtt_max END) AS rtt_p95,
		AVG(packet_loss) AS packet_loss,
		AVG(jitter) AS jitter
	FROM ping_samples
	WHERE timestamp >= ? AND target_type != 'audit'
	GROUP BY (strftime('%s', timestamp) / ?), target
	ORDER BY bucket_time ASC
	LIMIT 3000`

	rows, err := s.db.Query(query, bucketSeconds, bucketSeconds, sinceStr, bucketSeconds)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var points []SeriesPoint
	for rows.Next() {
		var p SeriesPoint
		if err := rows.Scan(&p.Timestamp, &p.TargetType, &p.Target, &p.RttMin, &p.AvgRtt, &p.RttMax, &p.RttP50, &p.RttP95, &p.PacketLoss, &p.Jitter); err != nil {
			continue
		}
		points = append(points, p)
	}
	return points, nil
}

func (s *Store) GetSpeedtestHistory(since time.Time) ([]SpeedtestSample, error) {
	sinceStr := since.Format(time.RFC3339)
	query := `SELECT id, timestamp, server_id, server_name, server_sponsor, server_distance, latency_ms, download_mbps, upload_mbps, COALESCE(provider, 'ookla'), COALESCE(traffic_guard_status, 'CLEAR'), COALESCE(background_traffic_mbps, 0)
		FROM speedtest_samples WHERE timestamp >= ? ORDER BY timestamp ASC LIMIT 200`
	rows, err := s.db.Query(query, sinceStr)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []SpeedtestSample
	for rows.Next() {
		var st SpeedtestSample
		var timeStr string
		if err := rows.Scan(&st.ID, &timeStr, &st.ServerID, &st.ServerName, &st.ServerSponsor, &st.ServerDistance, &st.LatencyMs, &st.DownloadMbps, &st.UploadMbps, &st.Provider, &st.TrafficGuardStatus, &st.BackgroundTrafficMbps); err == nil {
			st.Timestamp, _ = time.Parse(time.RFC3339, timeStr)
			list = append(list, st)
		}
	}
	return list, nil
}

func (s *Store) GetDNSHistory(since time.Time) ([]DNSSample, error) {
	sinceStr := since.Format(time.RFC3339)
	query := `SELECT id, timestamp, domain, resolver, duration_ms, success, COALESCE(error, '')
		FROM dns_samples WHERE timestamp >= ? ORDER BY timestamp ASC LIMIT 200`
	rows, err := s.db.Query(query, sinceStr)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []DNSSample
	for rows.Next() {
		var d DNSSample
		var timeStr string
		var succInt int
		if err := rows.Scan(&d.ID, &timeStr, &d.Domain, &d.Resolver, &d.DurationMs, &succInt, &d.Error); err == nil {
			d.Timestamp, _ = time.Parse(time.RFC3339, timeStr)
			d.Success = (succInt == 1)
			list = append(list, d)
		}
	}
	return list, nil
}

func (s *Store) GetRecentIncidents(limit int, classFilter string) ([]Incident, error) {
	threshMin := 1
	if val := s.GetSetting("outage_threshold_min", "1"); val != "" {
		if m, err := strconv.Atoi(val); err == nil && m > 0 {
			threshMin = m
		}
	}
	threshSec := threshMin * 60

	var query string
	switch strings.ToLower(classFilter) {
	case "persistent":
		query = fmt.Sprintf(`SELECT id, start_time, end_time, duration_seconds, incident_type, COALESCE(incident_class, 'TRANSIENT'), root_cause, description, is_active
			FROM incidents 
			WHERE incident_class = 'PERSISTENT' OR (is_active = 1 AND (strftime('%%s','now') - strftime('%%s', start_time)) >= %d)
			ORDER BY id DESC LIMIT ?`, threshSec)
	case "transient":
		query = fmt.Sprintf(`SELECT id, start_time, end_time, duration_seconds, incident_type, COALESCE(incident_class, 'TRANSIENT'), root_cause, description, is_active
			FROM incidents 
			WHERE (incident_class = 'TRANSIENT' OR incident_class IS NULL) AND (is_active = 0 OR (strftime('%%s','now') - strftime('%%s', start_time)) < %d)
			ORDER BY id DESC LIMIT ?`, threshSec)
	default:
		query = `SELECT id, start_time, end_time, duration_seconds, incident_type, COALESCE(incident_class, 'TRANSIENT'), root_cause, description, is_active
			FROM incidents ORDER BY id DESC LIMIT ?`
	}

	rows, err := s.db.Query(query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []Incident
	for rows.Next() {
		var inc Incident
		var startStr string
		var endStr sql.NullString
		var isActiveInt int
		if err := rows.Scan(&inc.ID, &startStr, &endStr, &inc.DurationSeconds, &inc.IncidentType, &inc.IncidentClass, &inc.RootCause, &inc.Description, &isActiveInt); err == nil {
			inc.StartTime, _ = time.Parse(time.RFC3339, startStr)
			if endStr.Valid {
				t, _ := time.Parse(time.RFC3339, endStr.String)
				inc.EndTime = &t
			}
			inc.IsActive = (isActiveInt == 1)
			list = append(list, inc)
		}
	}
	return list, nil
}

func (s *Store) GetLatestMTRRuns(limit int) ([]MTRRun, error) {
	query := `SELECT id, timestamp, target, trigger_reason, summary, COALESCE(as_path, ''), COALESCE(as_path_hash, ''), COALESCE(reroute_detected, 0) FROM mtr_runs ORDER BY id DESC LIMIT ?`
	rows, err := s.db.Query(query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var runs []MTRRun
	for rows.Next() {
		var r MTRRun
		var timeStr string
		var rerouteInt int
		if err := rows.Scan(&r.ID, &timeStr, &r.Target, &r.TriggerReason, &r.Summary, &r.ASPath, &r.ASPathHash, &rerouteInt); err == nil {
			r.Timestamp, _ = time.Parse(time.RFC3339, timeStr)
			r.RerouteDetected = (rerouteInt == 1)
			runs = append(runs, r)
		}
	}

	for i := range runs {
		hopQuery := `SELECT id, run_id, hop_num, host, ip, COALESCE(asn, ''), COALESCE(as_org, ''), loss_percent, sent, avg_rtt, best_rtt, worst_rtt, stdev
			FROM mtr_hops WHERE run_id = ? ORDER BY hop_num ASC`
		hRows, err := s.db.Query(hopQuery, runs[i].ID)
		if err == nil {
			for hRows.Next() {
				var h MTRHop
				if err := hRows.Scan(&h.ID, &h.RunID, &h.HopNum, &h.Host, &h.IP, &h.ASN, &h.ASOrg, &h.LossPercent, &h.Sent, &h.AvgRtt, &h.BestRtt, &h.WorstRtt, &h.StDev); err == nil {
					runs[i].Hops = append(runs[i].Hops, h)
				}
			}
			hRows.Close()
		}
	}
	return runs, nil
}

func (s *Store) GetLatestMTRASPathByTarget(target string) (asPath string, asPathHash string, err error) {
	row := s.db.QueryRow(`SELECT COALESCE(as_path, ''), COALESCE(as_path_hash, '') FROM mtr_runs WHERE target = ? AND as_path_hash != '' ORDER BY id DESC LIMIT 1`, target)
	err = row.Scan(&asPath, &asPathHash)
	return asPath, asPathHash, err
}

func (s *Store) CleanupOldData(days int) error {
	cutoff := time.Now().AddDate(0, 0, -days).Format(time.RFC3339)
	_, _ = s.db.Exec(`DELETE FROM ping_samples WHERE timestamp < ?`, cutoff)
	_, _ = s.db.Exec(`DELETE FROM dns_samples WHERE timestamp < ?`, cutoff)
	_, _ = s.db.Exec(`DELETE FROM http_samples WHERE timestamp < ?`, cutoff)
	_, _ = s.db.Exec(`DELETE FROM pmtud_samples WHERE timestamp < ?`, cutoff)
	_, _ = s.db.Exec(`DELETE FROM dualstack_samples WHERE timestamp < ?`, cutoff)
	_, _ = s.db.Exec(`DELETE FROM dns_security_audits WHERE timestamp < ?`, cutoff)
	_, _ = s.db.Exec(`DELETE FROM speedtest_samples WHERE timestamp < ?`, cutoff)
	_, _ = s.db.Exec(`DELETE FROM bufferbloat_samples WHERE timestamp < ?`, cutoff)
	_, _ = s.db.Exec(`DELETE FROM audit_runs WHERE timestamp < ?`, cutoff)

	// Check if freelist has accumulated excessive deleted pages (> 2500 pages = ~10MB)
	var freePages int
	if err := s.db.QueryRow("PRAGMA freelist_count").Scan(&freePages); err == nil && freePages > 2500 {
		// Run VACUUM to reclaim physical disk space back to the host filesystem
		_, _ = s.db.Exec("VACUUM")
	}

	// Run SQLite query planner optimization
	_, _ = s.db.Exec("PRAGMA optimize")

	// Truncate SQLite WAL file immediately to prevent disk usage growth
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return nil
}

func (s *Store) GetCustomTargets() ([]CustomTarget, error) {
	query := `SELECT id, host, label, enabled, created_at FROM custom_targets ORDER BY id ASC`
	rows, err := s.db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var targets []CustomTarget
	for rows.Next() {
		var t CustomTarget
		var timeStr string
		var enabledInt int
		if err := rows.Scan(&t.ID, &t.Host, &t.Label, &enabledInt, &timeStr); err == nil {
			t.Enabled = (enabledInt == 1)
			t.CreatedAt, _ = time.Parse(time.RFC3339, timeStr)
			targets = append(targets, t)
		}
	}
	return targets, nil
}

func (s *Store) AddCustomTarget(host, label string) (int64, error) {
	if label == "" {
		label = host
	}
	query := `INSERT INTO custom_targets (host, label, enabled, created_at) VALUES (?, ?, 1, ?)`
	res, err := s.db.Exec(query, host, label, time.Now().Format(time.RFC3339))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) DeleteCustomTarget(id int64) error {
	_, err := s.db.Exec(`DELETE FROM custom_targets WHERE id = ?`, id)
	return err
}

func (s *Store) ToggleCustomTarget(id int64, enabled bool) error {
	val := 0
	if enabled {
		val = 1
	}
	_, err := s.db.Exec(`UPDATE custom_targets SET enabled = ? WHERE id = ?`, val, id)
	return err
}

func (s *Store) GetSettings() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT key, value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	settings := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err == nil {
			settings[k] = v
		}
	}
	return settings, nil
}

func (s *Store) GetSetting(key, defaultVal string) string {
	var val string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if err != nil || val == "" {
		return defaultVal
	}
	return val
}

func (s *Store) SetSetting(key, val string) error {
	_, err := s.db.Exec(`INSERT INTO settings (key, value) VALUES (?, ?) 
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, val)
	return err
}

func (s *Store) UpdateSettings(settings map[string]string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(`INSERT INTO settings (key, value) VALUES (?, ?) 
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for k, v := range settings {
		if _, err := stmt.Exec(k, v); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// CalculateMOS computes Mean Opinion Score according to ITU-T G.107 VoIP E-Model
// CalculateBurstRatio computes the Gilbert-Elliott BurstR (>= 1.0) from a sequence of packet loss samples.
// BurstR = 1.0 means isolated random losses; BurstR > 1.0 indicates consecutive burst losses.
func CalculateBurstRatio(losses []float64) float64 {
	if len(losses) == 0 {
		return 1.0
	}
	lossEvents := 0
	bursts := 0
	inBurst := false
	for _, l := range losses {
		if l > 0 {
			lossEvents++
			if !inBurst {
				bursts++
				inBurst = true
			}
		} else {
			inBurst = false
		}
	}
	if bursts == 0 || lossEvents == 0 {
		return 1.0
	}
	burstR := float64(lossEvents) / float64(bursts)
	if burstR < 1.0 {
		burstR = 1.0
	} else if burstR > 5.0 {
		burstR = 5.0
	}
	return burstR
}

func CalculateMOS(avgRtt, jitter, packetLoss float64) (float64, string, float64) {
	return CalculateMOSWithBurst(avgRtt, jitter, packetLoss, 1.0)
}

// CalculateMOSWithBurst computes the ITU-T G.107 E-Model R-factor and MOS score
// incorporating the BurstR (burstiness) impairment factor Ie-eff.
func CalculateMOSWithBurst(avgRtt, jitter, packetLoss, burstR float64) (float64, string, float64) {
	if avgRtt <= 0 {
		return 4.41, "KRYSTALICZNA (Idealny VoIP/E-sport)", 93.2
	}
	if burstR < 1.0 {
		burstR = 1.0
	}
	r := 93.2
	d := avgRtt + 2.0*jitter
	var id float64
	if d < 160.0 {
		id = 0.024 * d
	} else {
		id = 0.024*d + 0.11*(d-160.0)
	}

	ie := 0.0
	if packetLoss > 0 {
		// ITU-T G.107 E-Model: Ie-eff = Ie + (95 - Ie) * Ppl / ((Ppl / BurstR) + Bpl)
		const bpl = 10.0
		ie = 95.0 * packetLoss / ((packetLoss / burstR) + bpl)
		if ie > 65.0 {
			ie = 65.0
		}
	}

	r = r - id - ie
	if r < 0 {
		r = 0
	} else if r > 100 {
		r = 100
	}

	mos := 1.0 + 0.035*r + r*(r-60.0)*(100.0-r)*0.000007
	if mos < 1.0 {
		mos = 1.0
	} else if mos > 4.5 {
		mos = 4.5
	}

	var quality string
	switch {
	case mos >= 4.3:
		quality = "KRYSTALICZNA (Idealny VoIP/E-sport)"
	case mos >= 4.0:
		quality = "BARDZO DOBRA (Płynny Teams/Zoom)"
	case mos >= 3.6:
		quality = "DOBRA (Drobne mikro-zacięcia)"
	case mos >= 3.1:
		quality = "ŚREDNIA (Słyszalny robogłos/lag)"
	default:
		quality = "KRYTYCZNA (Zrywanie połączeń)"
	}

	return mos, quality, r
}

func (s *Store) SaveBufferbloatSample(sample BufferbloatSample) error {
	query := `INSERT INTO bufferbloat_samples 
		(timestamp, grade, idle_rtt, download_rtt, download_delta, upload_rtt, upload_delta, download_mbps, upload_mbps, recommendation)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.db.Exec(query,
		sample.Timestamp.Format(time.RFC3339),
		sample.Grade,
		sample.IdleRtt,
		sample.DownloadRtt,
		sample.DownloadDelta,
		sample.UploadRtt,
		sample.UploadDelta,
		sample.DownloadMbps,
		sample.UploadMbps,
		sample.Recommendation,
	)
	return err
}

func (s *Store) GetLatestBufferbloatSample() (*BufferbloatSample, error) {
	query := `SELECT id, timestamp, grade, idle_rtt, download_rtt, download_delta, upload_rtt, upload_delta, download_mbps, upload_mbps, recommendation
		FROM bufferbloat_samples ORDER BY id DESC LIMIT 1`
	row := s.db.QueryRow(query)

	var b BufferbloatSample
	var timeStr string
	err := row.Scan(&b.ID, &timeStr, &b.Grade, &b.IdleRtt, &b.DownloadRtt, &b.DownloadDelta, &b.UploadRtt, &b.UploadDelta, &b.DownloadMbps, &b.UploadMbps, &b.Recommendation)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	b.Timestamp, _ = time.Parse(time.RFC3339, timeStr)
	return &b, nil
}

func (s *Store) GetBufferbloatHistory(since time.Time) ([]BufferbloatSample, error) {
	sinceStr := since.Format(time.RFC3339)
	query := `SELECT id, timestamp, grade, idle_rtt, download_rtt, download_delta, upload_rtt, upload_delta, download_mbps, upload_mbps, recommendation
		FROM bufferbloat_samples WHERE timestamp >= ? ORDER BY id DESC LIMIT 50`
	rows, err := s.db.Query(query, sinceStr)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []BufferbloatSample
	for rows.Next() {
		var b BufferbloatSample
		var timeStr string
		if err := rows.Scan(&b.ID, &timeStr, &b.Grade, &b.IdleRtt, &b.DownloadRtt, &b.DownloadDelta, &b.UploadRtt, &b.UploadDelta, &b.DownloadMbps, &b.UploadMbps, &b.Recommendation); err == nil {
			b.Timestamp, _ = time.Parse(time.RFC3339, timeStr)
			list = append(list, b)
		}
	}
	return list, nil
}

func (s *Store) GetDNSResolverComparison(since time.Time) ([]DNSResolverStats, error) {
	sinceStr := since.Format(time.RFC3339)
	query := `SELECT resolver, 
		AVG(duration_ms), 
		MIN(duration_ms), 
		MAX(duration_ms), 
		COUNT(*),
		SUM(CASE WHEN success = 1 THEN 1 ELSE 0 END)
		FROM dns_samples 
		WHERE timestamp >= ? 
		GROUP BY resolver
		ORDER BY AVG(duration_ms) ASC`
	rows, err := s.db.Query(query, sinceStr)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []DNSResolverStats
	fastestDuration := 999999.0

	for rows.Next() {
		var r DNSResolverStats
		var total, succ int
		if err := rows.Scan(&r.Resolver, &r.AvgDurationMs, &r.MinDurationMs, &r.MaxDurationMs, &total, &succ); err == nil {
			r.TotalQueries = total
			if total > 0 {
				r.SuccessRate = (float64(succ) / float64(total)) * 100.0
			}
			switch r.Resolver {
			case "system":
				r.Label = "Domyślny DNS (Operator ISP)"
			case "1.1.1.1":
				r.Label = "Cloudflare DNS (1.1.1.1)"
			case "8.8.8.8":
				r.Label = "Google Public DNS (8.8.8.8)"
			case "9.9.9.9":
				r.Label = "Quad9 Security DNS (9.9.9.9)"
			case "208.67.222.222":
				r.Label = "Cisco OpenDNS (208.67.222.222)"
			case "94.140.14.14":
				r.Label = "AdGuard DNS (94.140.14.14)"
			case "4.2.2.2":
				r.Label = "Level3 / Lumen Transit (4.2.2.2)"
			default:
				r.Label = r.Resolver
			}
			if r.AvgDurationMs < fastestDuration && r.SuccessRate > 50 {
				fastestDuration = r.AvgDurationMs
			}
			list = append(list, r)
		}
	}

	for i := range list {
		if list[i].AvgDurationMs == fastestDuration {
			list[i].IsFastest = true
		}
	}

	return list, nil
}

func (s *Store) SaveAuditRun(r *AuditRun) (int64, error) {
	if r.Timestamp.IsZero() {
		r.Timestamp = time.Now()
	}
	query := `INSERT INTO audit_runs (
		timestamp, reason, avg_ping_ms, min_ping_ms, max_ping_ms, jitter_ms, packet_loss,
		mos_score, mos_quality, download_mbps, upload_mbps, sla_realization_percent,
		bufferbloat_grade, bufferbloat_idle_rtt, bufferbloat_dl_delta, bufferbloat_ul_delta,
		fastest_dns, fastest_dns_ms, mtr_target, mtr_hops_count, mtr_max_loss, mtr_worst_hop,
		overall_status, summary, details_json
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	res, err := s.db.Exec(query,
		r.Timestamp.Format(time.RFC3339),
		r.Reason,
		r.AvgPingMs,
		r.MinPingMs,
		r.MaxPingMs,
		r.JitterMs,
		r.PacketLoss,
		r.MOSScore,
		r.MOSQuality,
		r.DownloadMbps,
		r.UploadMbps,
		r.SLARealizationPercent,
		r.BufferbloatGrade,
		r.BufferbloatIdleRtt,
		r.BufferbloatDlDelta,
		r.BufferbloatUlDelta,
		r.FastestDNS,
		r.FastestDNSMs,
		r.MTRTarget,
		r.MTRHopsCount,
		r.MTRMaxLoss,
		r.MTRWorstHop,
		r.OverallStatus,
		r.Summary,
		r.DetailsJSON,
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err == nil {
		r.ID = id
	}
	return id, err
}

func scanAuditRun(scanner interface{ Scan(dest ...interface{}) error }) (*AuditRun, error) {
	var r AuditRun
	var timeStr string
	var detailsJSON sql.NullString
	err := scanner.Scan(
		&r.ID, &timeStr, &r.Reason, &r.AvgPingMs, &r.MinPingMs, &r.MaxPingMs, &r.JitterMs, &r.PacketLoss,
		&r.MOSScore, &r.MOSQuality, &r.DownloadMbps, &r.UploadMbps, &r.SLARealizationPercent,
		&r.BufferbloatGrade, &r.BufferbloatIdleRtt, &r.BufferbloatDlDelta, &r.BufferbloatUlDelta,
		&r.FastestDNS, &r.FastestDNSMs, &r.MTRTarget, &r.MTRHopsCount, &r.MTRMaxLoss, &r.MTRWorstHop,
		&r.OverallStatus, &r.Summary, &detailsJSON,
	)
	if err != nil {
		return nil, err
	}
	r.Timestamp, _ = time.Parse(time.RFC3339, timeStr)
	r.DetailsJSON = detailsJSON.String
	return &r, nil
}

func (s *Store) GetLatestAuditRun() (*AuditRun, error) {
	query := `SELECT id, timestamp, reason, avg_ping_ms, min_ping_ms, max_ping_ms, jitter_ms, packet_loss,
		mos_score, mos_quality, download_mbps, upload_mbps, sla_realization_percent,
		bufferbloat_grade, bufferbloat_idle_rtt, bufferbloat_dl_delta, bufferbloat_ul_delta,
		fastest_dns, fastest_dns_ms, mtr_target, mtr_hops_count, mtr_max_loss, mtr_worst_hop,
		overall_status, summary, COALESCE(details_json, '')
		FROM audit_runs ORDER BY id DESC LIMIT 1`
	row := s.db.QueryRow(query)
	r, err := scanAuditRun(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return r, err
}

func (s *Store) GetAuditRunByID(id int64) (*AuditRun, error) {
	query := `SELECT id, timestamp, reason, avg_ping_ms, min_ping_ms, max_ping_ms, jitter_ms, packet_loss,
		mos_score, mos_quality, download_mbps, upload_mbps, sla_realization_percent,
		bufferbloat_grade, bufferbloat_idle_rtt, bufferbloat_dl_delta, bufferbloat_ul_delta,
		fastest_dns, fastest_dns_ms, mtr_target, mtr_hops_count, mtr_max_loss, mtr_worst_hop,
		overall_status, summary, COALESCE(details_json, '')
		FROM audit_runs WHERE id = ?`
	row := s.db.QueryRow(query, id)
	r, err := scanAuditRun(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return r, err
}

func (s *Store) GetAuditRuns(limit int, since time.Time) ([]AuditRun, error) {
	if limit <= 0 {
		limit = 100
	}
	var query string
	var args []interface{}
	if !since.IsZero() {
		query = `SELECT id, timestamp, reason, avg_ping_ms, min_ping_ms, max_ping_ms, jitter_ms, packet_loss,
			mos_score, mos_quality, download_mbps, upload_mbps, sla_realization_percent,
			bufferbloat_grade, bufferbloat_idle_rtt, bufferbloat_dl_delta, bufferbloat_ul_delta,
			fastest_dns, fastest_dns_ms, mtr_target, mtr_hops_count, mtr_max_loss, mtr_worst_hop,
			overall_status, summary, COALESCE(details_json, '')
			FROM audit_runs WHERE timestamp >= ? ORDER BY id DESC LIMIT ?`
		args = append(args, since.Format(time.RFC3339), limit)
	} else {
		query = `SELECT id, timestamp, reason, avg_ping_ms, min_ping_ms, max_ping_ms, jitter_ms, packet_loss,
			mos_score, mos_quality, download_mbps, upload_mbps, sla_realization_percent,
			bufferbloat_grade, bufferbloat_idle_rtt, bufferbloat_dl_delta, bufferbloat_ul_delta,
			fastest_dns, fastest_dns_ms, mtr_target, mtr_hops_count, mtr_max_loss, mtr_worst_hop,
			overall_status, summary, COALESCE(details_json, '')
			FROM audit_runs ORDER BY id DESC LIMIT ?`
		args = append(args, limit)
	}

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []AuditRun
	for rows.Next() {
		r, err := scanAuditRun(rows)
		if err == nil && r != nil {
			list = append(list, *r)
		}
	}
	return list, nil
}


// ShrinkMemory asks SQLite to release as much cached page memory as possible back to the allocator.
func (s *Store) ShrinkMemory() {
	if s == nil || s.db == nil {
		return
	}
	_, _ = s.db.Exec(`PRAGMA shrink_memory;`)
}
