package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Version is the single source of truth for the NetProbe application version.
const Version = "0.11.11"

type Config struct {
	Port                     string
	DataDir                  string
	RouterIP                 string
	PingInterval             time.Duration
	DNSInterval              time.Duration
	HTTPInterval             time.Duration
	SpeedtestInterval        time.Duration
	AuditInterval            time.Duration
	AutoMTROnLoss            bool
	MTRTarget                string
	AdditionalTargets        []string
}

func Load() *Config {
	port := getEnv("PORT", "44555")
	dataDir := getEnv("DATA_DIR", "./data")
	routerIP := getEnv("ROUTER_IP", "")
	mtrTarget := getEnv("MTR_TARGET", "8.8.8.8")

	pingSec := getEnvInt("PING_INTERVAL_SEC", 180)
	dnsSec := getEnvInt("DNS_INTERVAL_SEC", 180)
	httpSec := getEnvInt("HTTP_INTERVAL_SEC", 180)
	speedtestMin := getEnvInt("SPEEDTEST_INTERVAL_MIN", 10) // every 10 minutes by default
	auditMin := getEnvInt("AUDIT_INTERVAL_MIN", 15)          // every 15 minutes by default

	autoMtr := getEnvBool("AUTO_MTR_ON_LOSS", true)

	rawTargets := getEnv("ADDITIONAL_TARGETS", "8.8.8.8,1.1.1.1,9.9.9.9,208.67.222.222,94.140.14.14,4.2.2.2")
	var additionalTargets []string
	for _, t := range strings.Split(rawTargets, ",") {
		t = strings.TrimSpace(t)
		if t != "" {
			additionalTargets = append(additionalTargets, t)
		}
	}

	return &Config{
		Port:              port,
		DataDir:           dataDir,
		RouterIP:          routerIP,
		PingInterval:      time.Duration(pingSec) * time.Second,
		DNSInterval:       time.Duration(dnsSec) * time.Second,
		HTTPInterval:      time.Duration(httpSec) * time.Second,
		SpeedtestInterval: time.Duration(speedtestMin) * time.Minute,
		AuditInterval:     time.Duration(auditMin) * time.Minute,
		AutoMTROnLoss:     autoMtr,
		MTRTarget:         mtrTarget,
		AdditionalTargets: additionalTargets,
	}
}

func getEnv(key, defaultVal string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return defaultVal
}

func getEnvInt(key string, defaultVal int) int {
	if val := os.Getenv(key); val != "" {
		if parsed, err := strconv.Atoi(val); err == nil {
			return parsed
		}
	}
	return defaultVal
}

func getEnvBool(key string, defaultVal bool) bool {
	if val := os.Getenv(key); val != "" {
		if parsed, err := strconv.ParseBool(val); err == nil {
			return parsed
		}
	}
	return defaultVal
}
