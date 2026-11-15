package monitor

import (
	"context"
	"fmt"
	"net"
	"time"

	"netprobe/internal/db"
)

type DNSResult struct {
	Domain     string
	Resolver   string
	DurationMs float64
	Success    bool
	Error      string
}

func RunDNSCheck(domain string, resolverIP string) DNSResult {
	start := time.Now()
	res := DNSResult{
		Domain:   domain,
		Resolver: resolverIP,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var resolver *net.Resolver
	if resolverIP == "system" || resolverIP == "" {
		resolver = net.DefaultResolver
		res.Resolver = "system"
	} else {
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: 2 * time.Second}
				addr := resolverIP
				if _, _, err := net.SplitHostPort(resolverIP); err != nil {
					addr = net.JoinHostPort(resolverIP, "53")
				}
				return d.DialContext(ctx, "udp", addr)
			},
		}
	}

	ips, err := resolver.LookupIP(ctx, "ip4", domain)
	duration := time.Since(start)
	res.DurationMs = float64(duration.Microseconds()) / 1000.0

	if err != nil || len(ips) == 0 {
		res.Success = false
		if err != nil {
			res.Error = err.Error()
		} else {
			res.Error = "no IPs returned"
		}
	} else {
		res.Success = true
	}

	return res
}

func (res DNSResult) ToSample() db.DNSSample {
	return db.DNSSample{
		Timestamp:  time.Now(),
		Domain:     res.Domain,
		Resolver:   res.Resolver,
		DurationMs: res.DurationMs,
		Success:    res.Success,
		Error:      res.Error,
	}
}

func (res DNSResult) String() string {
	if !res.Success {
		return fmt.Sprintf("DNS %s @ %s: FAILED (%s) in %.1fms", res.Domain, res.Resolver, res.Error, res.DurationMs)
	}
	return fmt.Sprintf("DNS %s @ %s: OK in %.1fms", res.Domain, res.Resolver, res.DurationMs)
}
