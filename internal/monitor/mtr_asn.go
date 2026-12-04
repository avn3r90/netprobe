package monitor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"netprobe/internal/db"
)

type asnCacheEntry struct {
	asn       string
	org       string
	expiresAt time.Time
}

// ASNCache is a bounded, TTL-evicting in-memory cache for IP-to-ASN mappings.
type ASNCache struct {
	mu         sync.RWMutex
	entries    map[string]asnCacheEntry
	maxEntries int
	ttl        time.Duration
}

var defaultASNCache = &ASNCache{
	entries:    make(map[string]asnCacheEntry),
	maxEntries: 500,
	ttl:        24 * time.Hour,
}

func (c *ASNCache) Get(ip string) (string, string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	e, ok := c.entries[ip]
	if !ok || time.Now().After(e.expiresAt) {
		return "", "", false
	}
	return e.asn, e.org, true
}

func (c *ASNCache) Set(ip, asn, org string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.entries) >= c.maxEntries {
		now := time.Now()
		for k, v := range c.entries {
			if now.After(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		// If still at capacity, evict an arbitrary oldest entry
		if len(c.entries) >= c.maxEntries {
			for k := range c.entries {
				delete(c.entries, k)
				break
			}
		}
	}

	c.entries[ip] = asnCacheEntry{
		asn:       asn,
		org:       org,
		expiresAt: time.Now().Add(c.ttl),
	}
}

// LookupASN resolves an IPv4 address to its ASN and organization name using Team Cymru DNS TXT.
func LookupASN(ipStr string) (string, string) {
	ipStr = strings.TrimSpace(ipStr)
	if ipStr == "" || ipStr == "*" || ipStr == "???" {
		return "", ""
	}
	if IsBogonOrPrivateIP(ipStr) {
		return "LOCAL", "Sieć lokalna / LAN"
	}

	if asn, org, ok := defaultASNCache.Get(ipStr); ok {
		return asn, org
	}

	ip := net.ParseIP(ipStr)
	if ip == nil {
		return "", ""
	}
	ip4 := ip.To4()
	if ip4 == nil {
		// IPv6 nibble reversal could be added here; skip gracefully for now
		return "", ""
	}

	revQuery := fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", ip4[3], ip4[2], ip4[1], ip4[0])
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	txts, err := net.DefaultResolver.LookupTXT(ctx, revQuery)
	if err != nil || len(txts) == 0 {
		return "", ""
	}

	// Format: "15169 | 8.8.8.0/24 | US | arin | 2023-12-28"
	parts := strings.Split(txts[0], "|")
	if len(parts) == 0 {
		return "", ""
	}
	rawASN := strings.Fields(strings.TrimSpace(parts[0]))
	if len(rawASN) == 0 || rawASN[0] == "NA" {
		return "", ""
	}
	asn := "AS" + rawASN[0]
	org := ""

	// Lookup AS organization name: AS15169.asn.cymru.com
	ctxOrg, cancelOrg := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelOrg()
	orgTxts, err := net.DefaultResolver.LookupTXT(ctxOrg, asn+".asn.cymru.com")
	if err == nil && len(orgTxts) > 0 {
		// Format: "15169 | US | arin | 2000-03-30 | GOOGLE, US"
		orgParts := strings.Split(orgTxts[0], "|")
		if len(orgParts) >= 5 {
			org = strings.TrimSpace(orgParts[4])
		}
	}

	defaultASNCache.Set(ipStr, asn, org)
	return asn, org
}

// EnrichMTRHopsWithASN populates ASN and ASOrg on each hop using a bounded worker pool (max 4).
func EnrichMTRHopsWithASN(hops []db.MTRHop) {
	if len(hops) == 0 {
		return
	}
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup

	for i := range hops {
		if hops[i].IP == "" && hops[i].Host != "" {
			if net.ParseIP(hops[i].Host) != nil {
				hops[i].IP = hops[i].Host
			}
		}
		if hops[i].IP == "" || hops[i].IP == "*" || hops[i].IP == "???" {
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			asn, org := LookupASN(hops[idx].IP)
			hops[idx].ASN = asn
			hops[idx].ASOrg = org
		}(i)
	}
	wg.Wait()
}

// ComputeASPath builds a deduplicated AS-path string (e.g. "AS1234 -> AS3356 -> AS15169")
// and a deterministic 12-char SHA-256 hash for Route Diff / REROUTE detection.
func ComputeASPath(hops []db.MTRHop) (asPath string, pathHash string) {
	var chain []string
	last := ""
	for _, h := range hops {
		if h.ASN == "" || h.ASN == "LOCAL" {
			continue
		}
		if h.ASN != last {
			chain = append(chain, h.ASN)
			last = h.ASN
		}
	}
	if len(chain) == 0 {
		return "", ""
	}
	asPath = strings.Join(chain, " -> ")
	sum := sha256.Sum256([]byte(asPath))
	pathHash = hex.EncodeToString(sum[:])[:12]
	return asPath, pathHash
}
