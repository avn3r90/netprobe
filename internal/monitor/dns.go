package monitor

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"netprobe/internal/db"
)

type DNSResult struct {
	Domain      string
	Resolver    string
	RecordType  string
	DurationMs  float64
	Success     bool
	RCode       string
	DNSSEC      bool
	ResolvedIPs []string
	Error       string
}

type DNSSecurityAuditResult struct {
	Timestamp              time.Time `json:"timestamp"`
	DNSSECSupported        bool      `json:"dnssec_supported"`
	NXDOMAINHijack         bool      `json:"nxdomain_hijack"`
	CaptivePortalSuspected bool      `json:"captive_portal_suspected"`
	HijackDetected         bool      `json:"hijack_detected"`
	Verdict                string    `json:"verdict"`
	Diagnosis              string    `json:"diagnosis"`
}

func RunDNSCheck(domain string, resolverIP string) DNSResult {
	return RunDNSCheckByType(domain, resolverIP, "ip4")
}

// RunDNSCheckByType resolves a domain for either "ip4" (A) or "ip6" (AAAA) records.
// For explicit resolver IPs it uses raw DNS wire protocol to capture RCode, DNSSEC (AD), and IPs.
func RunDNSCheckByType(domain string, resolverIP string, network string) DNSResult {
	recordType := "A"
	qtype := dnsmessage.TypeA
	if network == "ip6" {
		recordType = "AAAA"
		qtype = dnsmessage.TypeAAAA
	} else {
		network = "ip4"
	}

	if resolverIP != "system" && resolverIP != "" {
		return RunDNSWireCheck(domain, resolverIP, qtype)
	}

	start := time.Now()
	res := DNSResult{
		Domain:     domain,
		Resolver:   "system",
		RecordType: recordType,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	ips, err := net.DefaultResolver.LookupIP(ctx, network, domain)
	duration := time.Since(start)
	res.DurationMs = float64(duration.Microseconds()) / 1000.0

	if err != nil || len(ips) == 0 {
		res.Success = false
		res.RCode = "ERR"
		if err != nil {
			res.Error = err.Error()
		} else {
			res.Error = "no IPs returned"
		}
	} else {
		res.Success = true
		res.RCode = "NOERROR"
		for _, ip := range ips {
			res.ResolvedIPs = append(res.ResolvedIPs, ip.String())
		}
	}

	return res
}

// RunDNSWireCheck sends a raw UDP DNS query with EDNS0 DO=1 (DNSSEC OK) to capture RCode, AD flag, and answer IPs.
func RunDNSWireCheck(domain string, resolverIP string, qtype dnsmessage.Type) DNSResult {
	start := time.Now()
	recType := "A"
	if qtype == dnsmessage.TypeAAAA {
		recType = "AAAA"
	}

	res := DNSResult{
		Domain:     domain,
		Resolver:   resolverIP,
		RecordType: recType,
	}

	fqdn := domain
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}
	name, err := dnsmessage.NewName(fqdn)
	if err != nil {
		res.Error = err.Error()
		res.RCode = "FORMERR"
		return res
	}

	txID := uint16(rand.Intn(65535))
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               txID,
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{
			{
				Name:  name,
				Type:  qtype,
				Class: dnsmessage.ClassINET,
			},
		},
	}

	var opt dnsmessage.OPTResource
	_ = opt
	packed, err := packDNSQueryWithEDNS0(msg)
	if err != nil {
		res.Error = err.Error()
		res.RCode = "PACKERR"
		return res
	}

	addr := resolverIP
	if _, _, splitErr := net.SplitHostPort(resolverIP); splitErr != nil {
		addr = net.JoinHostPort(resolverIP, "53")
	}

	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		res.DurationMs = float64(time.Since(start).Microseconds()) / 1000.0
		res.Error = err.Error()
		res.RCode = "DIALERR"
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))

	if _, err := conn.Write(packed); err != nil {
		res.DurationMs = float64(time.Since(start).Microseconds()) / 1000.0
		res.Error = err.Error()
		res.RCode = "WRITEERR"
		return res
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	res.DurationMs = float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		res.Error = err.Error()
		res.RCode = "TIMEOUT"
		return res
	}

	var p dnsmessage.Parser
	hdr, err := p.Start(buf[:n])
	if err != nil {
		res.Error = err.Error()
		res.RCode = "PARSEERR"
		return res
	}

	res.RCode = rcodeToString(hdr.RCode)
	res.DNSSEC = hdr.AuthenticData

	_ = p.SkipAllQuestions()
	for {
		ansHdr, err := p.AnswerHeader()
		if err != nil {
			break
		}
		switch ansHdr.Type {
		case dnsmessage.TypeA:
			if aRes, err := p.AResource(); err == nil {
				res.ResolvedIPs = append(res.ResolvedIPs, net.IP(aRes.A[:]).String())
			} else {
				_ = p.SkipAnswer()
			}
		case dnsmessage.TypeAAAA:
			if aaaaRes, err := p.AAAAResource(); err == nil {
				res.ResolvedIPs = append(res.ResolvedIPs, net.IP(aaaaRes.AAAA[:]).String())
			} else {
				_ = p.SkipAnswer()
			}
		default:
			_ = p.SkipAnswer()
		}
	}

	res.Success = (hdr.RCode == dnsmessage.RCodeSuccess && len(res.ResolvedIPs) > 0)
	if !res.Success && res.Error == "" {
		res.Error = fmt.Sprintf("RCODE=%s (ips=%d)", res.RCode, len(res.ResolvedIPs))
	}
	return res
}

func packDNSQueryWithEDNS0(msg dnsmessage.Message) ([]byte, error) {
	b := dnsmessage.NewBuilder(nil, msg.Header)
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	for _, q := range msg.Questions {
		if err := b.Question(q); err != nil {
			return nil, err
		}
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	var rh dnsmessage.ResourceHeader
	if err := rh.SetEDNS0(4096, dnsmessage.RCodeSuccess, true); err != nil {
		return nil, err
	}
	if err := b.OPTResource(rh, dnsmessage.OPTResource{}); err != nil {
		return nil, err
	}
	return b.Finish()
}

func rcodeToString(r dnsmessage.RCode) string {
	switch r {
	case dnsmessage.RCodeSuccess:
		return "NOERROR"
	case dnsmessage.RCodeFormatError:
		return "FORMERR"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN"
	case dnsmessage.RCodeNotImplemented:
		return "NOTIMP"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE(%d)", r)
	}
}

// IsBogonOrPrivateIP checks whether an IP belongs to private, loopback, link-local, or CGNAT space.
func IsBogonOrPrivateIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		// CGNAT 100.64.0.0/10
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
	}
	return false
}

// RunDNSSecurityAudit checks DNSSEC (AD bit), NXDOMAIN hijacking, and captive portal / private IP interception.
func RunDNSSecurityAudit() DNSSecurityAuditResult {
	// 1. DNSSEC validation on signed domain (cloudflare.com)
	dnssecCheck := RunDNSWireCheck("cloudflare.com", "8.8.8.8", dnsmessage.TypeA)
	dnssecOK := dnssecCheck.Success && dnssecCheck.DNSSEC

	// 2. NXDOMAIN hijacking check against guaranteed non-existent .invalid TLD
	nxdSys := RunDNSCheckByType("netprobe-nxdomain-check.invalid", "system", "ip4")
	nxdPub := RunDNSWireCheck("netprobe-nxdomain-check.invalid", "8.8.8.8", dnsmessage.TypeA)
	nxdomainHijacked := (nxdSys.Success && len(nxdSys.ResolvedIPs) > 0) || (nxdPub.RCode == "NOERROR" && len(nxdPub.ResolvedIPs) > 0)

	// 3. Captive portal / Private IP interception check on public domains via system resolver
	sysGoogle := RunDNSCheckByType("google.com", "system", "ip4")
	captiveSuspected := false
	for _, ipStr := range sysGoogle.ResolvedIPs {
		if IsBogonOrPrivateIP(ipStr) {
			captiveSuspected = true
			break
		}
	}

	return EvaluateDNSSecurity(dnssecOK, nxdomainHijacked, captiveSuspected)
}

func EvaluateDNSSecurity(dnssecOK, nxdomainHijacked, captiveSuspected bool) DNSSecurityAuditResult {
	res := DNSSecurityAuditResult{
		Timestamp:              time.Now(),
		DNSSECSupported:        dnssecOK,
		NXDOMAINHijack:         nxdomainHijacked,
		CaptivePortalSuspected: captiveSuspected,
		HijackDetected:         nxdomainHijacked || captiveSuspected,
	}

	switch {
	case captiveSuspected:
		res.Verdict = "CAPTIVE_PORTAL_SUSPECTED"
		res.Diagnosis = "WYKRYTO PRZECHWYCENIE DNS / CAPTIVE PORTAL: domeny publiczne rozwiązują się na prywatny adres IP."
	case nxdomainHijacked:
		res.Verdict = "DNS_HIJACK_DETECTED"
		res.Diagnosis = "WYKRYTO DNS NXDOMAIN HIJACKING: resolver zwraca fałszywy adres IP zamiast NXDOMAIN dla nieistniejącej domeny."
	case !dnssecOK:
		res.Verdict = "DNSSEC_UNVERIFIED"
		res.Diagnosis = "Brak flagi AD (DNSSEC) na odpowiedzi testowej; brak oznak przekierowania NXDOMAIN ani Captive Portalu."
	default:
		res.Verdict = "DNS_HEALTHY"
		res.Diagnosis = "DNS czysty i zweryfikowany: DNSSEC (AD=1) aktywny, brak NXDOMAIN hijacking oraz brak przechwycenia Captive Portal."
	}

	return res
}

func (r DNSSecurityAuditResult) ToSample() db.DNSSecurityAudit {
	return db.DNSSecurityAudit{
		Timestamp:              r.Timestamp,
		DNSSECSupported:        r.DNSSECSupported,
		NXDOMAINHijack:         r.NXDOMAINHijack,
		CaptivePortalSuspected: r.CaptivePortalSuspected,
		HijackDetected:         r.HijackDetected,
		Verdict:                r.Verdict,
		Diagnosis:              r.Diagnosis,
	}
}

func (res DNSResult) ToSample() db.DNSSample {
	recType := res.RecordType
	if recType == "" {
		recType = "A"
	}
	return db.DNSSample{
		Timestamp:   time.Now(),
		Domain:      res.Domain,
		Resolver:    res.Resolver,
		RecordType:  recType,
		DurationMs:  res.DurationMs,
		Success:     res.Success,
		RCode:       res.RCode,
		DNSSEC:      res.DNSSEC,
		ResolvedIPs: strings.Join(res.ResolvedIPs, ","),
		Error:       res.Error,
	}
}

func (res DNSResult) String() string {
	if !res.Success {
		return fmt.Sprintf("DNS %s (%s) @ %s: FAILED (%s, %s) in %.1fms",
			res.Domain, res.RecordType, res.Resolver, res.RCode, res.Error, res.DurationMs)
	}
	return fmt.Sprintf("DNS %s (%s) @ %s: %s (AD=%v) in %.1fms",
		res.Domain, res.RecordType, res.Resolver, res.RCode, res.DNSSEC, res.DurationMs)
}
