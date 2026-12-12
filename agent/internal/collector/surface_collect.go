package collector

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/rcooler/aegrail/agent/internal/fsutil"
)

type SurfaceEvent struct {
	EventTime time.Time
	Type      string
	Target    string
	Severity  string
	Message   string
	Labels    map[string]string
	Payload   map[string]any
}

const SurfaceStateSchema = "aegrail.agent.surface_state.v1"

const (
	surfaceTLSExpiryWarnDays = 14
	surfaceMaxAuxBodyBytes   = 64 << 10
)

var trackedSecurityHeaders = []string{
	"content-security-policy",
	"strict-transport-security",
	"x-frame-options",
	"x-content-type-options",
	"referrer-policy",
	"permissions-policy",
}

type SurfaceCheckOptions struct {
	Domain       string
	URL          string
	CheckTLS     bool
	CheckHeaders bool
	CheckDNS     bool
	Timeout        time.Duration
	StatePath      string
	NoEvents       bool
	DeferStateSave bool
	Now            func() time.Time
	DialTLS      func(ctx context.Context, addr, serverName string) (*tls.ConnectionState, error)
	HTTPClient   *http.Client
	LookupHost   func(ctx context.Context, host string) ([]string, error)
	LookupCNAME  func(ctx context.Context, host string) (string, error)
	LookupMX     func(ctx context.Context, host string) ([]*net.MX, error)
	LookupTXT    func(ctx context.Context, host string) ([]string, error)
}

type SurfaceTLSSnapshot struct {
	Subject           string   `json:"subject,omitempty"`
	Issuer            string   `json:"issuer,omitempty"`
	SHA256Fingerprint string   `json:"sha256_fingerprint,omitempty"`
	NotBefore         string   `json:"not_before,omitempty"`
	NotAfter          string   `json:"not_after,omitempty"`
	DaysRemaining     int      `json:"days_remaining"`
	SANs              []string `json:"sans,omitempty"`
}

type SurfaceHeadersSnapshot struct {
	URL               string            `json:"url,omitempty"`
	StatusCode        int               `json:"status_code,omitempty"`
	Headers           map[string]string `json:"headers,omitempty"`
	RobotsSHA256      string            `json:"robots_sha256,omitempty"`
	SecurityTxtSHA256 string            `json:"security_txt_sha256,omitempty"`
}

type SurfaceDNSSnapshot struct {
	A     []string `json:"a,omitempty"`
	AAAA  []string `json:"aaaa,omitempty"`
	CNAME string   `json:"cname,omitempty"`
	MX    []string `json:"mx,omitempty"`
	TXT   []string `json:"txt,omitempty"`
}

type SurfaceSnapshot struct {
	Schema    string                  `json:"schema"`
	Domain    string                  `json:"domain"`
	CheckedAt time.Time               `json:"checked_at"`
	TLS       *SurfaceTLSSnapshot     `json:"tls,omitempty"`
	Headers   *SurfaceHeadersSnapshot `json:"headers,omitempty"`
	DNS       *SurfaceDNSSnapshot     `json:"dns,omitempty"`
}

type SurfaceCheckResult struct {
	Domain    string
	Baselined bool
	Snapshot  SurfaceSnapshot
	Events    []SurfaceEvent
	Warnings  []string
}

func CollectSurface(ctx context.Context, options SurfaceCheckOptions) (SurfaceCheckResult, error) {
	targetDomain, targetURL, err := resolveSurfaceTarget(options.Domain, options.URL)
	if err != nil {
		return SurfaceCheckResult{}, err
	}
	if !options.CheckTLS && !options.CheckHeaders && !options.CheckDNS {
		options.CheckTLS = true
		options.CheckHeaders = true
		options.CheckDNS = true
	}
	timeout := options.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	nowFn := options.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	var previous SurfaceSnapshot
	hadState := false
	if strings.TrimSpace(options.StatePath) != "" {
		if data, readErr := os.ReadFile(options.StatePath); readErr == nil {
			if unmarshalErr := json.Unmarshal(data, &previous); unmarshalErr == nil && previous.Domain != "" {
				hadState = true
			}
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return SurfaceCheckResult{}, readErr
		}
	}

	snap := SurfaceSnapshot{
		Schema:    SurfaceStateSchema,
		Domain:    targetDomain,
		CheckedAt: now,
	}
	if hadState {
		// Retain each component's last successful baseline so a transient
		// network or probe error never erases drift history.
		snap.TLS = previous.TLS
		snap.Headers = previous.Headers
		snap.DNS = previous.DNS
	}
	result := SurfaceCheckResult{
		Domain:    targetDomain,
		Baselined: !hadState,
	}

	if options.CheckTLS {
		tlsSnap, tlsErr := inspectSurfaceTLS(ctx, targetURL, timeout, now, options.DialTLS)
		if tlsErr != nil {
			result.Warnings = append(result.Warnings, "tls: "+tlsErr.Error())
		} else {
			snap.TLS = &tlsSnap
		}
	}
	if options.CheckHeaders {
		hdrSnap, hdrErr := inspectSurfaceHeaders(ctx, targetURL, timeout, options.HTTPClient)
		if hdrErr != nil {
			result.Warnings = append(result.Warnings, "headers: "+hdrErr.Error())
		} else {
			snap.Headers = &hdrSnap
		}
	}
	if options.CheckDNS {
		dnsSnap, dnsErr := inspectSurfaceDNS(ctx, targetDomain, timeout, options)
		if dnsErr != nil {
			result.Warnings = append(result.Warnings, "dns: "+dnsErr.Error())
		} else {
			snap.DNS = &dnsSnap
		}
	}

	result.Snapshot = snap
	if !options.NoEvents {
		result.Events = diffSurfaceSnapshots(previous, hadState, snap, now)
	}
	if !options.DeferStateSave && strings.TrimSpace(options.StatePath) != "" {
		if err := saveSurfaceState(options.StatePath, snap); err != nil {
			return result, err
		}
	}
	return result, nil
}

// CommitSurfaceState persists a surface check snapshot after its events have
// been durably queued.
func CommitSurfaceState(statePath string, snap SurfaceSnapshot) error {
	if strings.TrimSpace(statePath) == "" {
		return nil
	}
	return saveSurfaceState(statePath, snap)
}

func resolveSurfaceTarget(rawDomain, rawURL string) (string, string, error) {
	rawDomain = strings.TrimSpace(rawDomain)
	rawURL = strings.TrimSpace(rawURL)
	if rawURL != "" {
		parsed, err := url.Parse(rawURL)
		if err != nil || !parsed.IsAbs() || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
			return "", "", fmt.Errorf("surface url %q must be an absolute http or https URL", rawURL)
		}
		if rawDomain == "" {
			rawDomain = parsed.Hostname()
		}
		return strings.ToLower(rawDomain), rawURL, nil
	}
	if rawDomain == "" {
		return "", "", errors.New("surface domain or url is required")
	}
	cleanDomain := strings.ToLower(strings.TrimSuffix(rawDomain, "."))
	return cleanDomain, "https://" + cleanDomain + "/", nil
}

func inspectSurfaceTLS(
	ctx context.Context,
	rawURL string,
	timeout time.Duration,
	now time.Time,
	dialFn func(ctx context.Context, addr, serverName string) (*tls.ConnectionState, error),
) (SurfaceTLSSnapshot, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return SurfaceTLSSnapshot{}, err
	}
	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(host, port)

	var state *tls.ConnectionState
	if dialFn != nil {
		state, err = dialFn(ctx, addr, host)
		if err != nil {
			return SurfaceTLSSnapshot{}, err
		}
	} else {
		dialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: timeout},
			Config:    &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		}
		dialCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		conn, dialErr := dialer.DialContext(dialCtx, "tcp", addr)
		if dialErr != nil {
			return SurfaceTLSSnapshot{}, dialErr
		}
		defer conn.Close()
		tlsConn, ok := conn.(*tls.Conn)
		if !ok {
			return SurfaceTLSSnapshot{}, errors.New("unexpected non-TLS connection")
		}
		cs := tlsConn.ConnectionState()
		state = &cs
	}
	if state == nil || len(state.PeerCertificates) == 0 {
		return SurfaceTLSSnapshot{}, errors.New("no peer certificates returned")
	}
	leaf := state.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	sans := append([]string(nil), leaf.DNSNames...)
	slices.Sort(sans)
	daysRemaining := int(leaf.NotAfter.UTC().Sub(now).Hours() / 24)
	return SurfaceTLSSnapshot{
		Subject:           leaf.Subject.String(),
		Issuer:            leaf.Issuer.String(),
		SHA256Fingerprint: hex.EncodeToString(sum[:]),
		NotBefore:         leaf.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:          leaf.NotAfter.UTC().Format(time.RFC3339),
		DaysRemaining:     daysRemaining,
		SANs:              sans,
	}, nil
}

func inspectSurfaceHeaders(ctx context.Context, rawURL string, timeout time.Duration, client *http.Client) (SurfaceHeadersSnapshot, error) {
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return http.ErrUseLastResponse
				}
				return nil
			},
		}
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return SurfaceHeadersSnapshot{}, err
	}
	req.Header.Set("User-Agent", "AegrailSurfaceMonitor/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return SurfaceHeadersSnapshot{}, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	headers := map[string]string{}
	for _, key := range trackedSecurityHeaders {
		if val := strings.TrimSpace(resp.Header.Get(key)); val != "" {
			headers[key] = val
		}
	}
	snap := SurfaceHeadersSnapshot{
		URL:        rawURL,
		StatusCode: resp.StatusCode,
		Headers:    headers,
	}
	if parsed, parseErr := url.Parse(rawURL); parseErr == nil {
		base := parsed.Scheme + "://" + parsed.Host
		snap.RobotsSHA256 = fetchAuxHash(ctx, client, base+"/robots.txt", timeout)
		snap.SecurityTxtSHA256 = fetchAuxHash(ctx, client, base+"/.well-known/security.txt", timeout)
	}
	return snap, nil
}

func fetchAuxHash(ctx context.Context, client *http.Client, targetURL string, timeout time.Duration) string {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "AegrailSurfaceMonitor/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, surfaceMaxAuxBodyBytes))
	if err != nil || len(body) == 0 {
		return ""
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func inspectSurfaceDNS(ctx context.Context, host string, timeout time.Duration, options SurfaceCheckOptions) (SurfaceDNSSnapshot, error) {
	dnsCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resolver := net.DefaultResolver

	lookupHost := options.LookupHost
	if lookupHost == nil {
		lookupHost = resolver.LookupHost
	}
	lookupCNAME := options.LookupCNAME
	if lookupCNAME == nil {
		lookupCNAME = resolver.LookupCNAME
	}
	lookupMX := options.LookupMX
	if lookupMX == nil {
		lookupMX = resolver.LookupMX
	}
	lookupTXT := options.LookupTXT
	if lookupTXT == nil {
		lookupTXT = resolver.LookupTXT
	}

	snap := SurfaceDNSSnapshot{}
	addrs, err := lookupHost(dnsCtx, host)
	if err != nil {
		return SurfaceDNSSnapshot{}, err
	}
	for _, raw := range addrs {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			snap.A = append(snap.A, ip.String())
		} else {
			snap.AAAA = append(snap.AAAA, ip.String())
		}
	}
	slices.Sort(snap.A)
	slices.Sort(snap.AAAA)
	snap.A = slices.Compact(snap.A)
	snap.AAAA = slices.Compact(snap.AAAA)

	if cname, cnameErr := lookupCNAME(dnsCtx, host); cnameErr == nil {
		clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cname), "."))
		if clean != "" && clean != strings.ToLower(strings.TrimSuffix(host, ".")) {
			snap.CNAME = clean
		}
	}
	if mxs, mxErr := lookupMX(dnsCtx, host); mxErr == nil {
		for _, mx := range mxs {
			if mx == nil {
				continue
			}
			snap.MX = append(snap.MX, fmt.Sprintf("%d:%s", mx.Pref, strings.ToLower(strings.TrimSuffix(strings.TrimSpace(mx.Host), "."))))
		}
		slices.Sort(snap.MX)
		snap.MX = slices.Compact(snap.MX)
	}
	if txts, txtErr := lookupTXT(dnsCtx, host); txtErr == nil {
		for _, txt := range txts {
			t := strings.TrimSpace(txt)
			if t != "" {
				snap.TXT = append(snap.TXT, t)
			}
		}
		slices.Sort(snap.TXT)
		snap.TXT = slices.Compact(snap.TXT)
	}
	return snap, nil
}

func diffSurfaceSnapshots(previous SurfaceSnapshot, hadState bool, current SurfaceSnapshot, now time.Time) []SurfaceEvent {
	var events []SurfaceEvent

	if current.TLS != nil {
		changed := hadState && previous.TLS != nil &&
			(previous.TLS.SHA256Fingerprint != current.TLS.SHA256Fingerprint ||
				previous.TLS.Issuer != current.TLS.Issuer ||
				previous.TLS.NotAfter != current.TLS.NotAfter)
		expiring := current.TLS.DaysRemaining <= surfaceTLSExpiryWarnDays
		recovered := hadState && previous.TLS != nil && previous.TLS.DaysRemaining <= surfaceTLSExpiryWarnDays && !expiring
		if changed || expiring || recovered {
			payload := map[string]any{
				"domain":             current.Domain,
				"changed":            changed,
				"expiring":           expiring,
				"days_remaining":     current.TLS.DaysRemaining,
				"subject":            current.TLS.Subject,
				"issuer":             current.TLS.Issuer,
				"sha256_fingerprint": current.TLS.SHA256Fingerprint,
				"not_after":          current.TLS.NotAfter,
				"sans":               current.TLS.SANs,
			}
			if previous.TLS != nil {
				payload["previous_issuer"] = previous.TLS.Issuer
				payload["previous_fingerprint"] = previous.TLS.SHA256Fingerprint
				payload["previous_not_after"] = previous.TLS.NotAfter
			}
			events = append(events, SurfaceEvent{
				EventTime: now,
				Type:      "surface.tls.changed",
				Target:    current.Domain,
				Severity:  "medium",
				Message:   fmt.Sprintf("TLS certificate status changed for %s", current.Domain),
				Payload:   payload,
			})
		}
	}

	if hadState && previous.Headers != nil && current.Headers != nil {
		var added, removed, modified []string
		for _, key := range trackedSecurityHeaders {
			prevVal := previous.Headers.Headers[key]
			currVal := current.Headers.Headers[key]
			switch {
			case prevVal == "" && currVal != "":
				added = append(added, key)
			case prevVal != "" && currVal == "":
				removed = append(removed, key)
			case prevVal != currVal:
				modified = append(modified, key)
			}
		}
		robotsChanged := previous.Headers.RobotsSHA256 != current.Headers.RobotsSHA256
		securityTxtChanged := previous.Headers.SecurityTxtSHA256 != current.Headers.SecurityTxtSHA256
		if len(added) > 0 || len(removed) > 0 || len(modified) > 0 || robotsChanged || securityTxtChanged {
			events = append(events, SurfaceEvent{
				EventTime: now,
				Type:      "surface.headers.changed",
				Target:    current.Domain,
				Severity:  "medium",
				Message:   fmt.Sprintf("HTTP security headers changed for %s", current.Domain),
				Payload: map[string]any{
					"domain":               current.Domain,
					"url":                  current.Headers.URL,
					"added_headers":        added,
					"removed_headers":      removed,
					"modified_headers":     modified,
					"robots_changed":       robotsChanged,
					"security_txt_changed": securityTxtChanged,
					"previous_headers":     previous.Headers.Headers,
					"current_headers":      current.Headers.Headers,
				},
			})
		}
	}

	if hadState && previous.DNS != nil && current.DNS != nil {
		var changedRecords []string
		if !slices.Equal(previous.DNS.A, current.DNS.A) {
			changedRecords = append(changedRecords, "A")
		}
		if !slices.Equal(previous.DNS.AAAA, current.DNS.AAAA) {
			changedRecords = append(changedRecords, "AAAA")
		}
		if previous.DNS.CNAME != current.DNS.CNAME {
			changedRecords = append(changedRecords, "CNAME")
		}
		if !slices.Equal(previous.DNS.MX, current.DNS.MX) {
			changedRecords = append(changedRecords, "MX")
		}
		if !slices.Equal(previous.DNS.TXT, current.DNS.TXT) {
			changedRecords = append(changedRecords, "TXT")
		}
		if len(changedRecords) > 0 {
			events = append(events, SurfaceEvent{
				EventTime: now,
				Type:      "surface.dns.changed",
				Target:    current.Domain,
				Severity:  "medium",
				Message:   fmt.Sprintf("DNS records changed for %s (%s)", current.Domain, strings.Join(changedRecords, ", ")),
				Payload: map[string]any{
					"domain":          current.Domain,
					"changed_records": changedRecords,
					"previous":        previous.DNS,
					"current":         current.DNS,
				},
			})
		}
	}

	return events
}

func saveSurfaceState(statePath string, snap SurfaceSnapshot) error {
	if err := os.MkdirAll(filepath.Dir(statePath), 0o750); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomicSync(statePath, encoded, 0o600)
}
