package collector

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func makeTestCertificate(t *testing.T, cn, issuerCN string, notAfter time.Time) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		Issuer:       pkix.Name{CommonName: issuerCN},
		NotBefore:    notAfter.Add(-30 * 24 * time.Hour),
		NotAfter:     notAfter,
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

func TestCollectSurfaceDetectsTLSHeadersAndDNSDrift(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	statePath := filepath.Join(t.TempDir(), "surface.json")

	csp := "default-src 'self'"
	robots := "User-agent: *\nDisallow: /admin"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			_, _ = w.Write([]byte(robots))
		case "/.well-known/security.txt":
			_, _ = w.Write([]byte("Contact: mailto:sec@example.test\n"))
		default:
			if csp != "" {
				w.Header().Set("Content-Security-Policy", csp)
			}
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	cert := makeTestCertificate(t, "example.test", "Let's Encrypt", now.Add(60*24*time.Hour))
	dnsIPs := []string{"192.0.2.10"}

	opts := func() SurfaceCheckOptions {
		return SurfaceCheckOptions{
			Domain:       "example.test",
			URL:          srv.URL,
			CheckTLS:     true,
			CheckHeaders: true,
			CheckDNS:     true,
			StatePath:    statePath,
			Now:          func() time.Time { return now },
			HTTPClient:   srv.Client(),
			DialTLS: func(_ context.Context, _, _ string) (*tls.ConnectionState, error) {
				return &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}, nil
			},
			LookupHost:  func(_ context.Context, _ string) ([]string, error) { return dnsIPs, nil },
			LookupCNAME: func(_ context.Context, host string) (string, error) { return host + ".", nil },
			LookupMX:    func(_ context.Context, _ string) ([]*net.MX, error) { return []*net.MX{{Host: "mail.example.test.", Pref: 10}}, nil },
			LookupTXT:   func(_ context.Context, _ string) ([]string, error) { return []string{"v=spf1 -all"}, nil },
		}
	}

	// First run captures baseline without emitting drift events.
	first, err := CollectSurface(context.Background(), opts())
	if err != nil {
		t.Fatalf("first CollectSurface: %v", err)
	}
	if !first.Baselined || len(first.Events) != 0 {
		t.Fatalf("first = baselined:%v events:%d", first.Baselined, len(first.Events))
	}

	// Second run introduces expiring cert, removed CSP, and A record change.
	cert = makeTestCertificate(t, "example.test", "Unknown CA", now.Add(5*24*time.Hour))
	csp = ""
	dnsIPs = []string{"198.51.100.42"}

	second, err := CollectSurface(context.Background(), opts())
	if err != nil {
		t.Fatalf("second CollectSurface: %v", err)
	}
	if second.Baselined {
		t.Fatal("expected second run not to be baselined")
	}
	types := map[string]bool{}
	for _, ev := range second.Events {
		types[ev.Type] = true
	}
	for _, want := range []string{"surface.tls.changed", "surface.headers.changed", "surface.dns.changed"} {
		if !types[want] {
			t.Fatalf("missing event %s; got %+v", want, types)
		}
	}
}

func TestCollectSurfacePreservesBaselineAcrossTransientError(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	statePath := filepath.Join(t.TempDir(), "surface.json")
	cert1 := makeTestCertificate(t, "example.test", "Let's Encrypt", now.Add(60*24*time.Hour))
	cert2 := makeTestCertificate(t, "example.test", "Other CA", now.Add(60*24*time.Hour))

	run := func(dial func(context.Context, string, string) (*tls.ConnectionState, error)) SurfaceCheckResult {
		t.Helper()
		res, err := CollectSurface(context.Background(), SurfaceCheckOptions{
			Domain:   "example.test",
			CheckTLS: true,
			StatePath: statePath,
			Now:      func() time.Time { return now },
			DialTLS:  dial,
		})
		if err != nil {
			t.Fatalf("CollectSurface: %v", err)
		}
		return res
	}

	// Pass 1: establish baseline with cert1.
	run(func(_ context.Context, _, _ string) (*tls.ConnectionState, error) {
		return &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert1}}, nil
	})

	// Pass 2: transient TLS dial failure must NOT erase cert1 baseline.
	failed := run(func(_ context.Context, _, _ string) (*tls.ConnectionState, error) {
		return nil, net.ErrClosed
	})
	if len(failed.Warnings) == 0 || failed.Snapshot.TLS == nil {
		t.Fatalf("expected warning and preserved TLS baseline, got warnings=%v tls=%+v", failed.Warnings, failed.Snapshot.TLS)
	}

	// Pass 3: cert2 appears -> change event MUST be emitted against cert1.
	third := run(func(_ context.Context, _, _ string) (*tls.ConnectionState, error) {
		return &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert2}}, nil
	})
	if len(third.Events) != 1 || third.Events[0].Type != "surface.tls.changed" {
		t.Fatalf("expected 1 surface.tls.changed event after transient failure, got %+v", third.Events)
	}
}
