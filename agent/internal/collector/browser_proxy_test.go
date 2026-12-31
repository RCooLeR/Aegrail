package collector

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

func TestRenderedAddressPolicy(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "169.254.1.2", "0.0.0.0", "10.1.1.1", "192.168.0.1", "100.64.0.1", "172.16.0.1", "::1", "::ffff:127.0.0.1", "fe80::1", "fd00::1", "64:ff9b::a00:1", "2002:7f00:1::1"} {
		if checkRenderedAddress("tcp", net.JoinHostPort(ip, "443"), nil) == nil {
			t.Errorf("allowed %s", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		if err := checkRenderedAddress("tcp", net.JoinHostPort(ip, "443"), nil); err != nil {
			t.Errorf("rejected %s", ip)
		}
	}
}

func TestRenderedProxyChecksHTTPAndHTTPS(t *testing.T) {
	var hits atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); w.WriteHeader(http.StatusNoContent) })
	plain := httptest.NewServer(handler)
	defer plain.Close()
	secure := httptest.NewTLSServer(handler)
	defer secure.Close()
	proxy, closeProxy, err := startRenderedProxy(t.Context(), renderedDialer.DialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer closeProxy()
	u, err := url.Parse(proxy)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{Proxy: http.ProxyURL(u)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	for _, target := range []string{plain.URL, secure.URL} {
		resp, err := client.Get(target)
		if target == plain.URL && err != nil {
			t.Fatalf("HTTP proxy denial returned a transport error: %v", err)
		}
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadGateway {
				t.Errorf("unexpected HTTP status %d", resp.StatusCode)
			}
		}
	}
	if hits.Load() != 0 {
		t.Fatal("local destination contacted")
	}
}

func TestRenderedBrowserUsesProxyForSubresources(t *testing.T) {
	if renderedChromeExecPath() == "" {
		t.Skip("set AEGRAIL_BROWSER_CHROME_PATH for Chromium integration")
	}
	var hits, blocked atomic.Int32
	local := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer local.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" {
			http.Redirect(w, r, local.URL, http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<title>Fixture</title><img src="%s"><img src="/other">`, local.URL)
	}))
	defer site.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	proxy, closeProxy, err := startRenderedProxy(ctx, func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == "fixture.test:80" {
			return (&net.Dialer{}).DialContext(ctx, network, site.Listener.Addr().String())
		}
		if address == local.Listener.Addr().String() {
			blocked.Add(1)
			return renderedDialer.DialContext(ctx, network, address)
		}
		return nil, errNonPublicAddress
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeProxy()
	runtime, err := newRenderedChromeRuntime()
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Cleanup()
	alloc, stopAlloc := chromedp.NewExecAllocator(ctx, renderedChromeAllocatorOptions(AegrailCrawlerUserAgent, runtime, false, proxy)...)
	browser, stopBrowser := chromedp.NewContext(alloc)
	defer shutdownRenderedChrome(browser, stopBrowser, stopAlloc)
	if err := chromedp.Do(browser, chromedp.Navigate("http://fixture.test/")); err != nil {
		t.Fatal(err)
	}
	title, err := chromedp.Run(browser, chromedp.Evaluate[string]("document.title"))
	if err != nil || title != "Fixture" || hits.Load() != 0 || blocked.Load() == 0 {
		t.Fatalf("title=%q local=%d blocked=%d err=%v", title, hits.Load(), blocked.Load(), err)
	}
}

func TestRenderedProxyForwardsApprovedHTTPS(t *testing.T) {
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer site.Close()
	proxy, closeProxy, err := startRenderedProxy(t.Context(), func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "example.com:443" {
			return nil, errNonPublicAddress
		}
		return (&net.Dialer{}).DialContext(ctx, network, site.Listener.Addr().String())
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeProxy()
	u, err := url.Parse(proxy)
	if err != nil {
		t.Fatal(err)
	}
	client := site.Client()
	client.Timeout = 5 * time.Second
	client.Transport.(*http.Transport).Proxy = http.ProxyURL(u)
	defer client.CloseIdleConnections()
	response, err := client.Get("https://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Errorf("status = %d", response.StatusCode)
	}
}
