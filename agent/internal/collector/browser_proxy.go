package collector

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"syscall"
	"time"
)

// Chrome must use one proxy for the entire browser, including child targets,
// redirects and workers. Validate the actual socket address after DNS.
var renderedDialer = net.Dialer{Timeout: 10 * time.Second, Control: checkRenderedAddress}

var reservedNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fec0::/10"),
}

var errNonPublicAddress = errors.New("rendered crawl requires a public address")

func checkRenderedAddress(_, address string, _ syscall.RawConn) error {
	peer, err := netip.ParseAddrPort(address)
	ip := peer.Addr().Unmap()
	if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return errNonPublicAddress
	}
	for _, network := range reservedNetworks {
		if network.Contains(ip) {
			return errNonPublicAddress
		}
	}
	return nil
}

type renderedDialFunc func(context.Context, string, string) (net.Conn, error)

func startRenderedProxy(ctx context.Context, dial renderedDialFunc) (string, func(), error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	proxyCtx, cancel := context.WithCancel(ctx)
	transport := &http.Transport{DialContext: dial, DisableCompression: true, IdleConnTimeout: 30 * time.Second}
	forward := &httputil.ReverseProxy{
		Transport:    transport,
		Rewrite:      func(req *httputil.ProxyRequest) { req.Out.Host = req.Out.URL.Host },
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusBadGateway) },
	}
	server := &http.Server{
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second,
		BaseContext: func(net.Listener) context.Context { return proxyCtx },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodConnect:
				serveRenderedTunnel(w, r, dial)
			case r.URL.Scheme == "http" && r.URL.Host != "" && r.URL.User == nil:
				forward.ServeHTTP(w, r)
			default:
				w.WriteHeader(http.StatusForbidden)
			}
		}),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(listener)
	}()
	return "http://" + listener.Addr().String(), func() {
		cancel()
		_ = server.Close()
		transport.CloseIdleConnections()
		<-done
	}, nil
}

func serveRenderedTunnel(w http.ResponseWriter, r *http.Request, dial renderedDialFunc) {
	upstream, err := dial(r.Context(), "tcp", r.Host)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	client, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	// Hijacked connections are not closed by http.Server.Close. Stop both
	// directions on cancellation or when either peer leaves.
	closePeers := func() { _ = client.Close(); _ = upstream.Close() }
	stop := context.AfterFunc(r.Context(), closePeers)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(upstream, buf.Reader)
		closePeers()
	}()
	_, _ = io.Copy(client, upstream)
	closePeers()
	<-done
}
