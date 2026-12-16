package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestParseNPMAccessLogProxyAndStandard(t *testing.T) {
	proxyLine := `[11/Dec/2026:10:55:12 +0200] - 200 200 - GET https app.example.test "/articles?token=secret&page=2" [Client 203.0.113.10] [Length 4321] [Gzip 3.12] [Sent-to app-upstream] "Mozilla/5.0" "https://referrer.example.test/?session=xyz"`
	event, ok := parseStructuredLogEvent("/mnt/npm-logs/proxy-host-12_access.log", proxyLine)
	if !ok {
		t.Fatal("expected structured NPM proxy access event")
	}
	if event.Type != "log.access" || event.Payload["request_host"] != "app.example.test" || event.Payload["remote_addr"] != "203.0.113.10" || event.Payload["status_code"] != 200 || event.Payload["method"] != "GET" || event.Payload["scheme"] != "https" || event.Payload["path"] != "/articles" || event.Payload["user_agent"] != "Mozilla/5.0" {
		t.Fatalf("unexpected NPM proxy event: %+v", event)
	}
	query, _ := event.Payload["query_redacted"].(string)
	if strings.Contains(query, "secret") || !strings.Contains(query, "%5BREDACTED%5D") {
		t.Fatalf("query was not redacted: %q", query)
	}

	stdLine := `[11/Dec/2026:10:56:00 +0200] 403 - POST https app.example.test "/admin/login" [Client 198.51.100.7] [Length 153] [Gzip -] "curl/8.0" "-"`
	stdEvent, ok := parseStructuredLogEvent("/mnt/npm-logs/proxy-host-12_access.log", stdLine)
	if !ok {
		t.Fatal("expected structured NPM standard access event")
	}
	if stdEvent.Payload["status_code"] != 403 || stdEvent.Payload["remote_addr"] != "198.51.100.7" || stdEvent.Payload["method"] != "POST" {
		t.Fatalf("unexpected NPM standard event: %+v", stdEvent)
	}
}

func TestParseNginxCombinedAccessLog(t *testing.T) {
	event, ok := parseStructuredLogEvent("/var/log/nginx/access.log", `203.0.113.10 - admin [12/May/2026:09:10:11 +0000] "GET /wp-login.php?token=super-secret&ok=1 HTTP/1.1" 500 42 "https://example.test/start?session=abc" "curl/8.0"`)
	if !ok {
		t.Fatal("expected structured access event")
	}
	if event.Type != "log.access" || event.Parser != "nginx_access" || event.Severity != "medium" {
		t.Fatalf("event = %+v", event)
	}
	if !event.EventTime.Equal(time.Date(2026, 5, 12, 9, 10, 11, 0, time.UTC)) {
		t.Fatalf("event time = %s", event.EventTime)
	}
	if event.Payload["method"] != "GET" || event.Payload["path"] != "/wp-login.php" || event.Payload["status_code"] != 500 {
		t.Fatalf("payload = %#v", event.Payload)
	}
	if !strings.Contains(event.Message, "from 203.0.113.10") {
		t.Fatalf("message = %q, want remote address", event.Message)
	}
	query, _ := event.Payload["query_redacted"].(string)
	if strings.Contains(query, "super-secret") || !strings.Contains(query, "%5BREDACTED%5D") {
		t.Fatalf("query was not redacted: %q", query)
	}
	referer, _ := event.Payload["referer_redacted"].(string)
	if strings.Contains(referer, "abc") || !strings.Contains(referer, "[REDACTED]") {
		t.Fatalf("referer was not redacted: %q", referer)
	}
}

func TestParseApacheCombinedAccessLog(t *testing.T) {
	event, ok := parseStructuredLogEvent("/var/log/apache2/access.log", `198.51.100.9 - - [12/May/2026:09:11:12 +0000] "POST /admin123/index.php HTTP/2.0" 403 512 "-" "Mozilla/5.0"`)
	if !ok {
		t.Fatal("expected structured access event")
	}
	if event.Type != "log.access" || event.Parser != "apache_access" || event.Severity != "low" {
		t.Fatalf("event = %+v", event)
	}
	if event.Payload["method"] != "POST" || event.Payload["path"] != "/admin123/index.php" || event.Payload["protocol"] != "HTTP/2.0" {
		t.Fatalf("payload = %#v", event.Payload)
	}
}

func TestParsePHPErrorLog(t *testing.T) {
	event, ok := parseStructuredLogEvent("/var/log/php-fpm/error.log", `[12-May-2026 09:12:13 UTC] PHP Fatal error:  Uncaught Error: Call to undefined function eval_shell() in /var/www/html/wp-content/uploads/avatar.php:14`)
	if !ok {
		t.Fatal("expected structured PHP error event")
	}
	if event.Type != "log.php_error" || event.Parser != "php_error" || event.Severity != "high" {
		t.Fatalf("event = %+v", event)
	}
	if event.Payload["level"] != "fatal_error" || event.Payload["file"] != "/var/www/html/wp-content/uploads/avatar.php" || event.Payload["line_number"] != 14 {
		t.Fatalf("payload = %#v", event.Payload)
	}
	if !event.EventTime.Equal(time.Date(2026, 5, 12, 9, 12, 13, 0, time.UTC)) {
		t.Fatalf("event time = %s", event.EventTime)
	}
}

func TestParseApachePHPFPMErrorLog(t *testing.T) {
	event, ok := parseStructuredLogEvent("/var/log/apache2/error.log", `[Tue May 12 09:13:14.123456 2026] [proxy_fcgi:error] [pid 1234] [client 203.0.113.20:52310] AH01071: Got error 'PHP message: PHP Warning: Undefined array key "token" in /var/www/html/index.php on line 22'`)
	if !ok {
		t.Fatal("expected structured Apache PHP error event")
	}
	if event.Type != "log.php_error" || event.Severity != "low" {
		t.Fatalf("event = %+v", event)
	}
	if event.Payload["apache_module"] != "proxy_fcgi" || event.Payload["apache_level"] != "error" || event.Payload["remote_addr"] != "203.0.113.20" {
		t.Fatalf("payload = %#v", event.Payload)
	}
	if event.Payload["file"] != "/var/www/html/index.php" || event.Payload["line_number"] != 22 {
		t.Fatalf("payload = %#v", event.Payload)
	}
}

func TestParsePHPErrorLogWithoutLeadingBracketsDoesNotPanic(t *testing.T) {
	event, ok := parseStructuredLogEvent("/var/log/nginx/site.error.log", `PHP Warning: Undefined array key "token" in /var/www/html/index.php on line 22`)
	if !ok {
		t.Fatal("expected PHP error event without leading Apache/PHP brackets")
	}
	if event.Type != "log.php_error" || event.Payload["file"] != "/var/www/html/index.php" || event.Payload["line_number"] != 22 {
		t.Fatalf("event = %#v, want parsed PHP error without panic", event)
	}
}

func TestParseTorExitListSupportsBulkAndExitAddressFormats(t *testing.T) {
	ips, err := parseTorExitList(strings.NewReader(`
# Tor bulk list
203.0.113.10
ExitAddress 2001:db8::1 2026-05-12 09:00:00
not-an-ip
`))
	if err != nil {
		t.Fatalf("parseTorExitList returned error: %v", err)
	}
	if _, ok := ips["203.0.113.10"]; !ok {
		t.Fatalf("ips = %#v, want IPv4 address", ips)
	}
	if _, ok := ips["2001:db8::1"]; !ok {
		t.Fatalf("ips = %#v, want IPv6 address from ExitAddress line", ips)
	}
	if _, ok := ips["not-an-ip"]; ok {
		t.Fatalf("ips = %#v, did not expect invalid address", ips)
	}
}

func TestEnrichAccessLogEventWithTorExitRaisesAdminSeverity(t *testing.T) {
	line := logLine{
		Text: `203.0.113.10 - - [12/May/2026:09:10:11 +0000] "GET /wp-admin/ HTTP/1.1" 200 42 "-" "Mozilla/5.0"`,
	}
	event := logLineEvent("/var/log/nginx/access.log", line)
	matcher := &torExitSet{
		ips:       map[string]struct{}{"203.0.113.10": {}},
		source:    "test://tor-exits",
		checkedAt: time.Date(2026, 5, 12, 9, 0, 0, 0, time.UTC),
	}

	enrichAccessLogEventWithTor(&event, matcher)

	if event.Severity != "medium" {
		t.Fatalf("severity = %q, want medium for Tor admin request", event.Severity)
	}
	if event.Payload["remote_is_tor"] != true || event.Payload["remote_network"] != "tor_exit" {
		t.Fatalf("payload = %#v, want Tor metadata", event.Payload)
	}
	tags, ok := event.Payload["remote_tags"].([]string)
	if !ok || len(tags) != 1 || tags[0] != "tor_exit" {
		t.Fatalf("remote_tags = %#v, want tor_exit tag", event.Payload["remote_tags"])
	}
	if event.Payload["tor_exit_list_source"] != "test://tor-exits" || event.Payload["tor_exit_list_size"] != 1 {
		t.Fatalf("payload = %#v, want Tor source metadata", event.Payload)
	}
	if !strings.Contains(strings.ToLower(event.Message), "tor exit") {
		t.Fatalf("message = %q, want Tor context", event.Message)
	}
}

func TestMauticAccessLogFilterDropsRoutineTrackingNoise(t *testing.T) {
	event := logLineEvent("/var/log/nginx/access.log", logLine{
		Text: `203.0.113.10 - - [12/May/2026:09:10:11 +0000] "GET /index.php/r/abc123 HTTP/1.1" 302 42 "-" "Mozilla/5.0"`,
	})
	event.Labels = mergeStringMaps(event.Labels, map[string]string{"site_kind": "mautic"})
	if !shouldDropNoisyLogEvent(event) {
		t.Fatalf("event = %#v, want routine Mautic redirect dropped", event)
	}

	serverError := logLineEvent("/var/log/nginx/access.log", logLine{
		Text: `203.0.113.10 - - [12/May/2026:09:10:11 +0000] "GET /r/abc123 HTTP/1.1" 500 42 "-" "Mozilla/5.0"`,
	})
	serverError.Labels = mergeStringMaps(serverError.Labels, map[string]string{"site_kind": "mautic"})
	if shouldDropNoisyLogEvent(serverError) {
		t.Fatalf("event = %#v, want Mautic tracking server error kept", serverError)
	}

	admin := logLineEvent("/var/log/nginx/access.log", logLine{
		Text: `203.0.113.10 - - [12/May/2026:09:10:12 +0000] "GET /s/login HTTP/1.1" 200 42 "-" "Mozilla/5.0"`,
	})
	admin.Labels = mergeStringMaps(admin.Labels, map[string]string{"site_kind": "mautic"})
	if shouldDropNoisyLogEvent(admin) {
		t.Fatalf("event = %#v, want Mautic admin/login path kept", admin)
	}
}

func TestMauticAccessLogFilterDropsStaticClientNoiseButKeepsServerErrors(t *testing.T) {
	static404 := logLineEvent("/var/log/nginx/access.log", logLine{
		Text: `203.0.113.10 - - [12/May/2026:09:10:11 +0000] "GET /media/css/app.css HTTP/1.1" 404 42 "-" "Mozilla/5.0"`,
	})
	static404.Labels = mergeStringMaps(static404.Labels, map[string]string{"site_kind": "mautic"})
	if !shouldDropNoisyLogEvent(static404) {
		t.Fatalf("event = %#v, want static Mautic 404 dropped", static404)
	}

	static500 := logLineEvent("/var/log/nginx/access.log", logLine{
		Text: `203.0.113.10 - - [12/May/2026:09:10:12 +0000] "GET /media/css/app.css HTTP/1.1" 500 42 "-" "Mozilla/5.0"`,
	})
	static500.Labels = mergeStringMaps(static500.Labels, map[string]string{"site_kind": "mautic"})
	if shouldDropNoisyLogEvent(static500) {
		t.Fatalf("event = %#v, want static Mautic server error kept", static500)
	}
}

func TestAccessLogFilterDropsRoutineStaticAssetsForAnySite(t *testing.T) {
	cases := []struct {
		name   string
		target string
		status int
		drop   bool
	}{
		{name: "prestashop module js cache hit", target: "/modules/sendinblue/views/js/back-in-stock.js", status: 304, drop: true},
		{name: "prestashop module css success", target: "/modules/hicarouselspack/views/css/custom.css", status: 200, drop: true},
		{name: "wordpress static asset not found", target: "/wp-content/plugins/shop/assets/missing.css", status: 404, drop: true},
		{name: "static server error kept", target: "/modules/sendinblue/views/js/back-in-stock.js", status: 500, drop: false},
		{name: "module php probe kept", target: "/modules/payment/callback.php", status: 404, drop: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := logLineEvent("/var/log/nginx/access.log", logLine{
				Text: fmt.Sprintf(`203.0.113.10 - - [12/May/2026:09:10:11 +0000] "GET %s HTTP/1.1" %d 42 "-" "Mozilla/5.0"`, tc.target, tc.status),
			})
			event.Labels = mergeStringMaps(event.Labels, map[string]string{"site_kind": "prestashop"})
			if got := shouldDropNoisyLogEvent(event); got != tc.drop {
				t.Fatalf("shouldDropNoisyLogEvent() = %t, want %t for %#v", got, tc.drop, event)
			}
		})
	}
}

func TestAccessLogFilterDropsRoutineSuccessfulPublicRequests(t *testing.T) {
	cases := []struct {
		name   string
		method string
		target string
		status int
		extra  map[string]any
		drop   bool
	}{
		{name: "prestashop public category", method: "GET", target: "/2-accueil", status: 200, drop: true},
		{name: "prestashop public redirect", method: "GET", target: "/fr", status: 302, drop: true},
		{name: "public head request", method: "HEAD", target: "/catalog", status: 200, drop: true},
		{name: "public options request", method: "OPTIONS", target: "/api/products", status: 204, drop: true},
		{name: "public post kept", method: "POST", target: "/checkout", status: 200, drop: false},
		{name: "public api post dropped", method: "POST", target: "/api/catalog", status: 200, drop: true},
		{name: "localized rest api login dropped", method: "POST", target: "/fr/api/restapi/user/login", status: 200, drop: true},
		{name: "localized rest api client error dropped", method: "POST", target: "/us/api/restapi/user/login", status: 403, drop: true},
		{name: "localized rest api server error kept", method: "POST", target: "/fr/api/restapi/user/login", status: 500, drop: false},
		{name: "public not found kept", method: "GET", target: "/maybe-probe", status: 404, drop: false},
		{name: "admin success kept", method: "GET", target: "/admin430oqyeka/index.php", status: 200, drop: false},
		{name: "php script success kept", method: "GET", target: "/modules/payment/callback.php", status: 200, drop: false},
		{name: "tor public success kept", method: "GET", target: "/", status: 200, extra: map[string]any{"remote_is_tor": true}, drop: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := logLineEvent("/var/log/nginx/access.log", logLine{
				Text: fmt.Sprintf(`203.0.113.10 - - [12/May/2026:09:10:11 +0000] "%s %s HTTP/1.1" %d 42 "-" "Mozilla/5.0"`, tc.method, tc.target, tc.status),
			})
			event.Labels = mergeStringMaps(event.Labels, map[string]string{"site_kind": "prestashop"})
			for key, value := range tc.extra {
				event.Payload[key] = value
			}
			if got := shouldDropNoisyLogEvent(event); got != tc.drop {
				t.Fatalf("shouldDropNoisyLogEvent() = %t, want %t for %#v", got, tc.drop, event)
			}
		})
	}
}

func TestRoutineAccessLogIsDemotedToTrafficTelemetry(t *testing.T) {
	event := logLineEvent("/var/log/nginx/access.log", logLine{
		Text: `203.0.113.10 - - [12/May/2026:09:10:11 +0000] "GET /products HTTP/1.1" 200 842 "-" "Mozilla/5.0"`,
	})
	demoteRoutineAccessLogEvent(&event)

	if event.Type != "traffic.request" || event.Severity != "info" {
		t.Fatalf("event = %#v, want info traffic.request", event)
	}
	if event.Payload["remote_addr"] != "203.0.113.10" || event.Payload["path"] != "/products" {
		t.Fatalf("payload = %#v, want request telemetry preserved", event.Payload)
	}
	if event.Message != "" {
		t.Fatalf("message = %q, want routine traffic message omitted", event.Message)
	}
}

func TestHighSignalAccessLogRemainsSecurityEvent(t *testing.T) {
	event := logLineEvent("/var/log/nginx/access.log", logLine{
		Text: `203.0.113.10 - - [12/May/2026:09:10:11 +0000] "POST /wp-login.php HTTP/1.1" 403 842 "-" "sqlmap/1.8"`,
	})
	demoteRoutineAccessLogEvent(&event)

	if event.Type != "log.access" {
		t.Fatalf("event type = %q, want log.access", event.Type)
	}
}

func TestAccessLogFiltersKeepPasswordResetPaths(t *testing.T) {
	cases := []struct {
		name     string
		siteKind string
		target   string
	}{
		{
			name:     "mautic",
			siteKind: "mautic",
			target:   "/passwordreset",
		},
		{
			name:     "yii2",
			siteKind: "yii2-rbac",
			target:   "/site/request-password-reset",
		},
		{
			name:     "laravel",
			siteKind: "laravel",
			target:   "/forgot-password",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := logLineEvent("/var/log/nginx/access.log", logLine{
				Text: `203.0.113.10 - - [12/May/2026:09:10:11 +0000] "POST ` + tc.target + ` HTTP/1.1" 200 42 "-" "Mozilla/5.0"`,
			})
			event.Labels = mergeStringMaps(event.Labels, map[string]string{"site_kind": tc.siteKind})
			if shouldDropNoisyLogEvent(event) {
				t.Fatalf("event = %#v, want password reset path kept", event)
			}
		})
	}
}

func TestAccessLogFilterDropsWordPressCustomerPasswordRoutes(t *testing.T) {
	cases := []struct {
		name   string
		method string
		target string
		status int
		extra  map[string]any
		drop   bool
	}{
		{name: "customer reset page", method: "GET", target: "/reset-password/", status: 200, drop: true},
		{name: "customer reset submit", method: "POST", target: "/reset-password/", status: 302, drop: true},
		{name: "customer lost password", method: "GET", target: "/my-account/lost-password/", status: 200, drop: true},
		{name: "wordpress core lostpassword kept", method: "POST", target: "/wp-login.php?action=lostpassword", status: 302, drop: false},
		{name: "tor reset page kept", method: "GET", target: "/reset-password/", status: 200, extra: map[string]any{"remote_is_tor": true}, drop: false},
		{name: "reset error kept", method: "GET", target: "/reset-password/", status: 500, drop: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := logLineEvent("/var/log/nginx/access.log", logLine{
				Text: fmt.Sprintf(`203.0.113.10 - - [12/May/2026:09:10:11 +0000] "%s %s HTTP/1.1" %d 42 "-" "Mozilla/5.0"`, tc.method, tc.target, tc.status),
			})
			event.Labels = mergeStringMaps(event.Labels, map[string]string{"site_kind": "wordpress"})
			for key, value := range tc.extra {
				event.Payload[key] = value
			}
			if got := shouldDropNoisyLogEvent(event); got != tc.drop {
				t.Fatalf("shouldDropNoisyLogEvent() = %t, want %t for %#v", got, tc.drop, event)
			}
		})
	}
}

func TestLogEventHidesResetPathsInEveryCopy(t *testing.T) {
	for _, path := range []string{"/password/reset/example-value", "/RESET-PASSWORD/example-value?lang=en", "/fr/passwordreset/example-value", "/user/reset/23/456/example-value", "/%70assword%2Freset%2Fexample-value", "/reset_password/example-value%ZZ", "/password/reset/sample%20example-value", "/passwordreset/confirm/example-value"} {
		line := `203.0.113.10 - - [12/May/2026:09:10:11 +0000] "GET ` + path + ` HTTP/1.1" 200 42 "https://example.test` + path + `" "Test"`
		event := logLineEvent("/var/log/nginx/access.log", logLine{Text: line})
		if event.Type != "log.access" || strings.Contains(fmt.Sprint(event), "example-value") {
			t.Errorf("reset URL survived in log event for %s", path)
		}
	}
	path, _, _ := splitRequestTarget("/shop/product/123?lang=en")
	if path != "/shop/product/123" {
		t.Fatal("ordinary path changed")
	}
}
