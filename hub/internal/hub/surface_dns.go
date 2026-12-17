package hub

import (
	"net/netip"
	"slices"
	"strings"
)

// Cloudflare's published proxy ranges (https://www.cloudflare.com/ips/).
// Keep this list local so rule evaluation never depends on a network lookup.
var cloudflareProxyRanges = []netip.Prefix{
	netip.MustParsePrefix("103.21.244.0/22"),
	netip.MustParsePrefix("103.22.200.0/22"),
	netip.MustParsePrefix("103.31.4.0/22"),
	netip.MustParsePrefix("104.16.0.0/13"),
	netip.MustParsePrefix("104.24.0.0/14"),
	netip.MustParsePrefix("108.162.192.0/18"),
	netip.MustParsePrefix("131.0.72.0/22"),
	netip.MustParsePrefix("141.101.64.0/18"),
	netip.MustParsePrefix("162.158.0.0/15"),
	netip.MustParsePrefix("172.64.0.0/13"),
	netip.MustParsePrefix("173.245.48.0/20"),
	netip.MustParsePrefix("188.114.96.0/20"),
	netip.MustParsePrefix("190.93.240.0/20"),
	netip.MustParsePrefix("197.234.240.0/22"),
	netip.MustParsePrefix("198.41.128.0/17"),
	netip.MustParsePrefix("2400:cb00::/32"),
	netip.MustParsePrefix("2606:4700::/32"),
	netip.MustParsePrefix("2803:f800::/32"),
	netip.MustParsePrefix("2405:b500::/32"),
	netip.MustParsePrefix("2405:8100::/32"),
	netip.MustParsePrefix("2a06:98c0::/29"),
	netip.MustParsePrefix("2c0f:f248::/32"),
}

// Proxied CNAMEs, including Tunnel routes, usually resolve to shared edge IPs.
// Require both snapshots to stay entirely on Cloudflare with the same families.
func isCloudflareDNSRotation(payload map[string]any, changed []string) bool {
	if len(changed) == 0 {
		return false
	}
	for _, record := range changed {
		if record != "A" && record != "AAAA" {
			return false
		}
	}

	previous := payloadMap(payload, "previous")
	current := payloadMap(payload, "current")
	for _, record := range []string{"A", "AAAA"} {
		key := strings.ToLower(record)
		if previous[key] == nil && current[key] == nil && !slices.Contains(changed, record) {
			continue
		}
		if !cloudflareAddressSet(previous[key], record) || !cloudflareAddressSet(current[key], record) {
			return false
		}
	}
	return true
}

func cloudflareAddressSet(value any, record string) bool {
	// Reject the entire set if any entry is missing, malformed or the wrong family.
	switch addresses := value.(type) {
	case []any:
		for _, value := range addresses {
			address, _ := value.(string)
			if !isCloudflareAddress(address, record) {
				return false
			}
		}
		return len(addresses) > 0
	case []string:
		for _, address := range addresses {
			if !isCloudflareAddress(address, record) {
				return false
			}
		}
		return len(addresses) > 0
	default:
		return false
	}
}

func isCloudflareAddress(address, record string) bool {
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Is4() != (record == "A") {
		return false
	}
	return slices.ContainsFunc(cloudflareProxyRanges, func(prefix netip.Prefix) bool {
		return prefix.Contains(ip)
	})
}
