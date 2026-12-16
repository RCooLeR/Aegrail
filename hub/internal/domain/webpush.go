package domain

import (
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
)

const (
	MaxPushSubscriptionsPerUser = 10
	MaxPushEndpointBytes        = 2048
	MaxPushUserAgentBytes       = 1024
)

// Validate checks the browser subscription both at enrollment and before
// delivery, including rows persisted by earlier Hub versions.
func (s HubPushSubscription) Validate() error {
	if len(s.Endpoint) > MaxPushEndpointBytes || len(s.UserAgent) > MaxPushUserAgentBytes ||
		len(s.Auth) > 24 || len(s.P256DH) > 88 {
		return errors.New("push subscription exceeds size limits")
	}
	u, err := url.Parse(s.Endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" ||
		u.Host == "" || (u.Port() != "" && u.Port() != "443") || !pushProvider(u) {
		return errors.New("unsupported push service endpoint")
	}
	auth, err := decodePushKey(s.Auth)
	if err != nil || len(auth) != 16 {
		return errors.New("invalid push authentication key")
	}
	point, err := decodePushKey(s.P256DH)
	if err != nil {
		return errors.New("invalid push public key")
	}
	if _, err := ecdh.P256().NewPublicKey(point); err != nil {
		return errors.New("invalid push public key")
	}
	return nil
}

func decodePushKey(value string) ([]byte, error) {
	if strings.ContainsAny(value, "\r\n") {
		return nil, errors.New("invalid key encoding")
	}
	if strings.HasSuffix(value, "=") {
		return base64.URLEncoding.Strict().DecodeString(value)
	}
	return base64.RawURLEncoding.Strict().DecodeString(value)
}

func pushProvider(u *url.URL) bool {
	host := strings.ToLower(u.Hostname())
	if len(u.Path) < 2 || strings.Contains(u.Path, "..") || strings.ContainsAny(u.Path, "\\\r\n") {
		return false
	}
	switch host {
	case "fcm.googleapis.com":
		return strings.HasPrefix(u.Path, "/fcm/send/") || strings.HasPrefix(u.Path, "/wp/")
	case "updates.push.services.mozilla.com":
		return strings.HasPrefix(u.Path, "/wpush/")
	case "web.push.apple.com":
		return true
	default:
		return strings.HasSuffix(host, ".notify.windows.com") && strings.HasPrefix(u.Path, "/w/")
	}
}
