package httpadapter

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"

	hubapp "github.com/rcooler/aegrail/hub/internal/hub"
)

func gateIPPolicyFeedHandler(hub *hubapp.Hub, options HubOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org := strings.TrimSpace(r.URL.Query().Get("org"))
		feed, err := hub.GetGateIPPolicyFeed(r.Context(), org, options.Now())
		if err != nil {
			writeHubError(w, err)
			return
		}
		payload, err := json.Marshal(feed)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to encode IP policy feed")
			return
		}
		secret := strings.TrimSpace(options.GateFeedHMACSecret)
		if secret == "" {
			secret = strings.TrimSpace(os.Getenv("AEGRAIL_GATE_FEED_HMAC_SECRET"))
		}
		if secret != "" {
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write(payload)
			w.Header().Set("X-Aegrail-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}
}
