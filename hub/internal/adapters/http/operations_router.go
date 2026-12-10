package httpadapter

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rcooler/aegrail/hub/internal/domain"
	hubapp "github.com/rcooler/aegrail/hub/internal/hub"
)

func bulkUpdateFindingStatusHandler(hub *hubapp.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Org         string   `json:"org"`
			Project     string   `json:"project"`
			Environment string   `json:"environment"`
			FindingIDs  []string `json:"finding_ids"`
			Status      string   `json:"status"`
			Reason      string   `json:"reason"`
			Note        string   `json:"note"`
			Actor       string   `json:"actor"`
		}
		if err := decodeJSONBody(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		org := strings.TrimSpace(req.Org)
		if org == "" {
			org = strings.TrimSpace(r.URL.Query().Get("org"))
		}
		project := strings.TrimSpace(req.Project)
		if project == "" {
			project = strings.TrimSpace(r.URL.Query().Get("project"))
		}
		env := strings.TrimSpace(req.Environment)
		if env == "" {
			env = strings.TrimSpace(r.URL.Query().Get("env"))
		}
		actor := strings.TrimSpace(req.Actor)
		if user, ok := currentHubUser(r); ok && strings.TrimSpace(user.Email) != "" {
			actor = user.Email
		}
		ids := make([]domain.ID, 0, len(req.FindingIDs))
		for _, raw := range req.FindingIDs {
			ids = append(ids, domain.ID(raw))
		}
		res, err := hub.BulkUpdateHubFindingStatus(r.Context(), hubapp.BulkUpdateHubFindingStatusInput{
			OrganizationSlug: org,
			ProjectSlug:      project,
			EnvironmentSlug:  env,
			FindingIDs:       ids,
			Status:           req.Status,
			Reason:           req.Reason,
			Note:             req.Note,
			Actor:            actor,
		})
		if err != nil {
			writeHubError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func listRuleOverridesHandler(hub *hubapp.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		items, err := hub.ListRuleOverrides(r.Context())
		if err != nil {
			writeHubError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"count": len(items), "overrides": items})
	}
}

func createRuleOverrideHandler(hub *hubapp.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Org              string     `json:"org"`
			Project          string     `json:"project"`
			Environment      string     `json:"environment"`
			App              string     `json:"app"`
			RuleID           string     `json:"rule_id"`
			Action           string     `json:"action"`
			OverrideSeverity string     `json:"override_severity"`
			Reason           string     `json:"reason"`
			ExpiresAt        *time.Time `json:"expires_at,omitempty"`
		}
		if err := decodeJSONBody(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		actor := "local-owner"
		if user, ok := currentHubUser(r); ok && strings.TrimSpace(user.Email) != "" {
			actor = user.Email
		}
		created, err := hub.CreateRuleOverride(r.Context(), domain.HubRuleOverride{
			OrganizationSlug: req.Org,
			ProjectSlug:      req.Project,
			EnvironmentSlug:  req.Environment,
			AppSlug:          req.App,
			RuleID:           req.RuleID,
			Action:           req.Action,
			OverrideSeverity: domain.Severity(req.OverrideSeverity),
			Reason:           req.Reason,
			CreatedBy:        actor,
			ExpiresAt:        req.ExpiresAt,
		})
		if err != nil {
			writeHubError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, created)
	}
}

func deleteRuleOverrideHandler(hub *hubapp.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		deleted, err := hub.DeleteRuleOverride(r.Context(), domain.ID(chi.URLParam(r, "id")))
		if err != nil {
			writeHubError(w, err)
			return
		}
		if !deleted {
			writeError(w, http.StatusNotFound, "rule override not found")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
	}
}

func listMaintenanceWindowsHandler(hub *hubapp.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		items, err := hub.ListMaintenanceWindows(r.Context())
		if err != nil {
			writeHubError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"count": len(items), "windows": items})
	}
}

func createMaintenanceWindowHandler(hub *hubapp.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Org         string    `json:"org"`
			Project     string    `json:"project"`
			Environment string    `json:"environment"`
			App         string    `json:"app"`
			Label       string    `json:"label"`
			StartsAt    time.Time `json:"starts_at"`
			EndsAt      time.Time `json:"ends_at"`
		}
		if err := decodeJSONBody(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		actor := "local-owner"
		if user, ok := currentHubUser(r); ok && strings.TrimSpace(user.Email) != "" {
			actor = user.Email
		}
		created, err := hub.CreateMaintenanceWindow(r.Context(), domain.HubMaintenanceWindow{
			OrganizationSlug: req.Org,
			ProjectSlug:      req.Project,
			EnvironmentSlug:  req.Environment,
			AppSlug:          req.App,
			Label:            req.Label,
			StartsAt:         req.StartsAt,
			EndsAt:           req.EndsAt,
			CreatedBy:        actor,
		})
		if err != nil {
			writeHubError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, created)
	}
}

func deleteMaintenanceWindowHandler(hub *hubapp.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		deleted, err := hub.DeleteMaintenanceWindow(r.Context(), domain.ID(chi.URLParam(r, "id")))
		if err != nil {
			writeHubError(w, err)
			return
		}
		if !deleted {
			writeError(w, http.StatusNotFound, "maintenance window not found")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
	}
}

func listNotificationRoutesHandler(hub *hubapp.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		items, err := hub.ListNotificationRoutes(r.Context())
		if err != nil {
			writeHubError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"count": len(items), "routes": items})
	}
}

func createNotificationRouteHandler(hub *hubapp.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name          string   `json:"name"`
			Org           string   `json:"org"`
			Project       string   `json:"project"`
			Environment   string   `json:"environment"`
			App           string   `json:"app"`
			MinSeverity   string   `json:"min_severity"`
			RulePrefixes  []string `json:"rule_prefixes"`
			ChannelType   string   `json:"channel_type"`
			ChannelTarget string   `json:"channel_target"`
			Enabled       *bool    `json:"enabled"`
		}
		if err := decodeJSONBody(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		actor := "local-owner"
		if user, ok := currentHubUser(r); ok && strings.TrimSpace(user.Email) != "" {
			actor = user.Email
		}
		created, err := hub.CreateNotificationRoute(r.Context(), domain.HubNotificationRoute{
			Name:             req.Name,
			OrganizationSlug: req.Org,
			ProjectSlug:      req.Project,
			EnvironmentSlug:  req.Environment,
			AppSlug:          req.App,
			MinSeverity:      domain.Severity(req.MinSeverity),
			RulePrefixes:     req.RulePrefixes,
			ChannelType:      req.ChannelType,
			ChannelTarget:    req.ChannelTarget,
			Enabled:          enabled,
			CreatedBy:        actor,
		})
		if err != nil {
			writeHubError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, created)
	}
}

func deleteNotificationRouteHandler(hub *hubapp.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		deleted, err := hub.DeleteNotificationRoute(r.Context(), domain.ID(chi.URLParam(r, "id")))
		if err != nil {
			writeHubError(w, err)
			return
		}
		if !deleted {
			writeError(w, http.StatusNotFound, "notification route not found")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
	}
}

func listDeadLetterNotificationsHandler(hub *hubapp.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		limit := 50
		if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
				limit = parsed
			}
		}
		items, err := hub.ListDeadLetterNotifications(r.Context(), limit)
		if err != nil {
			writeHubError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"count": len(items), "items": items})
	}
}

func retryDeadLetterNotificationHandler(hub *hubapp.Hub, options HubOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		retried, err := hub.RetryDeadLetterNotification(r.Context(), domain.ID(chi.URLParam(r, "id")), options.Now())
		if err != nil {
			writeHubError(w, err)
			return
		}
		if !retried {
			writeError(w, http.StatusNotFound, "dead-letter notification not found")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"retried": true})
	}
}
