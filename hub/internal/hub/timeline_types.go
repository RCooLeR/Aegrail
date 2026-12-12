package hub

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/rcooler/aegrail/hub/internal/domain"
	"github.com/rcooler/aegrail/hub/internal/ports"
)

func (h *Hub) listTimelineEventsByTypes(ctx context.Context, input ListTimelineEventsInput, eventTypes []string, limit int) ([]domain.TimelineEvent, error) {
	normalizedTypes := make([]string, 0, len(eventTypes))
	seen := map[string]struct{}{}
	for _, eventType := range eventTypes {
		eventType = strings.TrimSpace(eventType)
		if eventType == "" {
			continue
		}
		if _, ok := seen[eventType]; ok {
			continue
		}
		seen[eventType] = struct{}{}
		normalizedTypes = append(normalizedTypes, eventType)
	}
	if len(normalizedTypes) == 0 {
		return []domain.TimelineEvent{}, nil
	}
	input.Limit = limit
	typeRepository, ok := h.ingest.(ports.IngestTimelineEventTypeRepository)
	if !ok {
		all, err := h.ListTimelineEvents(ctx, input)
		if err != nil {
			return nil, err
		}
		filtered := make([]domain.TimelineEvent, 0, len(all))
		for _, ev := range all {
			if _, wanted := seen[strings.TrimSpace(ev.EventType)]; wanted {
				filtered = append(filtered, ev)
			}
		}
		return filtered, nil
	}
	if h.ingest == nil {
		return nil, errors.New("ingest repository is not configured")
	}
	if err := h.requireInventory(); err != nil {
		return nil, err
	}
	environment, err := h.resolveEnvironmentPath(ctx, input.OrganizationSlug, input.ProjectSlug, input.EnvironmentSlug)
	if err != nil {
		return nil, err
	}
	var appID domain.ID
	if strings.TrimSpace(input.AppSlug) != "" {
		app, err := h.resolveAppPath(ctx, input.OrganizationSlug, input.ProjectSlug, input.EnvironmentSlug, input.AppSlug)
		if err != nil {
			return nil, err
		}
		appID = app.ID
	}
	return typeRepository.ListTimelineEventsByTypes(ctx, environment.ID, appID, input.Since, normalizedTypes, limit)
}

func (h *Hub) listTimelineEventsByTypesInWindow(ctx context.Context, input ListTimelineEventsInput, until time.Time, eventTypes []string, limit int) ([]domain.TimelineEvent, error) {
	if until.IsZero() {
		return h.listTimelineEventsByTypes(ctx, input, eventTypes, limit)
	}
	normalizedTypes := make([]string, 0, len(eventTypes))
	seen := map[string]struct{}{}
	for _, eventType := range eventTypes {
		eventType = strings.TrimSpace(eventType)
		if eventType == "" {
			continue
		}
		if _, ok := seen[eventType]; ok {
			continue
		}
		seen[eventType] = struct{}{}
		normalizedTypes = append(normalizedTypes, eventType)
	}
	if len(normalizedTypes) == 0 {
		return []domain.TimelineEvent{}, nil
	}
	if windowRepo, ok := h.ingest.(ports.IngestTimelineEventWindowRepository); ok {
		if h.ingest == nil {
			return nil, errors.New("ingest repository is not configured")
		}
		if err := h.requireInventory(); err != nil {
			return nil, err
		}
		environment, err := h.resolveEnvironmentPath(ctx, input.OrganizationSlug, input.ProjectSlug, input.EnvironmentSlug)
		if err != nil {
			return nil, err
		}
		var appID domain.ID
		if strings.TrimSpace(input.AppSlug) != "" {
			app, err := h.resolveAppPath(ctx, input.OrganizationSlug, input.ProjectSlug, input.EnvironmentSlug, input.AppSlug)
			if err != nil {
				return nil, err
			}
			appID = app.ID
		}
		return windowRepo.ListTimelineEventsByTypesInWindow(ctx, environment.ID, appID, input.Since, until, normalizedTypes, limit)
	}
	events, err := h.listTimelineEventsByTypes(ctx, input, normalizedTypes, limit)
	if err != nil {
		return nil, err
	}
	filtered := make([]domain.TimelineEvent, 0, len(events))
	for _, ev := range events {
		if !ev.EventTime.UTC().After(until.UTC()) {
			filtered = append(filtered, ev)
		}
	}
	return filtered, nil
}
