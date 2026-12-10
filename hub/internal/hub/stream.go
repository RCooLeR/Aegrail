package hub

import (
	"sync"
	"time"
)

// StreamEvent is a lightweight invalidation event broadcast over /api/v1/stream
// so connected dashboards refresh changed scopes without polling every app.
type StreamEvent struct {
	Type        string    `json:"type"`
	Time        time.Time `json:"time"`
	Org         string    `json:"org,omitempty"`
	Project     string    `json:"project,omitempty"`
	Environment string    `json:"environment,omitempty"`
	App         string    `json:"app,omitempty"`
	FindingID   string    `json:"finding_id,omitempty"`
}

type streamBroker struct {
	mu          sync.RWMutex
	subscribers map[chan StreamEvent]struct{}
}

func newStreamBroker() *streamBroker {
	return &streamBroker{subscribers: map[chan StreamEvent]struct{}{}}
}

func (b *streamBroker) subscribe() (<-chan StreamEvent, func()) {
	ch := make(chan StreamEvent, 32)
	b.mu.Lock()
	b.subscribers[ch] = struct{}{}
	b.mu.Unlock()
	unsubscribe := func() {
		b.mu.Lock()
		if _, ok := b.subscribers[ch]; ok {
			delete(b.subscribers, ch)
			close(ch)
		}
		b.mu.Unlock()
	}
	return ch, unsubscribe
}

func (b *streamBroker) publish(event StreamEvent) {
	if b == nil {
		return
	}
	if event.Time.IsZero() {
		event.Time = time.Now().UTC()
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for ch := range b.subscribers {
		select {
		case ch <- event:
		default:
			// Slow clients miss an invalidation tick rather than stalling Hub writes.
		}
	}
}

// SubscribeStream subscribes to live Hub invalidation events for SSE delivery.
func (h *Hub) SubscribeStream() (<-chan StreamEvent, func()) {
	if h == nil || h.stream == nil {
		ch := make(chan StreamEvent)
		close(ch)
		return ch, func() {}
	}
	return h.stream.subscribe()
}

func (h *Hub) publishStreamEvent(event StreamEvent) {
	if h == nil || h.stream == nil {
		return
	}
	h.stream.publish(event)
}
