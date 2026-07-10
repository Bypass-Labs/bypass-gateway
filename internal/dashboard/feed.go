package dashboard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/controlplane"
)

// Feed broadcasts audit records to connected SSE clients.
type Feed struct {
	mu      sync.RWMutex
	clients map[chan []byte]string
}

// NewFeed returns a ready-to-use Feed.
func NewFeed() *Feed {
	return &Feed{clients: make(map[chan []byte]string)}
}

// Notify marshals r to JSON and sends it to all connected clients (non-blocking).
func (f *Feed) Notify(r audit.Record) {
	data, err := json.Marshal(r)
	if err != nil {
		return
	}

	f.mu.RLock()
	defer f.mu.RUnlock()

	for ch, tenant := range f.clients {
		if !strings.EqualFold(tenant, r.Tenant) {
			continue
		}
		select {
		case ch <- data:
		default:
			// Drop if client is slow — don't block the caller.
		}
	}
}

// ServeHTTP implements the SSE endpoint.
func (f *Feed) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tenant := r.URL.Query().Get("tenant")
	if tenant == "" {
		http.Error(w, "tenant required", http.StatusBadRequest)
		return
	}
	if !controlplane.AuthorizeTenant(r.Context(), tenant) {
		http.Error(w, "tenant forbidden", http.StatusForbidden)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ch := make(chan []byte, 64)
	f.mu.Lock()
	f.clients[ch] = tenant
	f.mu.Unlock()

	defer func() {
		f.mu.Lock()
		delete(f.clients, ch)
		f.mu.Unlock()
		close(ch)
	}()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case data := <-ch:
			fmt.Fprintf(w, "data: %s\n\n", data)
			flusher.Flush()
		}
	}
}
