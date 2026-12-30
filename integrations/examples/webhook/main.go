/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Receiver of the webhooks of pawaanpu-events. Use it behind a TLS proxy.
package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/events"
)

const tolerance = 5 * time.Minute

// received contains the ids of the last messages: the delivery is
// at-least-once and a message could be sent again by an attacker.
type received struct {
	mu  sync.Mutex
	ids map[string]time.Time
}

func (r *received) first(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, t := range r.ids {
		if time.Since(t) > 2*tolerance {
			delete(r.ids, k)
		}
	}
	if _, ok := r.ids[id]; ok {
		return false
	}
	r.ids[id] = time.Now()
	return true
}

func main() {
	secret := []byte(strings.TrimSpace(os.Getenv("WEBHOOK_SECRET")))
	seen := &received{ids: map[string]time.Time{}}
	http.HandleFunc("POST /", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err == nil {
			err = events.Verify(secret, r.Header, body, tolerance)
		}
		if err != nil {
			http.Error(w, "refused", http.StatusUnauthorized)
			return
		}
		var m events.Message
		if json.Unmarshal(body, &m) == nil && seen.first(m.ID) {
			log.Printf("%s %s %s", m.Source, m.Type, m.Subject)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	log.Fatal(http.ListenAndServe("127.0.0.1:8080", nil))
}
