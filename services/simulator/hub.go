package main

import (
	"encoding/json"
	"sync"
)

// Hub distribui as linhas do log ao vivo para os clientes SSE de cada execução.
// Um cliente lento perde linhas (o log completo fica no banco), mas nunca trava a execução.
type Hub struct {
	mu   sync.Mutex
	subs map[string]map[chan []byte]struct{}
}

func NewHub() *Hub { return &Hub{subs: map[string]map[chan []byte]struct{}{}} }

func (h *Hub) Subscribe(run string) chan []byte {
	ch := make(chan []byte, 512)
	h.mu.Lock()
	if h.subs[run] == nil {
		h.subs[run] = map[chan []byte]struct{}{}
	}
	h.subs[run][ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

func (h *Hub) Unsubscribe(run string, ch chan []byte) {
	h.mu.Lock()
	delete(h.subs[run], ch)
	if len(h.subs[run]) == 0 {
		delete(h.subs, run)
	}
	h.mu.Unlock()
}

// Publish envia um evento SSE ("event: <name>\ndata: <json>").
func (h *Hub) Publish(run, name string, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		return
	}
	msg := []byte("event: " + name + "\ndata: " + string(raw) + "\n\n")
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs[run] {
		select {
		case ch <- msg:
		default:
		}
	}
}
