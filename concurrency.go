package main

import (
	"context"
	"sync"
)

// maxConcurrentQueriesPerServer bounds the TCP connections to one configured
// server address, shared by the record, transfer and chain checks of all scrapes.
const maxConcurrentQueriesPerServer = 16

// serverLimiter gives each configured server its own budget, rather than letting
// a server that does not answer take all the places. Only the fixed set of server
// addresses from the exporter's configuration is used as keys.
type serverLimiter struct {
	mu    sync.Mutex
	slots map[string]chan struct{}
}

// acquire waits for a free place on the server until ctx ends. The returned
// function must be called when the entire query or transfer has finished.
func (l *serverLimiter) acquire(ctx context.Context, server string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	l.mu.Lock()
	if l.slots == nil {
		l.slots = make(map[string]chan struct{})
	}
	slots, ok := l.slots[server]
	if !ok {
		slots = make(chan struct{}, maxConcurrentQueriesPerServer)
		l.slots[server] = slots
	}
	l.mu.Unlock()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case slots <- struct{}{}:
		// A place and cancellation can become ready at the same time. Do not
		// start a connection for a scrape that has already ended.
		if err := ctx.Err(); err != nil {
			<-slots
			return nil, err
		}
	}

	return func() { <-slots }, nil
}
