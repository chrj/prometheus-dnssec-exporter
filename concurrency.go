package main

import (
	"context"
	"errors"
	"fmt"
)

// maxConcurrentQueriesPerServer bounds the TCP connections to one configured
// server address, shared by the record, transfer and chain checks of all scrapes.
const maxConcurrentQueriesPerServer = 16

// errNoSlot distinguishes a check that never obtained a connection slot from
// a DNS query or transfer that actually ran and failed.
var errNoSlot = errors.New("no free connection slot")

// initQueryLimits prepares one channel per configured server, before scrapes
// begin. A resolver or a server used by several checks shares the same channel.
// Validate completes the map after the configuration has been loaded.
func (e *Exporter) initQueryLimits() {
	limits := make(map[string]chan struct{})
	add := func(server string) {
		if server == "" || limits[server] != nil {
			return
		}
		slots := e.queryLimits[server]
		if slots == nil {
			slots = make(chan struct{}, maxConcurrentQueriesPerServer)
		}
		limits[server] = slots
	}
	for _, server := range e.resolvers {
		add(server)
	}
	for _, zone := range e.Zones {
		add(zone.Server)
	}
	for _, chain := range e.Chains {
		for _, server := range chain.ParentServers {
			add(server)
		}
		for _, server := range chain.Servers {
			add(server)
		}
	}
	e.queryLimits = limits
}

// acquireQuerySlot waits for a free place on the server until ctx ends. An
// unconfigured address has no channel, so only cancellation can end the wait.
// The returned function must be called when the entire query or transfer ends.
func (e *Exporter) acquireQuerySlot(ctx context.Context, server string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", errNoSlot, err)
	}

	slots := e.queryLimits[server]
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %w", errNoSlot, ctx.Err())
	case slots <- struct{}{}:
		// A place and cancellation can become ready at the same time. Do not
		// start a connection for a scrape that has already ended.
		if err := ctx.Err(); err != nil {
			<-slots
			return nil, fmt.Errorf("%w: %w", errNoSlot, err)
		}
	}
	return func() { <-slots }, nil
}
