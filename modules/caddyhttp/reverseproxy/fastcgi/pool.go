// Copyright 2015 Matthew Holt and The Caddy Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package fastcgi

import (
	"errors"
	"net"
	"sync"
	"time"
)

// pooledConn wraps a net.Conn with the time it was last returned to the pool.
type pooledConn struct {
	net.Conn
	lastUsed time.Time
}

// connPool is a per-upstream LIFO pool of idle FastCGI connections.
// All exported methods are safe for concurrent use.
type connPool struct {
	mu          sync.Mutex
	idle        map[string][]*pooledConn // key = network + "|" + address
	total       int
	maxPerHost  int
	maxTotal    int           // 0 = unlimited
	idleTimeout time.Duration // 0 = no timeout
	closed      bool
	stop        chan struct{}
}

func newConnPool(maxPerHost, maxTotal int, idleTimeout time.Duration) *connPool {
	return &connPool{
		idle:        make(map[string][]*pooledConn),
		maxPerHost:  maxPerHost,
		maxTotal:    maxTotal,
		idleTimeout: idleTimeout,
		stop:        make(chan struct{}),
	}
}

// put returns conn to the pool. Returns false if the pool refused it (closed,
// per-host or global cap reached); the caller MUST close the conn in that case.
func (p *connPool) put(key string, conn net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return false
	}
	if p.maxPerHost > 0 && len(p.idle[key]) >= p.maxPerHost {
		return false
	}
	if p.maxTotal > 0 && p.total >= p.maxTotal {
		return false
	}

	p.idle[key] = append(p.idle[key], &pooledConn{Conn: conn, lastUsed: time.Now()})
	p.total++
	return true
}

// get returns the most-recently-pooled conn for key, or nil if none is
// available. The 1ms-deadline liveness probe is performed without the pool
// lock held so concurrent gets/puts on other keys are not serialized on it.
func (p *connPool) get(key string) net.Conn {
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil
		}
		stack := p.idle[key]
		if len(stack) == 0 {
			p.mu.Unlock()
			return nil
		}
		last := len(stack) - 1
		pc := stack[last]
		p.idle[key] = stack[:last]
		p.total--
		p.mu.Unlock()

		if p.idleTimeout > 0 && time.Since(pc.lastUsed) > p.idleTimeout {
			_ = pc.Conn.Close()
			continue
		}
		if !isAlive(pc.Conn) {
			_ = pc.Conn.Close()
			continue
		}
		return pc.Conn
	}
}

// isAlive performs a 1-byte read probe on conn bounded by a 1ms deadline.
// A healthy idle FastCGI conn has nothing to send unsolicited, so the probe
// should time out; any other outcome means the conn is unusable.
func isAlive(conn net.Conn) bool {
	if err := conn.SetReadDeadline(time.Now().Add(1 * time.Millisecond)); err != nil {
		return false
	}
	var b [1]byte
	_, err := conn.Read(b[:])
	// Clear the deadline before returning; caller will set its own.
	_ = conn.SetReadDeadline(time.Time{})
	if err == nil {
		// Got data we didn't expect: protocol desync.
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return false
}

// closeAll closes every idle conn and prevents further pooling.
func (p *connPool) closeAll() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	for key, stack := range p.idle {
		for _, pc := range stack {
			_ = pc.Conn.Close()
		}
		delete(p.idle, key)
	}
	p.total = 0
	close(p.stop)
	p.mu.Unlock()
}

// startJanitor begins a goroutine that periodically purges expired idle conns.
// No-op if idleTimeout <= 0.
func (p *connPool) startJanitor() {
	if p.idleTimeout <= 0 {
		return
	}
	// time.NewTicker panics on a non-positive interval. Floor the sweep
	// period so absurdly small idle timeouts (e.g. in tests) don't crash
	// the server.
	period := max(p.idleTimeout/2, time.Millisecond)
	go p.janitorLoop(period)
}

func (p *connPool) janitorLoop(period time.Duration) {
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-ticker.C:
			p.purgeExpired()
		}
	}
}

func (p *connPool) purgeExpired() {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.idleTimeout <= 0 {
		return
	}
	for key, stack := range p.idle {
		kept := stack[:0]
		for _, pc := range stack {
			if now.Sub(pc.lastUsed) > p.idleTimeout {
				_ = pc.Conn.Close()
				p.total--
				continue
			}
			kept = append(kept, pc)
		}
		if len(kept) == 0 {
			delete(p.idle, key)
		} else {
			p.idle[key] = kept
		}
	}
}
