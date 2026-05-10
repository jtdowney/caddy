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
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pipeConn returns a connected (client, server) pair via net.Pipe so tests
// can put real net.Conns into the pool without opening sockets.
func pipeConn(t *testing.T) (client, server net.Conn) {
	t.Helper()
	c, s := net.Pipe()
	t.Cleanup(func() {
		_ = c.Close()
		_ = s.Close()
	})
	return c, s
}

func TestConnPool_PutGetLIFO(t *testing.T) {
	p := newConnPool(8, 0, time.Minute)
	t.Cleanup(p.closeAll)

	c1, _ := pipeConn(t)
	c2, _ := pipeConn(t)

	require.True(t, p.put("tcp|127.0.0.1:9000", c1))
	require.True(t, p.put("tcp|127.0.0.1:9000", c2))

	// LIFO: most recently put comes out first.
	got := p.get("tcp|127.0.0.1:9000")
	assert.Same(t, c2, got)

	got = p.get("tcp|127.0.0.1:9000")
	assert.Same(t, c1, got)

	got = p.get("tcp|127.0.0.1:9000")
	assert.Nil(t, got, "empty pool returns nil")
}

func TestConnPool_GetDiscardsExpired(t *testing.T) {
	p := newConnPool(8, 0, 50*time.Millisecond)
	t.Cleanup(p.closeAll)

	c, server := pipeConn(t)
	require.True(t, p.put("tcp|127.0.0.1:9000", c))

	// Wait past the idle timeout.
	time.Sleep(80 * time.Millisecond)

	got := p.get("tcp|127.0.0.1:9000")
	assert.Nil(t, got, "expired conn must not be returned")

	// The pool must have closed the discarded conn.
	_, err := server.Read(make([]byte, 1))
	assert.Error(t, err, "expired conn should be closed")
}

func TestConnPool_MaxPerHost(t *testing.T) {
	p := newConnPool(2, 0, time.Minute)
	t.Cleanup(p.closeAll)

	c1, _ := pipeConn(t)
	c2, _ := pipeConn(t)
	c3, _ := pipeConn(t)

	require.True(t, p.put("k", c1))
	require.True(t, p.put("k", c2))
	assert.False(t, p.put("k", c3), "third put exceeds per-host cap")
}

func TestConnPool_MaxTotal(t *testing.T) {
	p := newConnPool(8, 2, time.Minute)
	t.Cleanup(p.closeAll)

	c1, _ := pipeConn(t)
	c2, _ := pipeConn(t)
	c3, _ := pipeConn(t)

	require.True(t, p.put("a", c1))
	require.True(t, p.put("b", c2))
	assert.False(t, p.put("c", c3), "third put exceeds total cap")
}

func TestConnPool_CloseAllRefusesPut(t *testing.T) {
	p := newConnPool(8, 0, time.Minute)

	c1, server := pipeConn(t)
	require.True(t, p.put("k", c1))

	p.closeAll()

	// Pooled conn must be closed.
	_, err := server.Read(make([]byte, 1))
	assert.Error(t, err)

	// Subsequent put refused.
	c2, _ := pipeConn(t)
	assert.False(t, p.put("k", c2))

	// Subsequent get returns nil.
	assert.Nil(t, p.get("k"))
}

func TestConnPool_GetSkipsDeadConn(t *testing.T) {
	p := newConnPool(8, 0, time.Minute)
	t.Cleanup(p.closeAll)

	dead, deadServer := pipeConn(t)
	live, _ := pipeConn(t)

	require.True(t, p.put("k", dead))
	require.True(t, p.put("k", live))

	// Close the server end of the dead conn so its client end reads EOF.
	require.NoError(t, deadServer.Close())

	got := p.get("k")
	assert.Same(t, live, got, "dead conn should be discarded; live one returned")

	// Pool should now be empty (dead was discarded, live was returned).
	assert.Nil(t, p.get("k"))
}

func TestConnPool_JanitorPurgesExpired(t *testing.T) {
	p := newConnPool(8, 0, 30*time.Millisecond)
	p.startJanitor()
	t.Cleanup(p.closeAll)

	c, server := pipeConn(t)
	require.True(t, p.put("k", c))

	// Wait long enough for the janitor (period = idleTimeout/2 = 15ms) to run
	// at least one full cycle past expiry.
	time.Sleep(120 * time.Millisecond)

	// Conn should have been closed by janitor.
	_, err := server.Read(make([]byte, 1))
	assert.Error(t, err, "janitor should have closed the expired conn")

	// Pool should be empty.
	p.mu.Lock()
	total := p.total
	p.mu.Unlock()
	assert.Equal(t, 0, total)
}

// TestConnPool_JanitorTinyTimeout proves the period-floor guards against
// time.NewTicker(0) panics when idleTimeout is sub-2ns (only realistic in
// pathological tests, but the panic would be uncatchable in production).
func TestConnPool_JanitorTinyTimeout(t *testing.T) {
	p := newConnPool(8, 0, 1)
	require.NotPanics(t, func() {
		p.startJanitor()
	})
	t.Cleanup(p.closeAll)
	// Brief sleep to let the goroutine actually start ticking.
	time.Sleep(5 * time.Millisecond)
}
