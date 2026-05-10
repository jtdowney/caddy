package fastcgi

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestProvisionSplitPath(t *testing.T) {
	tests := []struct {
		name          string
		splitPath     []string
		wantErr       error
		wantSplitPath []string
	}{
		{
			name:          "valid lowercase split path",
			splitPath:     []string{".php"},
			wantErr:       nil,
			wantSplitPath: []string{".php"},
		},
		{
			name:          "valid uppercase split path normalized",
			splitPath:     []string{".PHP"},
			wantErr:       nil,
			wantSplitPath: []string{".php"},
		},
		{
			name:          "valid mixed case split path normalized",
			splitPath:     []string{".PhP", ".PHTML"},
			wantErr:       nil,
			wantSplitPath: []string{".php", ".phtml"},
		},
		{
			name:          "empty split path",
			splitPath:     []string{},
			wantErr:       nil,
			wantSplitPath: []string{},
		},
		{
			name:      "non-ASCII character in split path rejected",
			splitPath: []string{".php", ".Ⱥphp"},
			wantErr:   ErrInvalidSplitPath,
		},
		{
			name:      "unicode character in split path rejected",
			splitPath: []string{".phpⱥ"},
			wantErr:   ErrInvalidSplitPath,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tr := Transport{SplitPath: tt.splitPath}
			err := tr.Provision(caddy.Context{})

			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantSplitPath, tr.SplitPath)
		})
	}
}

func TestValidateKeepAliveNegativeRejected(t *testing.T) {
	tests := []struct {
		name    string
		ka      *KeepAlive
		wantErr bool
	}{
		{"nil keepalive", nil, false},
		{"zero values", &KeepAlive{}, false},
		{"negative MaxIdleConns", &KeepAlive{MaxIdleConns: -1}, true},
		{"negative MaxIdleConnsPerHost", &KeepAlive{MaxIdleConnsPerHost: -1}, true},
		{"negative IdleConnTimeout", &KeepAlive{IdleConnTimeout: -1}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := (&Transport{KeepAlive: tt.ka}).Validate()
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestSplitPos(t *testing.T) {
	tests := []struct {
		name      string
		path      string
		splitPath []string
		wantPos   int
	}{
		{
			name:      "simple php extension",
			path:      "/path/to/script.php",
			splitPath: []string{".php"},
			wantPos:   19,
		},
		{
			name:      "php extension with path info",
			path:      "/path/to/script.php/some/path",
			splitPath: []string{".php"},
			wantPos:   19,
		},
		{
			name:      "case insensitive match",
			path:      "/path/to/script.PHP",
			splitPath: []string{".php"},
			wantPos:   19,
		},
		{
			name:      "mixed case match",
			path:      "/path/to/script.PhP/info",
			splitPath: []string{".php"},
			wantPos:   19,
		},
		{
			name:      "no match",
			path:      "/path/to/script.txt",
			splitPath: []string{".php"},
			wantPos:   -1,
		},
		{
			name:      "empty split path",
			path:      "/path/to/script.php",
			splitPath: []string{},
			wantPos:   0,
		},
		{
			name:      "multiple split paths first match",
			path:      "/path/to/script.php",
			splitPath: []string{".php", ".phtml"},
			wantPos:   19,
		},
		{
			name:      "multiple split paths second match",
			path:      "/path/to/script.phtml",
			splitPath: []string{".php", ".phtml"},
			wantPos:   21,
		},
		// Unicode case-folding tests (security fix for GHSA-g966-83w7-6w38)
		// U+023A (Ⱥ) lowercases to U+2C65 (ⱥ), which has different UTF-8 byte length
		// Ⱥ: 2 bytes (C8 BA), ⱥ: 3 bytes (E2 B1 A5)
		{
			name:      "unicode path with case-folding length expansion",
			path:      "/ȺȺȺȺshell.php",
			splitPath: []string{".php"},
			wantPos:   18, // correct position in original string
		},
		{
			name:      "unicode path with extension after expansion chars",
			path:      "/ȺȺȺȺshell.php/path/info",
			splitPath: []string{".php"},
			wantPos:   18,
		},
		{
			name:      "unicode in filename with multiple php occurrences",
			path:      "/ȺȺȺȺshell.php.txt.php",
			splitPath: []string{".php"},
			wantPos:   18, // should match first .php, not be confused by byte offset shift
		},
		{
			name:      "unicode case insensitive extension",
			path:      "/ȺȺȺȺshell.PHP",
			splitPath: []string{".php"},
			wantPos:   18,
		},
		{
			name:      "unicode in middle of path",
			path:      "/path/Ⱥtest/script.php",
			splitPath: []string{".php"},
			wantPos:   23, // Ⱥ is 2 bytes, so path is 23 bytes total, .php ends at byte 23
		},
		{
			name:      "unicode only in directory not filename",
			path:      "/Ⱥ/script.php",
			splitPath: []string{".php"},
			wantPos:   14,
		},
		// Additional Unicode characters that expand when lowercased
		// U+0130 (İ - Turkish capital I with dot) lowercases to U+0069 + U+0307
		{
			name:      "turkish capital I with dot",
			path:      "/İtest.php",
			splitPath: []string{".php"},
			wantPos:   11,
		},
		// Ensure standard ASCII still works correctly
		{
			name:      "ascii only path with case variation",
			path:      "/PATH/TO/SCRIPT.PHP/INFO",
			splitPath: []string{".php"},
			wantPos:   19,
		},
		{
			name:      "path at root",
			path:      "/index.php",
			splitPath: []string{".php"},
			wantPos:   10,
		},
		{
			name:      "extension in middle of filename",
			path:      "/test.php.bak",
			splitPath: []string{".php"},
			wantPos:   9,
		},
		// Regression tests adapted from FrankenPHP advisories
		// GHSA-3g8v-8r37-cgjm and GHSA-v4h7-cj44-8fc8: search.IgnoreCase
		// matched Unicode equivalents of ASCII letters as ".php", and an
		// inner non-ASCII byte path could leave the match flag stale.
		{
			name:      "non-ascii byte after dot must not match",
			path:      "/PoC-match-unset.¡.txt",
			splitPath: []string{".php"},
			wantPos:   -1,
		},
		{
			name:      "non-ascii byte mid-extension must not match",
			path:      "/script.p\xc2\xa1p",
			splitPath: []string{".php"},
			wantPos:   -1,
		},
		{
			name:      "small full stop ﹒ in extension must not match",
			path:      "/shell﹒php",
			splitPath: []string{".php"},
			wantPos:   -1,
		},
		{
			name:      "fullwidth full stop ． in extension must not match",
			path:      "/shell．php",
			splitPath: []string{".php"},
			wantPos:   -1,
		},
		{
			name:      "fullwidth p in extension must not match",
			path:      "/shell.ｐhp",
			splitPath: []string{".php"},
			wantPos:   -1,
		},
		{
			name:      "circled php must not match",
			path:      "/shell.ⓟⓗⓟ",
			splitPath: []string{".php"},
			wantPos:   -1,
		},
		{
			name:      "mathematical sans-serif bold php must not match",
			path:      "/shell.\U0001D5FD\U0001D5F5\U0001D5FD",
			splitPath: []string{".php"},
			wantPos:   -1,
		},
		{
			name:      "mathematical script php must not match",
			path:      "/shell.\U0001D4C5\U0001D4BD\U0001D4C5",
			splitPath: []string{".php"},
			wantPos:   -1,
		},
		{
			name:      "circled php with later real php still picks the real one",
			path:      "/shell.ⓟⓗⓟ.anything-after-payload.php",
			splitPath: []string{".php"},
			// "/shell." (7) + "ⓟⓗⓟ" (3*3 bytes) + ".anything-after-payload.php" (27) = 43
			wantPos: 43,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotPos := Transport{SplitPath: tt.splitPath}.splitPos(tt.path)
			assert.Equal(t, tt.wantPos, gotPos, "splitPos(%q, %v)", tt.path, tt.splitPath)

			// Verify that the split produces valid substrings
			if gotPos > 0 && gotPos <= len(tt.path) {
				scriptName := tt.path[:gotPos]
				pathInfo := tt.path[gotPos:]

				// The script name should end with one of the split extensions (case-insensitive)
				hasValidEnding := false
				for _, split := range tt.splitPath {
					if strings.HasSuffix(strings.ToLower(scriptName), split) {
						hasValidEnding = true
						break
					}
				}
				assert.True(t, hasValidEnding, "script name %q should end with one of %v", scriptName, tt.splitPath)

				// Original path should be reconstructable
				assert.Equal(t, tt.path, scriptName+pathInfo, "path should be reconstructable from split parts")
			}
		})
	}
}

// TestSplitPosUnicodeSecurityRegression specifically tests the vulnerability
// described in GHSA-g966-83w7-6w38 where Unicode case-folding caused
// incorrect SCRIPT_NAME/PATH_INFO splitting
func TestSplitPosUnicodeSecurityRegression(t *testing.T) {
	// U+023A: Ⱥ (UTF-8: C8 BA). Lowercase is ⱥ (UTF-8: E2 B1 A5), longer in bytes.
	path := "/ȺȺȺȺshell.php.txt.php"
	split := []string{".php"}

	pos := Transport{SplitPath: split}.splitPos(path)

	// The vulnerable code would return 22 (computed on lowercased string)
	// The correct code should return 18 (position in original string)
	expectedPos := strings.Index(path, ".php") + len(".php")
	assert.Equal(t, expectedPos, pos, "split position should match first .php in original string")
	assert.Equal(t, 18, pos, "split position should be 18, not 22")

	if pos > 0 && pos <= len(path) {
		scriptName := path[:pos]
		pathInfo := path[pos:]

		assert.Equal(t, "/ȺȺȺȺshell.php", scriptName, "script name should be the path up to first .php")
		assert.Equal(t, ".txt.php", pathInfo, "path info should be the remainder after first .php")
	}
}

// TestSplitPosSecurityRegressionUnicodeBypass guards against the FrankenPHP
// advisories GHSA-3g8v-8r37-cgjm (uninitialized match flag on inner non-ASCII
// byte) and GHSA-v4h7-cj44-8fc8 (Unicode equivalence via search.IgnoreCase
// folding fullwidth/mathematical/circled letters onto ASCII). Every payload
// below produced a false positive in the vulnerable implementation; none
// must match here.
func TestSplitPosSecurityRegressionUnicodeBypass(t *testing.T) {
	t.Parallel()

	tr := Transport{SplitPath: []string{".php"}}
	payloads := []string{
		"/PoC-match-unset.¡.txt",                // GHSA-3g8v: stale match=true on IndexString fallback
		"/shell﹒php",                            // U+FE52 small full stop
		"/shell．php",                            // U+FF0E fullwidth full stop
		"/shell.ｐhp",                            // U+FF50 fullwidth p
		"/shell.pｈp",                            // U+FF48 fullwidth h
		"/shell.phｐ",                            // U+FF50 fullwidth p (trailing)
		"/shell.\U0001D5C1\U0001D5B5\U0001D5C1", // mathematical sans-serif p/h
		"/shell.\U0001D5FD\U0001D5F5\U0001D5FD", // mathematical sans-serif bold p/h
		"/shell.\U0001D4C5\U0001D4BD\U0001D4C5", // mathematical script p/h
		"/shell.ⓟⓗⓟ",                            // circled latin small
	}

	for _, p := range payloads {
		assert.Equalf(t, -1, tr.splitPos(p), "payload %q must not be detected as .php", p)
	}
}

func TestRecord_FillDrainsEndRequest(t *testing.T) {
	// Build a synthetic byte stream: one EndRequest record (8-byte body, no
	// padding), followed by a second record (Stdout, 5-byte body "hello",
	// 3-byte padding). After fill returns io.EOF for the EndRequest, a
	// fresh record.fill on the same reader must successfully read the
	// Stdout record's header — proving the EndRequest body was drained.

	endReq := []byte{
		1, EndRequest, 0, 1, 0, 8, 0, 0, // header: ver=1, type=EndRequest, id=1, len=8, pad=0
		0, 0, 0, 0, // appStatus
		RequestComplete, 0, 0, 0, // protocolStatus + reserved
	}
	stdout := []byte{
		1, Stdout, 0, 1, 0, 5, 3, 0, // header: ver=1, type=Stdout, id=1, len=5, pad=3
		'h', 'e', 'l', 'l', 'o', // body
		0, 0, 0, // padding
	}
	stream := bytes.NewReader(append(append([]byte{}, endReq...), stdout...))

	var rec record
	err := rec.fill(stream)
	require.ErrorIs(t, err, errEndRequestDrained, "EndRequest yields the drain sentinel")

	// Next fill should cleanly read the Stdout record.
	err = rec.fill(stream)
	require.NoError(t, err)
	assert.Equal(t, Stdout, rec.h.Type)
	assert.Equal(t, uint16(5), rec.h.ContentLength)
}

// TestStreamReader_EndRequestSeenOnlyOnCleanDrain proves the central
// keep-alive invariant: endRequestSeen is true only when the EndRequest
// record was fully drained. A peer that closes mid-stream (no EndRequest
// arrives) must leave endRequestSeen=false so the connection isn't pooled.
func TestStreamReader_EndRequestSeenOnlyOnCleanDrain(t *testing.T) {
	t.Run("clean EndRequest drain sets endRequestSeen", func(t *testing.T) {
		stdoutHdr := []byte{1, Stdout, 0, 1, 0, 2, 0, 0, 'o', 'k'}
		endReq := []byte{1, EndRequest, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, RequestComplete, 0, 0, 0}
		stream := bytes.NewReader(append(append([]byte{}, stdoutHdr...), endReq...))

		// Hand-build a streamReader bound to a client whose rwc is the stream.
		// We need a *client to satisfy streamReader's field; only rwc is read.
		// streamReader does not call any Conn methods other than Read, so a
		// readerConn shim is enough.
		c := &client{rwc: &readerConn{Reader: stream}}
		sr := &streamReader{c: c}

		buf := make([]byte, 16)
		n, err := sr.Read(buf)
		require.NoError(t, err)
		assert.Equal(t, []byte("ok"), buf[:n])

		_, err = sr.Read(buf)
		require.ErrorIs(t, err, io.EOF)
		assert.True(t, sr.endRequestSeen, "EndRequest fully drained → flag must be set")
	})

	t.Run("peer closes mid-Stdout body leaves endRequestSeen false", func(t *testing.T) {
		// Stdout record advertised 100 bytes but we only supply 50, then EOF.
		// EOF surfaces from the LimitedReader inside rec.Read.
		stdoutHdr := []byte{1, Stdout, 0, 1, 0, 100, 0, 0}
		body := bytes.Repeat([]byte("x"), 50)
		stream := bytes.NewReader(append(append([]byte{}, stdoutHdr...), body...))

		c := &client{rwc: &readerConn{Reader: stream}}
		sr := &streamReader{c: c}

		// Read until the stream errors. We expect io.ErrUnexpectedEOF or io.EOF
		// from the underlying record reader, NOT errEndRequestDrained.
		buf := make([]byte, 256)
		var lastErr error
		for {
			_, err := sr.Read(buf)
			if err != nil {
				lastErr = err
				break
			}
		}
		require.Error(t, lastErr)
		assert.False(t, sr.endRequestSeen, "premature close must NOT set endRequestSeen")
	})

	t.Run("clean Stdout then EOF before EndRequest header leaves endRequestSeen false", func(t *testing.T) {
		// Complete Stdout record (with padding), then connection EOF before
		// any EndRequest header arrives. EOF surfaces from binary.Read inside
		// rec.fill — a different code path from the truncated-body case above.
		// Without the sentinel, this io.EOF would be misinterpreted as a
		// clean drain and the connection would be poisoned for pooling.
		stream := bytes.NewReader([]byte{
			1, Stdout, 0, 1, 0, 2, 2, 0, // header (ContentLength=2, PaddingLength=2)
			'o', 'k', // body
			0, 0, // padding
		})

		c := &client{rwc: &readerConn{Reader: stream}}
		sr := &streamReader{c: c}

		buf := make([]byte, 16)
		n, err := sr.Read(buf)
		require.NoError(t, err)
		assert.Equal(t, []byte("ok"), buf[:n])

		_, err = sr.Read(buf)
		require.Error(t, err)
		require.NotErrorIs(t, err, errEndRequestDrained, "sentinel must not leak past streamReader.Read")
		assert.False(t, sr.endRequestSeen, "EOF before EndRequest must NOT set endRequestSeen")
	})

	t.Run("EndRequest header with truncated body leaves endRequestSeen false", func(t *testing.T) {
		// EndRequest header advertises an 8-byte body but only 4 bytes follow.
		// The fill drain via io.CopyN fails with io.ErrUnexpectedEOF, so the
		// EndRequest never counts as "fully drained" and the conn is unsafe
		// to pool.
		stream := bytes.NewReader([]byte{
			1, EndRequest, 0, 1, 0, 8, 0, 0, // header (ContentLength=8)
			0, 0, 0, 0, // only 4 of 8 body bytes
		})

		c := &client{rwc: &readerConn{Reader: stream}}
		sr := &streamReader{c: c}

		buf := make([]byte, 16)
		_, err := sr.Read(buf)
		require.Error(t, err)
		require.NotErrorIs(t, err, errEndRequestDrained, "sentinel must not leak past streamReader.Read")
		assert.False(t, sr.endRequestSeen, "truncated EndRequest body must NOT set endRequestSeen")
	})
}

// readerConn is a minimal net.Conn shim that exposes only Read. The other
// methods are no-ops; they're never called by streamReader.
type readerConn struct {
	io.Reader
}

func (*readerConn) Write([]byte) (int, error)        { return 0, io.ErrShortWrite }
func (*readerConn) Close() error                     { return nil }
func (*readerConn) LocalAddr() net.Addr              { return nil }
func (*readerConn) RemoteAddr() net.Addr             { return nil }
func (*readerConn) SetDeadline(time.Time) error      { return nil }
func (*readerConn) SetReadDeadline(time.Time) error  { return nil }
func (*readerConn) SetWriteDeadline(time.Time) error { return nil }

func TestTransportUnmarshalCaddyfile_KeepAlive(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		check   func(t *testing.T, tr *Transport)
		wantErr bool
	}{
		{
			name: "keepalive on uses defaults",
			input: `fastcgi {
				keepalive on
			}`,
			check: func(t *testing.T, tr *Transport) {
				require.NotNil(t, tr.KeepAlive)
				require.NotNil(t, tr.KeepAlive.Enabled)
				assert.True(t, *tr.KeepAlive.Enabled)
				assert.Zero(t, tr.KeepAlive.IdleConnTimeout)
				assert.Zero(t, tr.KeepAlive.MaxIdleConnsPerHost)
			},
		},
		{
			name: "keepalive off",
			input: `fastcgi {
				keepalive off
			}`,
			check: func(t *testing.T, tr *Transport) {
				require.NotNil(t, tr.KeepAlive)
				require.NotNil(t, tr.KeepAlive.Enabled)
				assert.False(t, *tr.KeepAlive.Enabled)
			},
		},
		{
			name: "keepalive duration enables and sets idle_timeout",
			input: `fastcgi {
				keepalive 90s
			}`,
			check: func(t *testing.T, tr *Transport) {
				require.NotNil(t, tr.KeepAlive)
				require.NotNil(t, tr.KeepAlive.Enabled)
				assert.True(t, *tr.KeepAlive.Enabled)
				assert.Equal(t, caddy.Duration(90*time.Second), tr.KeepAlive.IdleConnTimeout)
			},
		},
		{
			name: "all knobs",
			input: `fastcgi {
				keepalive on
				keepalive_idle_timeout 5m
				keepalive_idle_conns 100
				keepalive_idle_conns_per_host 8
			}`,
			check: func(t *testing.T, tr *Transport) {
				require.NotNil(t, tr.KeepAlive)
				assert.Equal(t, caddy.Duration(5*time.Minute), tr.KeepAlive.IdleConnTimeout)
				assert.Equal(t, 100, tr.KeepAlive.MaxIdleConns)
				assert.Equal(t, 8, tr.KeepAlive.MaxIdleConnsPerHost)
			},
		},
		{
			name: "keepalive rejects extra arguments",
			input: `fastcgi {
				keepalive on 5m
			}`,
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tr := new(Transport)
			d := caddyfile.NewTestDispenser(tc.input)
			err := tr.UnmarshalCaddyfile(d)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			tc.check(t, tr)
		})
	}
}

func newTransportForTest(t *testing.T, _ string, enableKeepAlive bool) *Transport {
	t.Helper()
	tr := &Transport{}
	if enableKeepAlive {
		on := true
		tr.KeepAlive = &KeepAlive{Enabled: &on}
	}
	require.NoError(t, tr.Provision(caddy.Context{}))
	t.Cleanup(func() { _ = tr.Cleanup() })
	return tr
}

func doFastCGIRead(t *testing.T, tr *Transport, addr string) []byte {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/", nil)
	require.NoError(t, err)
	// Inject server context that RoundTrip expects. RoundTrip falls back to
	// network "tcp" + r.URL.Host when no DialInfo is in context, which is
	// exactly what we want — there is no public WithDialInfo setter.
	srv := &caddyhttp.Server{}
	ctx := context.WithValue(req.Context(), caddyhttp.ServerCtxKey, srv)
	ctx = context.WithValue(ctx, caddy.ReplacerCtxKey, caddy.NewReplacer())
	ctx = context.WithValue(ctx, caddyhttp.OriginalRequestCtxKey, *req)
	req = req.WithContext(ctx)

	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	return body
}

func doFastCGI(t *testing.T, tr *Transport, addr string) {
	_ = doFastCGIRead(t, tr, addr)
}

func TestRoundTrip_KeepAliveFlagSent(t *testing.T) {
	rs := startRecordingServer(t)
	t.Cleanup(rs.close)

	t.Run("disabled", func(t *testing.T) {
		tr := newTransportForTest(t, rs.addr(), false)
		doFastCGI(t, tr, rs.addr())
		flags := rs.flags()
		require.NotEmpty(t, flags)
		assert.Equal(t, uint8(0), flags[len(flags)-1])
	})

	t.Run("enabled", func(t *testing.T) {
		tr := newTransportForTest(t, rs.addr(), true)
		doFastCGI(t, tr, rs.addr())
		flags := rs.flags()
		require.NotEmpty(t, flags)
		assert.Equal(t, uint8(FCGIKeepConn), flags[len(flags)-1])
	})
}

func TestRoundTrip_ConnReuseWhenKeepAlive(t *testing.T) {
	rs := startRecordingServer(t)
	t.Cleanup(rs.close)

	tr := newTransportForTest(t, rs.addr(), true)

	doFastCGI(t, tr, rs.addr())
	doFastCGI(t, tr, rs.addr())

	rs.mu.Lock()
	defer rs.mu.Unlock()
	assert.Equal(t, 1, rs.connsServed, "second request should reuse the first conn")
	assert.Len(t, rs.beginFlags, 2)
}

func TestRoundTrip_NoReuseWhenDisabled(t *testing.T) {
	rs := startRecordingServer(t)
	t.Cleanup(rs.close)

	tr := newTransportForTest(t, rs.addr(), false)

	doFastCGI(t, tr, rs.addr())
	doFastCGI(t, tr, rs.addr())

	rs.mu.Lock()
	defer rs.mu.Unlock()
	assert.Equal(t, 2, rs.connsServed)
}

func TestRoundTrip_RetriesOnDeadPooledConn(t *testing.T) {
	rs := startRecordingServer(t)
	t.Cleanup(rs.close)

	tr := newTransportForTest(t, rs.addr(), true)

	// First request: succeeds normally and the server hangs up after responding.
	rs.closeNextConn()
	doFastCGI(t, tr, rs.addr())

	// Second request: pool returns the (now-dead) conn. We must retry on a
	// fresh dial and still succeed.
	doFastCGI(t, tr, rs.addr())

	rs.mu.Lock()
	defer rs.mu.Unlock()
	assert.Equal(t, 2, rs.connsServed, "second request must dial fresh after dead pooled conn")
	assert.Len(t, rs.beginFlags, 2)
}

// writeFailConn wraps a net.Conn so its Read still honors deadlines (lets the
// liveness probe time out and pass) but Write fails with a write-side
// *net.OpError wrapping EPIPE — simulating the worker-recycle race where
// the upstream closes between probe and write. The OpError shape mirrors
// what the real net package returns from a TCP write to a peer-closed
// socket, which is what isRetryableEarlyFailure recognizes.
type writeFailConn struct {
	net.Conn
}

func (c *writeFailConn) Write([]byte) (int, error) {
	return 0, &net.OpError{Op: "write", Net: "tcp", Err: syscall.EPIPE}
}

func TestRoundTrip_RetriesViaRetryPath(t *testing.T) {
	rs := startRecordingServer(t)
	t.Cleanup(rs.close)

	tr := newTransportForTest(t, rs.addr(), true)

	// Inject a fake into the pool that passes the 1ms read probe (peer never
	// writes, so SetReadDeadline times out → isAlive returns true) but fails
	// on the first write. This forces RoundTrip down the retry path rather
	// than the probe-discards-it path.
	pipeClient, pipePeer := net.Pipe()
	t.Cleanup(func() { _ = pipePeer.Close() })
	fake := &writeFailConn{Conn: pipeClient}
	require.True(t, tr.pool.put("tcp|"+rs.addr(), fake))

	doFastCGI(t, tr, rs.addr())

	rs.mu.Lock()
	defer rs.mu.Unlock()
	assert.Equal(t, 1, rs.connsServed, "fresh dial after retry should be the only conn the server sees")
	assert.Len(t, rs.beginFlags, 1)
}

func TestIsRetryableEarlyFailure(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"io.EOF (read-side, not retried)", io.EOF, false},
		{"io.ErrUnexpectedEOF (not retried)", io.ErrUnexpectedEOF, false},
		{"bare EPIPE (not wrapped, not retried)", syscall.EPIPE, false},
		{"bare ECONNRESET (not wrapped, not retried)", syscall.ECONNRESET, false},
		{"write-side OpError EPIPE (retried)", &net.OpError{Op: "write", Err: syscall.EPIPE}, true},
		{"write-side OpError ECONNRESET (retried)", &net.OpError{Op: "write", Err: syscall.ECONNRESET}, true},
		{"read-side OpError ECONNRESET (NOT retried)", &net.OpError{Op: "read", Err: syscall.ECONNRESET}, false},
		{"read-side OpError EPIPE (NOT retried)", &net.OpError{Op: "read", Err: syscall.EPIPE}, false},
		{"read-side OpError EOF (not retried)", &net.OpError{Op: "read", Err: io.EOF}, false},
		{"unrelated error", errors.New("nope"), false},
		{"context.Canceled", context.Canceled, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isRetryableEarlyFailure(tc.err))
		})
	}
}

func TestBodyIsReplayable(t *testing.T) {
	tests := []struct {
		name string
		req  *http.Request
		want bool
	}{
		{"nil body", &http.Request{}, true},
		{"http.NoBody", &http.Request{Body: http.NoBody}, true},
		{"empty body with ContentLength 0 (NOT replayable)", &http.Request{Body: io.NopCloser(strings.NewReader("")), ContentLength: 0}, false},
		{"non-empty body, ContentLength matches", &http.Request{Body: io.NopCloser(strings.NewReader("payload")), ContentLength: 7}, false},
		{"non-empty body, ContentLength 0 (NOT replayable)", &http.Request{Body: io.NopCloser(strings.NewReader("payload")), ContentLength: 0}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, bodyIsReplayable(tc.req))
		})
	}
}

// TestRoundTrip_DoubleCloseIsIdempotent guards against the failure mode
// where calling resp.Body.Close() twice would pool the same underlying
// connection twice, allowing two later requests to check it out
// concurrently and corrupt the FastCGI protocol stream.
func TestRoundTrip_DoubleCloseIsIdempotent(t *testing.T) {
	rs := startRecordingServer(t)
	t.Cleanup(rs.close)

	tr := newTransportForTest(t, rs.addr(), true)

	req, err := http.NewRequest(http.MethodGet, "http://"+rs.addr()+"/", nil)
	require.NoError(t, err)
	srv := &caddyhttp.Server{}
	ctx := context.WithValue(req.Context(), caddyhttp.ServerCtxKey, srv)
	ctx = context.WithValue(ctx, caddy.ReplacerCtxKey, caddy.NewReplacer())
	ctx = context.WithValue(ctx, caddyhttp.OriginalRequestCtxKey, *req)
	req = req.WithContext(ctx)

	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)

	require.NoError(t, resp.Body.Close())
	require.NoError(t, resp.Body.Close()) // must not pool again

	// Pool should hold exactly one entry for this upstream.
	tr.pool.mu.Lock()
	idleCount := len(tr.pool.idle["tcp|"+rs.addr()])
	total := tr.pool.total
	tr.pool.mu.Unlock()
	assert.Equal(t, 1, idleCount, "double Close must not pool twice")
	assert.Equal(t, 1, total)
}

// TestRoundTrip_BodyClosedEarlyDoesNotPool guards the central correctness
// invariant that a connection only re-enters the pool after the FastCGI
// EndRequest record has been fully drained. The body is sized to exceed
// bufio.Reader's default 4096-byte window, so closing without draining
// leaves part of the Stdout stream and the entire EndRequest record on the
// wire — endRequestSeen stays false and the conn must be closed, not pooled.
func TestRoundTrip_BodyClosedEarlyDoesNotPool(t *testing.T) {
	rs := startRecordingServer(t)
	t.Cleanup(rs.close)

	// 60 KiB body — comfortably larger than bufio's 4096-byte buffer, so
	// ReadMIMEHeader cannot have consumed the whole Stdout record.
	rs.setResponses(bytes.Repeat([]byte("X"), 60000))

	tr := newTransportForTest(t, rs.addr(), true)

	req, err := http.NewRequest(http.MethodGet, "http://"+rs.addr()+"/", nil)
	require.NoError(t, err)
	srv := &caddyhttp.Server{}
	ctx := context.WithValue(req.Context(), caddyhttp.ServerCtxKey, srv)
	ctx = context.WithValue(ctx, caddy.ReplacerCtxKey, caddy.NewReplacer())
	ctx = context.WithValue(ctx, caddyhttp.OriginalRequestCtxKey, *req)
	req = req.WithContext(ctx)

	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)
	// Deliberately do NOT drain the body before closing.
	require.NoError(t, resp.Body.Close())

	tr.pool.mu.Lock()
	idleCount := len(tr.pool.idle["tcp|"+rs.addr()])
	total := tr.pool.total
	tr.pool.mu.Unlock()
	assert.Equal(t, 0, idleCount, "early close must not pool a conn with unread protocol state")
	assert.Equal(t, 0, total)
}

func TestRoundTrip_NoCrossRequestContamination(t *testing.T) {
	rs := startRecordingServer(t)
	t.Cleanup(rs.close)

	first := []byte("AAAAAAAAAAAAAAAAAAAA")  // 20 bytes of A
	second := []byte("BBBBBBBBBBBBBBBBBBBB") // 20 bytes of B
	rs.setResponses(first, second)

	tr := newTransportForTest(t, rs.addr(), true)

	got1 := doFastCGIRead(t, tr, rs.addr())
	got2 := doFastCGIRead(t, tr, rs.addr())

	assert.Equal(t, first, got1, "first response must be exactly the first body")
	assert.Equal(t, second, got2, "second response must be exactly the second body — no leak from first")

	rs.mu.Lock()
	defer rs.mu.Unlock()
	assert.Equal(t, 1, rs.connsServed, "should have reused conn for both requests")
}

// recordingServer is a minimal FastCGI server used by tests. It records the
// flags from the first BeginRequest record on each accepted connection,
// drains the request, then writes a tiny stdout body and an EndRequest
// record so the client RoundTrip completes successfully.
type recordingServer struct {
	listener net.Listener
	tb       testing.TB

	mu          sync.Mutex
	beginFlags  []uint8 // one entry per BeginRequest seen
	connsServed int
	killNext    bool
	respBodies  [][]byte // per-request bodies; one per request, fail loudly on overrun
	respIdx     int
}

func (rs *recordingServer) setResponses(bodies ...[]byte) {
	rs.mu.Lock()
	rs.respBodies = bodies
	rs.respIdx = 0
	rs.mu.Unlock()
}

func (rs *recordingServer) nextBody() []byte {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if len(rs.respBodies) == 0 {
		return []byte("ok")
	}
	if rs.respIdx >= len(rs.respBodies) {
		// Use Errorf (concurrency-safe) since this runs on a server goroutine.
		rs.tb.Errorf("recordingServer: ran out of preconfigured response bodies after %d requests", rs.respIdx)
		return []byte("OVERRUN")
	}
	body := rs.respBodies[rs.respIdx]
	rs.respIdx++
	return body
}

// closeNextConn closes the next accepted connection right after the client
// completes the handshake, simulating a worker that exits between when we
// pooled the conn and when we try to reuse it.
func (rs *recordingServer) closeNextConn() {
	rs.mu.Lock()
	rs.killNext = true
	rs.mu.Unlock()
}

func startRecordingServer(tb testing.TB) *recordingServer {
	tb.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("listen: %v", err)
	}
	rs := &recordingServer{listener: l, tb: tb}
	go rs.acceptLoop()
	return rs
}

func (rs *recordingServer) addr() string { return rs.listener.Addr().String() }

func (rs *recordingServer) close() { _ = rs.listener.Close() }

func (rs *recordingServer) flags() []uint8 {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	out := make([]uint8, len(rs.beginFlags))
	copy(out, rs.beginFlags)
	return out
}

func (rs *recordingServer) acceptLoop() {
	for {
		conn, err := rs.listener.Accept()
		if err != nil {
			return
		}
		go rs.serveConn(conn)
	}
}

func (rs *recordingServer) serveConn(conn net.Conn) {
	defer conn.Close()
	rs.mu.Lock()
	rs.connsServed++
	rs.mu.Unlock()

	for {
		// Read records until we see the client's Stdin stream end. We respond
		// per request and, if the client requested keep-alive, loop to handle
		// another.
		flags, requestID, err := rs.handleRequest(conn)
		if err != nil {
			return
		}
		rs.mu.Lock()
		rs.beginFlags = append(rs.beginFlags, flags)
		rs.mu.Unlock()

		if err := writeStdoutAndEnd(conn, requestID, rs.nextBody()); err != nil {
			return
		}

		rs.mu.Lock()
		killNow := rs.killNext
		rs.killNext = false
		rs.mu.Unlock()
		if killNow {
			return // close conn before next request
		}

		if flags&FCGIKeepConn == 0 {
			return
		}
	}
}

// handleRequest reads records until it sees the client-side end of Stdin
// (an empty Stdin record), and returns the BeginRequest flags + request ID.
func (rs *recordingServer) handleRequest(conn net.Conn) (flags uint8, reqID uint16, err error) {
	var sawBegin, sawParamsEnd, sawStdinEnd bool
	for !(sawBegin && sawParamsEnd && sawStdinEnd) {
		var hdr [8]byte
		if _, err = io.ReadFull(conn, hdr[:]); err != nil {
			return 0, 0, err
		}
		recType := hdr[1]
		rid := binary.BigEndian.Uint16(hdr[2:4])
		contentLen := binary.BigEndian.Uint16(hdr[4:6])
		padLen := hdr[6]

		body := make([]byte, contentLen)
		if _, err = io.ReadFull(conn, body); err != nil {
			return 0, 0, err
		}
		if padLen > 0 {
			if _, err = io.CopyN(io.Discard, conn, int64(padLen)); err != nil {
				return 0, 0, err
			}
		}

		switch recType {
		case BeginRequest:
			if len(body) < 3 {
				return 0, 0, errors.New("short BeginRequest body")
			}
			flags = body[2]
			reqID = rid
			sawBegin = true
		case Params:
			if contentLen == 0 {
				sawParamsEnd = true
			}
		case Stdin:
			if contentLen == 0 {
				sawStdinEnd = true
			}
		}
	}
	return flags, reqID, nil
}

func writeStdoutAndEnd(conn net.Conn, reqID uint16, body []byte) error {
	full := append(
		[]byte("Status: 200\r\nContent-Type: text/plain\r\nContent-Length: "),
		[]byte(strconv.Itoa(len(body)))...,
	)
	full = append(full, []byte("\r\n\r\n")...)
	full = append(full, body...)
	if err := writeRecord(conn, Stdout, reqID, full); err != nil {
		return err
	}
	if err := writeRecord(conn, Stdout, reqID, nil); err != nil {
		return err
	}
	end := []byte{0, 0, 0, 0, RequestComplete, 0, 0, 0}
	return writeRecord(conn, EndRequest, reqID, end)
}

func writeRecord(conn net.Conn, recType uint8, reqID uint16, body []byte) error {
	var hdr [8]byte
	hdr[0] = Version1
	hdr[1] = recType
	binary.BigEndian.PutUint16(hdr[2:4], reqID)
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(body)))
	// no padding
	if _, err := conn.Write(hdr[:]); err != nil {
		return err
	}
	if len(body) > 0 {
		if _, err := conn.Write(body); err != nil {
			return err
		}
	}
	return nil
}
