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
	"bytes"
	"errors"
	"io"
)

type streamReader struct {
	c              *client
	rec            record
	stderr         bytes.Buffer
	endRequestSeen bool
}

func (w *streamReader) Read(p []byte) (n int, err error) {
	for !w.rec.hasMore() {
		err = w.rec.fill(w.c.rwc)
		if err != nil {
			// Distinguish a clean end-of-response (EndRequest record parsed
			// and fully drained, so the connection is at a record boundary
			// and safe to pool) from any other error including a mid-stream
			// io.EOF (peer closed before EndRequest, so the connection has
			// unread protocol state and MUST be closed, not pooled).
			if errors.Is(err, errEndRequestDrained) {
				w.endRequestSeen = true
				return 0, io.EOF
			}
			return 0, err
		}

		// standard error output
		if w.rec.h.Type == Stderr {
			if _, err = io.Copy(&w.stderr, &w.rec); err != nil {
				return 0, err
			}
		}
	}

	return w.rec.Read(p)
}
