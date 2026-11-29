// Package logfollow follows a file of JSON-line records that Envoy appends
// to (a file access log on the pod's emptyDir) and hands each complete line
// to a callback, recording its progress in a side file so that a restart
// resumes after the last line handled. Consumed parts of the file are freed
// with a hole punch, so it takes no space although Envoy only appends.
//
// It is the Ingress Gateway's copy of the egress connection log's follower
// (internal/egress/connlog.go, P1.11), made generic; egress can move to it.
package logfollow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"
)

// MaxRecord bounds one record; a longer line is skipped and reported to
// Skipped.
const MaxRecord = 256 << 10

// punchEvery is how much consumed log is freed at a time.
const punchEvery = 1 << 20

// Follower follows Path.
type Follower struct {
	Path string
	// Line is called with each complete, non-blank line, in order.
	Line func([]byte)
	// Skipped, if set, is called for each line longer than MaxRecord.
	Skipped func(offset int64)
	// Lag, if set, receives the bytes not yet handled after each pass.
	Lag func(int64)
	// Warn, if set, receives operational warnings.
	Warn func(msg string, err error)
	// Poll is how often the file is checked (default 50ms).
	Poll time.Duration
}

func (f *Follower) warn(msg string, err error) {
	if f.Warn != nil {
		f.Warn(msg, err)
	}
}

// Run follows the file until ctx ends. A crash between handling a line and
// recording the offset repeats that one line after a restart.
func (f *Follower) Run(ctx context.Context) error {
	poll := f.Poll
	if poll == 0 {
		poll = 50 * time.Millisecond
	}
	of, err := os.OpenFile(f.Path+".offset", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("log offset: %w", err)
	}
	defer of.Close()
	off := readOffset(of)
	var file *os.File
	defer func() {
		if file != nil {
			_ = file.Close()
		}
	}()
	buf := make([]byte, MaxRecord)
	punched := int64(0)
	skipping := false
	wait := func() bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(poll):
			return true
		}
	}
	for {
		if file == nil {
			file, err = os.OpenFile(f.Path, os.O_RDWR, 0)
			if errors.Is(err, fs.ErrNotExist) {
				file = nil
				if !wait() {
					return nil
				}
				continue
			}
			if err != nil {
				return fmt.Errorf("log: %w", err)
			}
		}
		st, err := file.Stat()
		if err != nil {
			return fmt.Errorf("log: %w", err)
		}
		size := st.Size()
		if size < off {
			f.warn("log shorter than the recorded offset; starting over", nil)
			off = 0
			writeOffset(of, off)
		}
		for off < size {
			n, _ := file.ReadAt(buf, off)
			if n == 0 {
				break
			}
			chunk := buf[:n]
			if skipping {
				i := bytes.IndexByte(chunk, '\n')
				if i < 0 {
					off += int64(n)
					continue
				}
				off += int64(i + 1)
				skipping = false
				writeOffset(of, off)
				continue
			}
			last := bytes.LastIndexByte(chunk, '\n')
			if last < 0 {
				if n == len(buf) {
					if f.Skipped != nil {
						f.Skipped(off)
					}
					skipping = true
					off += int64(n)
					continue
				}
				break // a record Envoy is still writing
			}
			for _, l := range bytes.Split(chunk[:last], []byte{'\n'}) {
				if len(bytes.TrimSpace(l)) > 0 {
					f.Line(l)
				}
				off += int64(len(l) + 1)
				writeOffset(of, off)
			}
		}
		if f.Lag != nil {
			f.Lag(size - off)
		}
		if upTo := off &^ 4095; upTo-punched >= punchEvery {
			if err := punchHole(file, upTo); err != nil {
				f.warn("freeing consumed log", err)
			}
			punched = upTo
		}
		if !wait() {
			return nil
		}
	}
}

func readOffset(f *os.File) int64 {
	b := make([]byte, 32)
	n, _ := f.ReadAt(b, 0)
	v, err := strconv.ParseInt(strings.TrimSpace(string(b[:n])), 10, 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

// writeOffset overwrites the offset in place; a fixed width keeps the file
// one write long.
func writeOffset(f *os.File, off int64) {
	_, _ = f.WriteAt([]byte(fmt.Sprintf("%020d\n", off)), 0)
}
