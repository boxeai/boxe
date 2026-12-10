package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/boxeai/boxe/internal/runner/guestproto"
)

type exitCodeError struct {
	code int
}

func (e exitCodeError) Error() string {
	return fmt.Sprintf("guest command exited with status %d", e.code)
}

func anchorHTTPClient(sockPath string, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

func runAnchor(ctx context.Context, args []string, stdout io.Writer, log *slog.Logger) error {
	if len(args) > 0 && args[0] == "ready" {
		return runAnchorReady(ctx, args[1:])
	}

	fs := flag.NewFlagSet("anchor", flag.ContinueOnError)
	sock := fs.String("sock", guestproto.DefaultAnchorSockPath, "path to runner-bound guest.sock inside emptyDir")
	if err := fs.Parse(args); err != nil {
		return usageError(err.Error() + "\n")
	}

	readyClient := anchorHTTPClient(*sock, 3*time.Second)
	logClient := anchorHTTPClient(*sock, 0)

	// Stream Guest logs to stdout and reconnect across boxe-runner restarts.
	// Exit non-zero only when the VM itself reports Exited (410 Gone).
	for {
		if ctx.Err() != nil {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			req, _ := http.NewRequestWithContext(shutdownCtx, http.MethodPost, "http://unix/shutdown", nil)
			if resp, err := logClient.Do(req); err == nil {
				_ = resp.Body.Close()
			}
			cancel()
			return nil
		}

		if _, err := os.Stat(*sock); err != nil {
			select {
			case <-ctx.Done():
				continue
			case <-time.After(200 * time.Millisecond):
				continue
			}
		}

		// Check if VM already exited before opening /logs.
		if exited, code := checkAnchorExited(ctx, readyClient); exited {
			if code == 0 {
				return nil
			}
			return exitCodeError{code: code}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/logs", nil)
		if err != nil {
			return err
		}
		resp, err := logClient.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				continue
			}
			select {
			case <-ctx.Done():
			case <-time.After(300 * time.Millisecond):
			}
			continue
		}
		if resp.StatusCode == http.StatusGone {
			_ = resp.Body.Close()
			if exited, code := checkAnchorExited(ctx, readyClient); exited {
				if code == 0 {
					return nil
				}
				return exitCodeError{code: code}
			}
			return exitCodeError{code: 1}
		}
		if resp.StatusCode == http.StatusOK {
			_, _ = io.Copy(stdout, resp.Body)
		}
		_ = resp.Body.Close()

		// Stream closed (either VM exited or boxe-runner restarted).
		if ctx.Err() != nil {
			continue
		}
		if exited, code := checkAnchorExited(ctx, readyClient); exited {
			log.Info("guest VM exited", "exit_code", code)
			if code == 0 {
				return nil
			}
			return exitCodeError{code: code}
		}
		select {
		case <-ctx.Done():
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func checkAnchorExited(ctx context.Context, client *http.Client) (bool, int) {
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://unix/ready", nil)
	if err != nil {
		return false, 0
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, 0
	}
	defer func() { _ = resp.Body.Close() }()
	var st guestproto.ReadyStatus
	_ = json.NewDecoder(resp.Body).Decode(&st)
	if resp.StatusCode == http.StatusGone || st.Exited {
		if st.ExitCode == 0 {
			return true, 0
		}
		return true, st.ExitCode
	}
	return false, 0
}

func runAnchorReady(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("anchor ready", flag.ContinueOnError)
	sock := fs.String("sock", guestproto.DefaultAnchorSockPath, "path to guest.sock")
	if err := fs.Parse(args); err != nil {
		return usageError(err.Error() + "\n")
	}
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://unix/ready", nil)
	if err != nil {
		return err
	}
	resp, err := anchorHTTPClient(*sock, 2*time.Second).Do(req)
	if err != nil {
		return fmt.Errorf("probe guest.sock: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var st guestproto.ReadyStatus
	_ = json.NewDecoder(resp.Body).Decode(&st)
	if resp.StatusCode != http.StatusOK || !st.Ready {
		return fmt.Errorf("guest not ready (http=%d reason=%q)", resp.StatusCode, st.Reason)
	}
	return nil
}

func runGuestExec(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("guest-exec", flag.ContinueOnError)
	sock := fs.String("sock", guestproto.DefaultAnchorSockPath, "path to guest.sock")
	passStdin := fs.Bool("i", false, "pass stdin to Guest command")
	wantTTY := fs.Bool("t", false, "allocate a TTY in Guest")
	if err := fs.Parse(args); err != nil {
		return usageError(err.Error() + "\n")
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		return usageError("usage: boxe guest-exec [-i] [-t] [--sock <path>] -- <command> [args...]\n")
	}

	var cols, rows uint16
	if *wantTTY {
		if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
			if w, h, err := term.GetSize(int(f.Fd())); err == nil && w > 0 && h > 0 {
				cols, rows = uint16(w), uint16(h)
			}
		}
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", *sock)
	if err != nil {
		return fmt.Errorf("dial %s: %w", *sock, err)
	}
	defer func() { _ = conn.Close() }()

	_, err = fmt.Fprintf(conn, "POST /exec HTTP/1.1\r\nHost: unix\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", guestproto.ExecUpgradeHeader)
	if err != nil {
		return fmt.Errorf("write upgrade request: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil {
		return fmt.Errorf("read upgrade response: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return fmt.Errorf("guest-exec refused (HTTP %d): %s", resp.StatusCode, string(body))
	}

	startMsg, err := json.Marshal(guestproto.ExecStart{
		Command: cmdArgs,
		TTY:     *wantTTY,
		Cols:    cols,
		Rows:    rows,
	})
	if err != nil {
		return err
	}
	startMsg = append(startMsg, '\n')
	if _, err := conn.Write(startMsg); err != nil {
		return fmt.Errorf("send exec start: %w", err)
	}

	var writeMu sync.Mutex
	writeFrame := func(f guestproto.ExecFrame) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return guestproto.WriteFrame(conn, f)
	}

	if *passStdin && stdin != nil {
		go func() {
			buf := make([]byte, 16*1024)
			for {
				n, rerr := stdin.Read(buf)
				if n > 0 {
					if werr := writeFrame(guestproto.DataFrame("stdin", buf[:n])); werr != nil {
						return
					}
				}
				if rerr != nil {
					_ = writeFrame(guestproto.ExecFrame{Type: "eof"})
					return
				}
			}
		}()
	} else {
		_ = writeFrame(guestproto.ExecFrame{Type: "eof"})
	}

	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()

	for {
		f, err := guestproto.ReadFrame(br)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, io.EOF) {
				return errors.New("guest-exec stream closed before exit frame")
			}
			return fmt.Errorf("read exec frame: %w", err)
		}
		switch f.Type {
		case "stdout":
			b, err := f.DecodeData()
			if err != nil {
				return err
			}
			_, _ = stdout.Write(b)
		case "stderr":
			b, err := f.DecodeData()
			if err != nil {
				return err
			}
			_, _ = stderr.Write(b)
		case "exit":
			if f.ExitCode == 0 {
				return nil
			}
			return exitCodeError{code: f.ExitCode}
		case "error":
			return errors.New("guest-exec error: " + f.Message)
		}
	}
}
