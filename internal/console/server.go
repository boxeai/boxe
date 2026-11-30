// Package console implements boxectl console (P7.1;
// docs/dev/design-decisions.md, "The console is a local web UI"): a local web
// UI served by the boxectl process on the user's own kubeconfig. It reads
// through informers held in the process, writes the objects a person would
// write with kubectl or boxectl, and follows the boxe components' decision
// events. It decides nothing; the API is docs/dev/contracts/console-api.md.
package console

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	cookieName  = "boxe_console"
	writeHeader = "X-Boxe-Console"
	maxBody     = 1 << 20
)

// newToken returns the per-run session token: 32 random bytes, base64url.
func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// guard wraps the API and the page with the checks that
// docs/dev/design-decisions.md ("The console is a local web UI") lists for
// a local server that holds the user's credentials:
//
//   - Host must be this server's own loopback address (DNS rebinding);
//   - every request but the launch URL needs the session cookie;
//   - every write needs X-Boxe-Console, which no cross-site form can send
//     and no cross-origin script can send without a CORS preflight this
//     server never answers.
type guard struct {
	token string
	// hosts are the Host values accepted: 127.0.0.1:<port> and
	// localhost:<port>.
	hosts map[string]bool
	next  http.Handler
}

func newGuard(token string, addr net.Addr, next http.Handler) *guard {
	port := ""
	if tcp, ok := addr.(*net.TCPAddr); ok {
		port = fmt.Sprint(tcp.Port)
	}
	return &guard{token: token, hosts: map[string]bool{"127.0.0.1:" + port: true, "localhost:" + port: true, "[::1]:" + port: true}, next: next}
}

func (g *guard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")

	if !g.hosts[r.Host] {
		http.Error(w, "boxectl console answers only on its own loopback address", http.StatusMisdirectedRequest)
		return
	}
	// The launch URL trades the token for the cookie, once, and drops it
	// from the address bar and history.
	if t := r.URL.Query().Get("t"); t != "" && r.URL.Path == "/" && r.Method == http.MethodGet {
		if !g.tokenOK(t) {
			http.Error(w, "this console link is from another run of boxectl console; open the one it printed last", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: g.token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	c, err := r.Cookie(cookieName)
	if err != nil || !g.tokenOK(c.Value) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeError(w, http.StatusUnauthorized, "ConsoleError", "no console session: open the link boxectl console printed", "")
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, "Open the link boxectl console printed in your terminal. It carries a one-time key for this run.\n")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get(writeHeader) != "1" {
		writeError(w, http.StatusForbidden, "ConsoleError", "writes must come from the console page", "")
		return
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	}
	g.next.ServeHTTP(w, r)
}

func (g *guard) tokenOK(t string) bool {
	return subtle.ConstantTimeCompare([]byte(t), []byte(g.token)) == 1
}

// spa serves the embedded page: files as they are, and index.html for any
// other path (the page routes on the hash).
func spa(files fs.FS) http.Handler {
	fileServer := http.FileServer(http.FS(files))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p != "" {
			if f, err := files.Open(p); err == nil {
				st, _ := f.Stat()
				_ = f.Close()
				if st != nil && !st.IsDir() {
					fileServer.ServeHTTP(w, r)
					return
				}
			}
		}
		index, err := fs.ReadFile(files, "index.html")
		if err != nil {
			http.Error(w, "the console page is not built in this boxectl (make console-ui)", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(index)
	})
}

// apiError is the error body in docs/dev/contracts/console-api.md.
type apiError struct {
	Error struct {
		Message string `json:"message"`
		Reason  string `json:"reason"`
		Field   string `json:"field,omitempty"`
	} `json:"error"`
}

func writeError(w http.ResponseWriter, code int, reason, message, field string) {
	var e apiError
	e.Error.Message, e.Error.Reason, e.Error.Field = message, reason, field
	writeJSON(w, code, e)
}

// writeKubeError answers with the API server's own refusal: its status code
// and reason, and msg (or the server's message) for a person.
func writeKubeError(w http.ResponseWriter, err error, msg string) {
	var st apierrors.APIStatus
	if errors.As(err, &st) {
		s := st.Status()
		code := int(s.Code)
		if code == 0 {
			code = http.StatusInternalServerError
		}
		if msg == "" {
			msg = s.Message
		}
		reason := string(s.Reason)
		if reason == "" || s.Reason == metav1.StatusReasonUnknown {
			reason = "ConsoleError"
		}
		writeError(w, code, reason, msg, "")
		return
	}
	if msg == "" {
		msg = err.Error()
	}
	writeError(w, http.StatusBadGateway, "ConsoleError", msg, "")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

// readJSON decodes a request body, refusing unknown fields at the top level
// of the console's own request types.
func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return fmt.Errorf("the request is larger than %d bytes", maxBody)
		}
		return fmt.Errorf("the request is not valid JSON: %v", err)
	}
	return nil
}
