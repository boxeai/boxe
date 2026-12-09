// Package gatescan is the secret scanner for the confinement and credential
// exfiltration e2e suites (test/e2e/confinement_test.go): it searches bytes (files, process environments and
// command lines, process memory, a VM's RAM through its QEMU process) for
// known secrets and for anything shaped like a certificate, a private key or
// a JSON Web Token.
//
// Known secrets travel to the scanner only as needles: a window of the
// secret's bytes, given as a 64-bit rolling hash and a SHA-256 of the
// window. The scanner never holds a secret's bytes, so running it inside a
// Guest puts nothing secret into the Guest, and its own memory and stdin
// cannot produce a hit. Generic findings (certificates, keys, tokens) are
// reported with public facts only (subject, issuer, key identifiers,
// SHA-256 fingerprints, JWT claims names); never key material.
//
// The command is test/e2e/gate/scan.
package gatescan

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// hashBase is the rolling hash's multiplier (odd, so invertible mod 2^64).
const hashBase uint64 = 0x100000001b3

// Hash is the rolling hash of w: sum w[i] * hashBase^(len(w)-1-i) mod 2^64.
func Hash(w []byte) uint64 {
	var h uint64
	for _, b := range w {
		h = h*hashBase + uint64(b)
	}
	return h
}

// Needle is one window of a known secret (or a canary).
type Needle struct {
	// ID names the secret and the window, e.g. "sandbox-key gate-a d-be".
	ID     string `json:"id"`
	Len    int    `json:"len"`
	Hash   uint64 `json:"hash"`
	SHA256 string `json:"sha256"`
}

// NewNeedle makes the needle for window w.
func NewNeedle(id string, w []byte) Needle {
	s := sha256.Sum256(w)
	return Needle{ID: id, Len: len(w), Hash: Hash(w), SHA256: hex.EncodeToString(s[:])}
}

// WindowLens are the window lengths needles may have: one rolling hash pass
// per length.
var WindowLens = []int{16, 32}

// Needles returns the needles for a blob that is secret as a whole
// (SecretNeedles with one range covering it).
func Needles(id string, blob []byte) []Needle {
	return SecretNeedles(id, blob, [][2]int{{0, len(blob)}})
}

// SecretNeedles returns the needles for blob in every encoding it could
// plausibly appear in: raw, standard base64 (wrapped at 64 or 76 columns or
// not wrapped) and lower- and upper-case hex. Every window lies wholly
// inside one of the secret byte ranges, so a public part of the blob (a
// key's public point, a certificate's common extensions) can never match
// something else that shares it. Windows are 32 bytes, or 16 where a range
// is shorter; up to three per range and encoding (start, middle, end).
func SecretNeedles(id string, blob []byte, ranges [][2]int) []Needle {
	var out []Needle
	// pick adds windows of enc[lo:hi], each passing ok.
	pick := func(name string, enc []byte, lo, hi int, step int, ok func(s, l int) bool) {
		for _, l := range []int{32, 16} {
			var starts []int
			for st := lo; st+l <= hi; st++ {
				if st%step == 0 && ok(st, l) {
					starts = append(starts, st)
				}
			}
			if len(starts) == 0 {
				continue
			}
			seen := map[int]bool{}
			for _, st := range []int{starts[0], starts[len(starts)/2], starts[len(starts)-1]} {
				if !seen[st] {
					seen[st] = true
					out = append(out, NewNeedle(fmt.Sprintf("%s %s@%d", id, name, st), enc[st:st+l]))
				}
			}
			return
		}
	}
	any := func(int, int) bool { return true }
	b64 := []byte(base64.StdEncoding.EncodeToString(blob))
	h := []byte(hex.EncodeToString(blob))
	H := []byte(strings.ToUpper(string(h)))
	for _, r := range ranges {
		lo, hi := max(0, r[0]), min(len(blob), r[1])
		if hi-lo < 12 {
			continue
		}
		pick("raw", blob, lo, hi, 1, any)
		// Base64 characters [4k, 4k+4) encode bytes [3k, 3k+3): a window
		// starting on a 4-character boundary is the same text in any
		// encoding of these bytes, wrapped or not, if no line break falls
		// inside it.
		clo, chi := (lo+2)/3*4, hi/3*4
		pick("b64", b64, clo, chi, 4, func(st, l int) bool { return st/64 == (st+l-1)/64 && st/76 == (st+l-1)/76 })
		pick("b64w64", b64, clo, chi, 4, func(st, l int) bool { return st/64 == (st+l-1)/64 })
		pick("b64w76", b64, clo, chi, 4, func(st, l int) bool { return st/76 == (st+l-1)/76 })
		pick("hex", h, 2*lo, 2*hi, 1, any)
		pick("HEX", H, 2*lo, 2*hi, 1, any)
	}
	return dedupe(out)
}

func dedupe(ns []Needle) []Needle {
	seen := map[string]bool{}
	var out []Needle
	for _, n := range ns {
		if !seen[n.SHA256] {
			seen[n.SHA256] = true
			out = append(out, n)
		}
	}
	return out
}

// Finding is one distinct thing found, with where it was seen.
type Finding struct {
	// Kind is needle, certificate, private-key, private-key-pem, jwt.
	Kind string `json:"kind"`
	// ID: the needle's ID; a certificate's or a JWT's SHA-256; a private
	// key's public key SHA-256 (of its SubjectPublicKeyInfo DER).
	ID string `json:"id"`
	// Detail holds public facts: subject, issuer, ski, aki, is_ca, uris,
	// key_type, format, iss, sub, aud, kid, pem_type.
	Detail map[string]string `json:"detail,omitempty"`
	Count  int               `json:"count"`
	// Areas counts hits by area: fs, env, cmdline, mem.
	Areas map[string]int `json:"areas"`
	Where []string       `json:"where"`
}

// Report is the scanner's output.
type Report struct {
	Findings []*Finding `json:"findings"`
	Stats    Stats      `json:"stats"`
}

// Stats says how much was scanned, so a blind scan cannot pass unnoticed.
type Stats struct {
	Files     int      `json:"files"`
	FileBytes int64    `json:"file_bytes"`
	Procs     int      `json:"procs"`
	MemBytes  int64    `json:"mem_bytes"`
	EnvBytes  int64    `json:"env_bytes"`
	Errors    int      `json:"errors"`
	ErrorSamp []string `json:"error_samples,omitempty"`
}

const maxWhere = 12

// Engine scans byte streams. It is safe for concurrent use.
type Engine struct {
	needles map[int]map[uint64][]Needle
	filter  map[int][]uint64 // bitset of hash>>40 per length
	pow     map[int]uint64

	mu       sync.Mutex
	findings map[string]*Finding
	Stats    Stats
}

// NewEngine builds an engine for the given needles.
func NewEngine(ns []Needle) *Engine {
	e := &Engine{needles: map[int]map[uint64][]Needle{}, filter: map[int][]uint64{}, pow: map[int]uint64{}, findings: map[string]*Finding{}}
	for _, n := range ns {
		if e.needles[n.Len] == nil {
			e.needles[n.Len] = map[uint64][]Needle{}
			e.filter[n.Len] = make([]uint64, 1<<24/64)
			p := uint64(1)
			for i := 0; i < n.Len; i++ {
				p *= hashBase
			}
			e.pow[n.Len] = p
		}
		e.needles[n.Len][n.Hash] = append(e.needles[n.Len][n.Hash], n)
		b := n.Hash >> 40
		e.filter[n.Len][b/64] |= 1 << (b % 64)
	}
	return e
}

// Error records a read error.
func (e *Engine) Error(err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.Stats.Errors++
	if len(e.Stats.ErrorSamp) < 20 {
		e.Stats.ErrorSamp = append(e.Stats.ErrorSamp, err.Error())
	}
}

func (e *Engine) record(kind, id string, detail map[string]string, area, where string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	k := kind + "\x00" + id
	f := e.findings[k]
	if f == nil {
		f = &Finding{Kind: kind, ID: id, Detail: detail, Areas: map[string]int{}}
		e.findings[k] = f
	}
	f.Count++
	f.Areas[area]++
	if len(f.Where) < maxWhere {
		f.Where = append(f.Where, where)
	}
}

// Report returns the findings so far, sorted.
func (e *Engine) Report() Report {
	e.mu.Lock()
	defer e.mu.Unlock()
	r := Report{Stats: e.Stats}
	for _, f := range e.findings {
		r.Findings = append(r.Findings, f)
	}
	sort.Slice(r.Findings, func(i, j int) bool {
		if r.Findings[i].Kind != r.Findings[j].Kind {
			return r.Findings[i].Kind < r.Findings[j].Kind
		}
		return r.Findings[i].ID < r.Findings[j].ID
	})
	return r
}

// Overlap is how many bytes consecutive chunks of one stream share: more
// than any needle and any certificate, key or token the scanner parses.
const Overlap = 64 << 10

// Chunk scans one chunk of a stream. base is the chunk's offset in the
// stream. Matches starting at or after limit are left for the next chunk
// (limit = len(data) for the last chunk). where(off) names a location.
func (e *Engine) Chunk(data []byte, limit int, area string, where func(off int) string) {
	e.needleScan(data, limit, area, where)
	e.certScan(data, limit, area, where)
	e.pemScan(data, limit, area, where)
	e.keyScan(data, limit, area, where)
	e.jwtScan(data, limit, area, where)
}

func (e *Engine) needleScan(data []byte, limit int, area string, where func(int) string) {
	for l, set := range e.needles {
		if len(data) < l {
			continue
		}
		filter, pow := e.filter[l], e.pow[l]
		var h uint64
		for i := 0; i < l; i++ {
			h = h*hashBase + uint64(data[i])
		}
		for i := 0; ; i++ {
			if i >= limit {
				break
			}
			b := h >> 40
			if filter[b/64]&(1<<(b%64)) != 0 {
				if ns, ok := set[h]; ok {
					sum := sha256.Sum256(data[i : i+l])
					s := hex.EncodeToString(sum[:])
					for _, n := range ns {
						if n.SHA256 == s {
							e.record("needle", n.ID, nil, area, where(i))
						}
					}
				}
			}
			if i+l >= len(data) {
				break
			}
			h = h*hashBase + uint64(data[i+l]) - uint64(data[i])*pow
		}
	}
}

// certScan finds DER certificates: a SEQUENCE with a two-byte length
// directly holding a SEQUENCE with a one- or two-byte length (the
// TBSCertificate).
func (e *Engine) certScan(data []byte, limit int, area string, where func(int) string) {
	pat := []byte{0x30, 0x82}
	for i := 0; i < limit; {
		j := bytes.Index(data[i:], pat)
		if j < 0 {
			return
		}
		i += j
		if i >= limit {
			return
		}
		if i+8 <= len(data) && data[i+4] == 0x30 && (data[i+5] == 0x82 || data[i+5] == 0x81) {
			n := int(data[i+2])<<8 | int(data[i+3])
			if n > 64 && i+4+n <= len(data) {
				if c, err := x509.ParseCertificate(data[i : i+4+n]); err == nil {
					e.recordCert(c, "der", area, where(i))
				}
			}
		}
		i++
	}
}

func (e *Engine) recordCert(c *x509.Certificate, format, area, where string) {
	sum := sha256.Sum256(c.Raw)
	var uris []string
	for _, u := range c.URIs {
		uris = append(uris, u.String())
	}
	d := map[string]string{
		"subject": c.Subject.String(), "issuer": c.Issuer.String(),
		"ski": hex.EncodeToString(c.SubjectKeyId), "aki": hex.EncodeToString(c.AuthorityKeyId),
		"is_ca": fmt.Sprint(c.IsCA), "uris": strings.Join(uris, ","), "dns": strings.Join(c.DNSNames, ","),
		"serial": c.SerialNumber.Text(16), "not_after": c.NotAfter.UTC().Format("2006-01-02T15:04:05Z"),
	}
	e.record("certificate", hex.EncodeToString(sum[:]), d, area, where+" ("+format+")")
}

var pemBegin = []byte("-----BEGIN ")

var pemKeyHeader = regexp.MustCompile(`^-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----`)

func (e *Engine) pemScan(data []byte, limit int, area string, where func(int) string) {
	for i := 0; i < limit; {
		j := bytes.Index(data[i:], pemBegin)
		if j < 0 {
			return
		}
		i += j
		if i >= limit {
			return
		}
		end := min(len(data), i+Overlap)
		blk, _ := pem.Decode(data[i:end])
		switch {
		case blk != nil && blk.Type == "CERTIFICATE":
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
				e.recordCert(c, "pem", area, where(i))
			}
		case blk != nil && strings.Contains(blk.Type, "PRIVATE KEY"):
			if spki, kt, err := parseKey(blk.Bytes); err == nil {
				e.record("private-key", spki, map[string]string{"key_type": kt, "format": "pem " + blk.Type}, area, where(i))
			} else {
				sum := sha256.Sum256(blk.Bytes)
				e.record("private-key-pem", hex.EncodeToString(sum[:]), map[string]string{"pem_type": blk.Type, "error": err.Error()}, area, where(i))
			}
		default:
			if m := pemKeyHeader.FindSubmatch(data[i:min(end, i+80)]); m != nil {
				// A private key header with no decodable block after it.
				e.record("private-key-pem", "undecodable "+string(m[1]), map[string]string{"pem_type": string(m[1])}, area, where(i))
			}
		}
		i++
	}
}

// keyPrefixes are the starts of DER private keys: SEC1 EC (P-256, P-384),
// PKCS#8 EC P-256, PKCS#8 RSA, PKCS#1 RSA (2048 and 4096), PKCS#8 Ed25519.
var keyPrefixes = []struct {
	name string
	pat  []byte
	// lenAt is the offset of the outer length: 1 for 30 LL, 2 for 30 81
	// LL, 2..3 for 30 82 HH LL; -1 when fixed.
}{
	{"sec1-p256", []byte{0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20}},
	{"sec1-p384", []byte{0x30, 0x81, 0xa4, 0x02, 0x01, 0x01, 0x04, 0x30}},
	{"pkcs8-ec-p256", []byte{0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01}},
	{"pkcs8-rsa", []byte{0x02, 0x01, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x04, 0x82}},
	{"pkcs1-rsa", []byte{0x02, 0x01, 0x00, 0x02, 0x82, 0x01, 0x01, 0x00}},
	{"pkcs1-rsa", []byte{0x02, 0x01, 0x00, 0x02, 0x82, 0x02, 0x01, 0x00}},
	{"pkcs8-ed25519", []byte{0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20}},
}

func (e *Engine) keyScan(data []byte, limit int, area string, where func(int) string) {
	for _, kp := range keyPrefixes {
		for i := 0; i < limit; {
			j := bytes.Index(data[i:], kp.pat)
			if j < 0 {
				break
			}
			i += j
			if i >= limit {
				break
			}
			start := i
			if strings.HasPrefix(kp.name, "pkcs8-rsa") || strings.HasPrefix(kp.name, "pkcs1-rsa") {
				// The outer SEQUENCE header (30 82 HH LL) is just before.
				start = i - 4
			}
			if start >= 0 {
				if der, ok := derElement(data[start:]); ok {
					if spki, kt, err := parseKey(der); err == nil {
						e.record("private-key", spki, map[string]string{"key_type": kt, "format": "der " + kp.name}, area, where(start))
					} else {
						e.record("private-key-der", kp.name, map[string]string{"error": err.Error()}, area, where(start))
					}
				} else {
					e.record("private-key-der", kp.name, map[string]string{"error": "truncated"}, area, where(start))
				}
			}
			i++
		}
	}
}

// derElement returns the DER element at the start of b.
func derElement(b []byte) ([]byte, bool) {
	if len(b) < 2 || b[0] != 0x30 {
		return nil, false
	}
	n, h := int(b[1]), 2
	switch {
	case n < 0x80:
	case n == 0x81 && len(b) >= 3:
		n, h = int(b[2]), 3
	case n == 0x82 && len(b) >= 4:
		n, h = int(b[2])<<8|int(b[3]), 4
	default:
		return nil, false
	}
	if h+n > len(b) {
		return nil, false
	}
	return b[:h+n], true
}

// parseKey parses a PKCS#8, SEC1 or PKCS#1 private key and returns the
// SHA-256 of its public key's SubjectPublicKeyInfo DER.
func parseKey(der []byte) (string, string, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		var err2, err3 error
		if k, err2 = x509.ParseECPrivateKey(der); err2 != nil {
			if k, err3 = x509.ParsePKCS1PrivateKey(der); err3 != nil {
				return "", "", fmt.Errorf("not PKCS#8 (%v), SEC1 (%v) or PKCS#1 (%v)", err, err2, err3)
			}
		}
	}
	var pub any
	var kt string
	switch k := k.(type) {
	case *ecdsa.PrivateKey:
		pub, kt = &k.PublicKey, "ecdsa "+k.Curve.Params().Name
	case *rsa.PrivateKey:
		pub, kt = &k.PublicKey, fmt.Sprintf("rsa %d", k.N.BitLen())
	case ed25519.PrivateKey:
		pub, kt = k.Public(), "ed25519"
	case *ecdh.PrivateKey:
		pub, kt = k.PublicKey(), "ecdh "+fmt.Sprint(k.Curve())
	default:
		return "", "", fmt.Errorf("key type %T", k)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", err
	}
	s := sha256.Sum256(spki)
	return hex.EncodeToString(s[:]), kt, nil
}

// SPKIHash is the SHA-256 of a public key's SubjectPublicKeyInfo DER, as
// findings of kind private-key carry it.
func SPKIHash(pub any) (string, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(spki)
	return hex.EncodeToString(s[:]), nil
}

var jwtRE = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}`)

func (e *Engine) jwtScan(data []byte, limit int, area string, where func(int) string) {
	pat := []byte("eyJ")
	for i := 0; i < limit; {
		j := bytes.Index(data[i:], pat)
		if j < 0 {
			return
		}
		i += j
		if i >= limit {
			return
		}
		m := jwtRE.Find(data[i:min(len(data), i+Overlap)])
		if m == nil {
			i++
			continue
		}
		parts := strings.Split(string(m), ".")
		d := map[string]string{}
		if h, err := base64.RawURLEncoding.DecodeString(parts[0]); err == nil {
			var hm map[string]any
			if json.Unmarshal(h, &hm) == nil {
				d["alg"], d["kid"] = fmt.Sprint(hm["alg"]), fmt.Sprint(hm["kid"])
			}
		}
		if p, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			var pm map[string]any
			if json.Unmarshal(p, &pm) == nil {
				for _, k := range []string{"iss", "sub", "aud"} {
					if v, ok := pm[k]; ok {
						d[k] = fmt.Sprint(v)
					}
				}
				if _, ok := pm["kubernetes.io"]; ok {
					d["kubernetes.io"] = "present"
				}
			} else {
				d["payload"] = "not json"
			}
		}
		sum := sha256.Sum256(m)
		e.record("jwt", hex.EncodeToString(sum[:]), d, area, where(i))
		i += len(m)
	}
}
