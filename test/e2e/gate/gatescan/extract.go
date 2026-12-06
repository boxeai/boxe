package gatescan

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/x509"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
)

// Held is what Extract found in a process: the Sandbox Certificates whose
// URI SAN starts with the prefix, and the private keys of those
// certificates. It is test-side only (the node's root reading boxe-node's
// memory); it never goes to a Guest.
type Held struct {
	Certs []HeldCert `json:"certs"`
	Keys  []HeldKey  `json:"keys"`
	// Scanned is how many bytes of memory were read.
	Scanned int64 `json:"scanned"`
}

// HeldCert is one certificate.
type HeldCert struct {
	DER []byte `json:"der"`
	URI string `json:"uri"`
}

// HeldKey is one ECDSA P-256 private scalar, big-endian, and the SHA-256 of
// its certificate's SubjectPublicKeyInfo.
type HeldKey struct {
	D    []byte `json:"d"`
	SPKI string `json:"spki"`
	// Order is how it sat in memory: "be" (as bytes) or "le" (as a
	// little-endian big.Int).
	Order string `json:"order"`
}

// Extract reads every readable mapping of pid, finds the certificates whose
// URI SAN starts with uriPrefix, and searches the same memory for their
// ECDSA P-256 private scalars (as 32 big-endian bytes, or as little-endian
// 64-bit words, at 8-byte alignment).
func Extract(pid int, uriPrefix string) (*Held, error) {
	regs, err := Maps(pid)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var mem [][]byte
	held := &Held{}
	for _, r := range regs {
		if r.Perms[0] != 'r' || strings.HasPrefix(r.Path, "[vvar") || r.Path == "[vsyscall]" {
			continue
		}
		buf := make([]byte, r.End-r.Start)
		n, _ := f.ReadAt(buf, int64(r.Start))
		mem = append(mem, buf[:n])
		held.Scanned += int64(n)
	}
	seen := map[string]bool{}
	want := map[[32]byte]string{} // X coordinate -> SPKI hash
	for _, b := range mem {
		for i := 0; ; i++ {
			j := bytes.Index(b[i:], []byte{0x30, 0x82})
			if j < 0 {
				break
			}
			i += j
			if i+8 > len(b) || b[i+4] != 0x30 || (b[i+5] != 0x82 && b[i+5] != 0x81) {
				continue
			}
			n := int(b[i+2])<<8 | int(b[i+3])
			if i+4+n > len(b) {
				continue
			}
			c, err := x509.ParseCertificate(b[i : i+4+n])
			if err != nil || seen[string(c.Raw)] {
				continue
			}
			for _, u := range c.URIs {
				if strings.HasPrefix(u.String(), uriPrefix) {
					seen[string(c.Raw)] = true
					held.Certs = append(held.Certs, HeldCert{DER: bytes.Clone(c.Raw), URI: u.String()})
					// A P-256 key's uncompressed encoding is 0x04 || X || Y.
					if pk, ok := c.PublicKey.(*ecdsa.PublicKey); ok {
						if raw, err := pk.Bytes(); err == nil && len(raw) == 65 {
							var x [32]byte
							copy(x[:], raw[1:33])
							want[x], _ = SPKIHash(pk)
						}
					}
					break
				}
			}
		}
	}
	if len(want) == 0 {
		return held, nil
	}
	var mu sync.Mutex
	found := map[string]bool{}
	var wg sync.WaitGroup
	work := make(chan []byte)
	for w := 0; w < runtime.NumCPU(); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for b := range work {
				for i := 0; i+32 <= len(b); i += 8 {
					w := b[i : i+32]
					if !scalarLike(w) {
						continue
					}
					for _, order := range []string{"be", "le"} {
						d := w
						if order == "le" {
							d = reverse(w)
						}
						k, err := ecdh.P256().NewPrivateKey(d)
						if err != nil {
							continue
						}
						var x [32]byte
						copy(x[:], k.PublicKey().Bytes()[1:33])
						if spki, ok := want[x]; ok {
							mu.Lock()
							if !found[spki] {
								found[spki] = true
								held.Keys = append(held.Keys, HeldKey{D: bytes.Clone(d), SPKI: spki, Order: order})
							}
							mu.Unlock()
						}
					}
				}
			}
		}()
	}
	for _, b := range mem {
		for off := 0; off < len(b); off += 1 << 20 {
			work <- b[off:min(len(b), off+1<<20+32)]
		}
	}
	close(work)
	wg.Wait()
	return held, nil
}

// scalarLike rejects windows that cannot be a random 256-bit scalar: more
// than four zero bytes, or a 64-bit word that looks like a small integer or
// a pointer (its two top bytes zero, in either byte order).
func scalarLike(w []byte) bool {
	z := 0
	for _, c := range w {
		if c == 0 {
			z++
		}
	}
	if z > 4 {
		return false
	}
	for i := 0; i < 32; i += 8 {
		if (w[i] == 0 && w[i+1] == 0) || (w[i+6] == 0 && w[i+7] == 0) {
			return false
		}
	}
	return true
}

func reverse(b []byte) []byte {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return r
}
