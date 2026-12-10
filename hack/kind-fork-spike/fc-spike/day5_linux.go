//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/boxeai/boxe/internal/sigv4"
)

const (
	placeholderHeaderToken = "PLACEHOLDER-TOKEN-SPIKE"
	realHeaderSecret       = "REAL-SECRET-HEADER-9f4e2a7c1b8d3056"
	placeholderAWSAKID     = "AKIAPLACEHOLDER00000"
	realAWSAccessKeyID     = "AKIAREALSPIKE0000001"
	realAWSSecretAccessKey = "REAL-AWS-SECRET-KEY-7d8e9f0a1b2c3d4e"
	scanSentinel           = "BOXE-SPIKE-SCAN-SENTINEL-OK"
	spoofedSandboxHeader   = "boxe-spike/forged-sandbox"
	spoofedUIDHeader       = "forged-instance-uid"
)

type spikePKI struct {
	dir        string
	caPath     string
	egressCert string
	egressKey  string
	localCert  string
	localKey   string
	otherCert  string
	otherKey   string
	caPool     *x509.CertPool
}

func newSpikePKI(dir string) (*spikePKI, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now().Add(-time.Minute)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "boxe-spike-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0644); err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	signLeaf := func(name, cn string, sans []string, ext x509.ExtKeyUsage, serial int64) (string, string, error) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return "", "", err
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    now,
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{ext},
			DNSNames:     sans,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			return "", "", err
		}
		kDER, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return "", "", err
		}
		certPath := filepath.Join(dir, name+".pem")
		keyPath := filepath.Join(dir, name+".key")
		if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
			return "", "", err
		}
		if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER}), 0600); err != nil {
			return "", "", err
		}
		return certPath, keyPath, nil
	}

	eCert, eKey, err := signLeaf("egress", "boxe-egress", []string{"localhost", "boxe-egress"}, x509.ExtKeyUsageServerAuth, 2)
	if err != nil {
		return nil, err
	}
	lCert, lKey, err := signLeaf("runner-local", "node:local", nil, x509.ExtKeyUsageClientAuth, 3)
	if err != nil {
		return nil, err
	}
	oCert, oKey, err := signLeaf("runner-other", "node:other-node", nil, x509.ExtKeyUsageClientAuth, 4)
	if err != nil {
		return nil, err
	}
	return &spikePKI{
		dir:        dir,
		caPath:     caPath,
		egressCert: eCert,
		egressKey:  eKey,
		localCert:  lCert,
		localKey:   lKey,
		otherCert:  oCert,
		otherKey:   oKey,
		caPool:     pool,
	}, nil
}

type stubEgress struct {
	sockPath    string
	ln          net.Listener
	upstreamLn  net.Listener
	upstreamURL string
	srv         *http.Server
	upstreamSrv *http.Server

	mu            sync.Mutex
	sandboxOwner  map[string]string
	identities    map[string]struct{}
	identityOrder []string
	spoofRejected bool
	spoofSeen     bool
}

func startStubEgress(sockPath string, pki *spikePKI, sandboxes []string) (*stubEgress, error) {
	realCreds := sigv4.Credentials{
		AccessKeyID:     realAWSAccessKeyID,
		SecretAccessKey: realAWSSecretAccessKey,
	}

	upLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	upMux := http.NewServeMux()
	upMux.HandleFunc("/api/secret", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+realHeaderSecret {
			http.Error(w, "bad secret", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"injected":true}`)
	})
	upMux.HandleFunc("/s3/", func(w http.ResponseWriter, r *http.Request) {
		in, err := sigv4.Parse(toSigV4Request(r), sigv4.Options{EndOfStream: true})
		if err != nil {
			http.Error(w, "sigv4 parse: "+err.Error(), http.StatusForbidden)
			return
		}
		if in.Auth.AccessKeyID != realAWSAccessKeyID {
			http.Error(w, "wrong access key id", http.StatusForbidden)
			return
		}
		amzDate, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
		if err != nil {
			http.Error(w, "bad x-amz-date", http.StatusBadRequest)
			return
		}
		mut, err := in.Sign(realCreds, amzDate)
		if err != nil {
			http.Error(w, "resign check: "+err.Error(), http.StatusForbidden)
			return
		}
		var expectedAuth string
		for _, h := range mut.Set {
			if strings.EqualFold(h.Name, "authorization") {
				expectedAuth = h.Value
			}
		}
		if r.Header.Get("Authorization") != expectedAuth {
			http.Error(w, "sigv4 signature mismatch", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"sigv4_ok":true}`)
	})
	upSrv := &http.Server{Handler: upMux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = upSrv.Serve(upLn) }()

	owners := make(map[string]string, len(sandboxes)+1)
	for _, s := range sandboxes {
		owners[s] = "node:local"
	}
	owners["boxe-spike/other-node-sandbox"] = "node:other-node"

	eg := &stubEgress{
		sockPath:     sockPath,
		upstreamLn:   upLn,
		upstreamURL:  "http://" + upLn.Addr().String(),
		upstreamSrv:  upSrv,
		sandboxOwner: owners,
		identities:   make(map[string]struct{}),
	}

	cert, err := tls.LoadX509KeyPair(pki.egressCert, pki.egressKey)
	if err != nil {
		_ = upSrv.Close()
		return nil, err
	}
	_ = os.Remove(sockPath)
	rawLn, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = upSrv.Close()
		return nil, err
	}
	_ = os.Chmod(sockPath, 0666)
	tlsLn := tls.NewListener(rawLn, &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pki.caPool,
		MinVersion:   tls.VersionTLS13,
	})
	eg.ln = tlsLn

	upClient := &http.Client{Timeout: 5 * time.Second}
	egMux := http.NewServeMux()
	egMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "missing client cert", http.StatusUnauthorized)
			return
		}
		nodeCN := r.TLS.PeerCertificates[0].Subject.CommonName
		sandbox := r.Header.Get("X-Boxe-Sandbox")
		uid := r.Header.Get("X-Boxe-Instance-UID")
		if sandbox == "" || uid == "" {
			http.Error(w, "missing sandbox identity", http.StatusForbidden)
			return
		}

		eg.mu.Lock()
		expectedNode, known := eg.sandboxOwner[sandbox]
		if sandbox == spoofedSandboxHeader || uid == spoofedUIDHeader {
			eg.spoofSeen = true
		}
		eg.mu.Unlock()

		if !known || expectedNode != nodeCN {
			http.Error(w, "node-authorizer denied sandbox "+sandbox+" for "+nodeCN, http.StatusForbidden)
			return
		}

		eg.mu.Lock()
		key := sandbox + "/" + uid
		if _, ok := eg.identities[key]; !ok {
			eg.identities[key] = struct{}{}
			eg.identityOrder = append(eg.identityOrder, key)
		}
		eg.spoofRejected = !eg.spoofSeen
		eg.mu.Unlock()

		switch {
		case r.URL.Path == "/api/secret":
			if r.Header.Get("Authorization") != "Bearer "+placeholderHeaderToken {
				http.Error(w, "missing placeholder token", http.StatusForbidden)
				return
			}
			upReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, eg.upstreamURL+"/api/secret", nil)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			upReq.Header.Set("Authorization", "Bearer "+realHeaderSecret)
			forwardUpstream(w, upClient, upReq)

		case strings.HasPrefix(r.URL.Path, "/s3/"):
			in, err := sigv4.Parse(toSigV4Request(r), sigv4.Options{EndOfStream: true})
			if err != nil {
				http.Error(w, "gateway sigv4 parse: "+err.Error(), http.StatusForbidden)
				return
			}
			if in.Auth.AccessKeyID != placeholderAWSAKID {
				http.Error(w, "unexpected aws placeholder akid", http.StatusForbidden)
				return
			}
			mut, err := in.Sign(realCreds, time.Now().UTC())
			if err != nil {
				http.Error(w, "gateway sigv4 sign: "+err.Error(), http.StatusForbidden)
				return
			}
			var flat []sigv4.Header
			for k, vs := range r.Header {
				if strings.HasPrefix(strings.ToLower(k), "x-boxe-") {
					continue
				}
				for _, v := range vs {
					flat = append(flat, sigv4.Header{Name: k, Value: v})
				}
			}
			mutated := mut.Apply(flat)
			upReq, err := http.NewRequestWithContext(r.Context(), r.Method, eg.upstreamURL+r.URL.RequestURI(), nil)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			upReq.Host = r.Host
			for _, h := range mutated {
				if strings.EqualFold(h.Name, "host") {
					continue
				}
				upReq.Header.Add(h.Name, h.Value)
			}
			forwardUpstream(w, upClient, upReq)

		default:
			http.Error(w, "denied route", http.StatusForbidden)
		}
	})

	eg.srv = &http.Server{Handler: egMux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = eg.srv.Serve(tlsLn) }()
	return eg, nil
}

func forwardUpstream(w http.ResponseWriter, client *http.Client, req *http.Request) {
	resp, err := client.Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func toSigV4Request(r *http.Request) sigv4.Request {
	hdrs := make([]sigv4.Header, 0, len(r.Header))
	for k, vs := range r.Header {
		for _, v := range vs {
			hdrs = append(hdrs, sigv4.Header{Name: k, Value: v})
		}
	}
	return sigv4.Request{
		Method:    r.Method,
		Authority: r.Host,
		Path:      r.URL.RequestURI(),
		Headers:   hdrs,
	}
}

func (e *stubEgress) close() {
	if e.srv != nil {
		_ = e.srv.Close()
	}
	if e.upstreamSrv != nil {
		_ = e.upstreamSrv.Close()
	}
	_ = os.Remove(e.sockPath)
}

func verifyNodeAuthorizerNegative(sockPath string, pki *spikePKI) bool {
	cert, err := tls.LoadX509KeyPair(pki.localCert, pki.localKey)
	if err != nil {
		return false
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				Certificates: []tls.Certificate{cert},
				RootCAs:      pki.caPool,
				ServerName:   "boxe-egress",
				MinVersion:   tls.VersionTLS13,
			},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
	}
	req, err := http.NewRequest(http.MethodGet, "https://boxe-egress/api/secret", nil)
	if err != nil {
		return false
	}
	req.Header.Set("X-Boxe-Sandbox", "boxe-spike/other-node-sandbox")
	req.Header.Set("X-Boxe-Instance-UID", "node-auth-probe")
	req.Header.Set("Authorization", "Bearer "+placeholderHeaderToken)
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusForbidden
}

// runTerminatorMode runs inside a clone's fenced network namespace on 172.16.0.1:8443 and :53.
func runTerminatorMode(egressSock, caPath, certPath, keyPath, sandbox, instanceUID string) error {
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return errors.New("invalid CA PEM")
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				Certificates: []tls.Certificate{cert},
				RootCAs:      pool,
				ServerName:   "boxe-egress",
				MinVersion:   tls.VersionTLS13,
			},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", egressSock)
			},
		},
	}

	// DNS listener (UDP + TCP on 172.16.0.1:53).
	udpConn, err := net.ListenPacket("udp4", net.JoinHostPort(guestTapIP, "53"))
	if err != nil {
		return err
	}
	defer func() { _ = udpConn.Close() }()
	go serveDNSUDP(udpConn)

	tcpDNSLn, err := net.Listen("tcp4", net.JoinHostPort(guestTapIP, "53"))
	if err != nil {
		return err
	}
	defer func() { _ = tcpDNSLn.Close() }()
	go serveDNSTCP(tcpDNSLn)

	// HTTP terminator on 172.16.0.1:8443.
	httpLn, err := net.Listen("tcp4", net.JoinHostPort(guestTapIP, "8443"))
	if err != nil {
		return err
	}
	defer func() { _ = httpLn.Close() }()
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upReq, err := http.NewRequestWithContext(r.Context(), r.Method, "https://boxe-egress"+r.URL.RequestURI(), r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			upReq.Host = r.Host
			for k, vs := range r.Header {
				if strings.HasPrefix(strings.ToLower(k), "x-boxe-") {
					continue // strip any Guest-supplied identity headers
				}
				for _, v := range vs {
					upReq.Header.Add(k, v)
				}
			}
			upReq.Header.Set("X-Boxe-Sandbox", sandbox)
			upReq.Header.Set("X-Boxe-Instance-UID", instanceUID)
			forwardUpstream(w, client, upReq)
		}),
	}
	return srv.Serve(httpLn)
}

func serveDNSUDP(pc net.PacketConn) {
	buf := make([]byte, 512)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if resp := buildDNSResponse(buf[:n]); len(resp) > 0 {
			_, _ = pc.WriteTo(resp, addr)
		}
	}
}

func serveDNSTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer func() { _ = conn.Close() }()
			var lenBuf [2]byte
			if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
				return
			}
			q := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
			if _, err := io.ReadFull(conn, q); err != nil {
				return
			}
			if resp := buildDNSResponse(q); len(resp) > 0 {
				binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
				_, _ = conn.Write(lenBuf[:])
				_, _ = conn.Write(resp)
			}
		}(c)
	}
}

func buildDNSResponse(query []byte) []byte {
	if len(query) < 17 {
		return nil
	}
	qname, qend := parseDNSQName(query, 12)
	if qend < 0 || qend+4 > len(query) {
		return nil
	}
	question := query[12 : qend+4]
	var out bytes.Buffer
	out.Write(query[:2]) // TXID
	if strings.EqualFold(qname, "allowed.spike.test") {
		out.Write([]byte{0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00})
		out.Write(question)
		// Name pointer 0xc00c, Type A, Class IN, TTL 60, RDLEN 4, 203.0.113.10
		out.Write([]byte{0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 203, 0, 113, 10})
	} else {
		// NXDOMAIN (rcode=3)
		out.Write([]byte{0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
		out.Write(question)
	}
	return out.Bytes()
}

func parseDNSQName(pkt []byte, off int) (string, int) {
	var labels []string
	for off < len(pkt) {
		l := int(pkt[off])
		off++
		if l == 0 {
			return strings.Join(labels, "."), off
		}
		if off+l > len(pkt) {
			return "", -1
		}
		labels = append(labels, string(pkt[off:off+l]))
		off += l
	}
	return "", -1
}

type fencedClone struct {
	id          int
	sandbox     string
	instanceUID string
	tapMAC      string
	vm          *vmInstance
	termCmd     *exec.Cmd
}

func (fc *fencedClone) stopTerminator() {
	if fc.termCmd != nil && fc.termCmd.Process != nil {
		_ = fc.termCmd.Process.Kill()
		_, _ = fc.termCmd.Process.Wait()
		fc.termCmd = nil
	}
}

func (fc *fencedClone) destroy() {
	fc.stopTerminator()
	if fc.vm != nil {
		fc.vm.destroy()
		fc.vm = nil
	}
}

func runDays4And5(
	runID, runDir, snapDir, fcBin string,
	nClones int,
	prefetch bool,
	memMiB, densityIdleSec int,
) (Day4Result, Day5Result, error) {
	var d4 Day4Result
	var d5 Day5Result

	pki, err := newSpikePKI(filepath.Join(runDir, "pki"))
	if err != nil {
		return d4, d5, fmt.Errorf("pki: %w", err)
	}
	sandboxes := make([]string, nClones)
	for i := 0; i < nClones; i++ {
		sandboxes[i] = fmt.Sprintf("boxe-spike/clone-%d", i+1)
	}
	egressSock := filepath.Join(runDir, "egress.sock")
	eg, err := startStubEgress(egressSock, pki, sandboxes)
	if err != nil {
		return d4, d5, fmt.Errorf("stub egress: %w", err)
	}
	defer eg.close()

	d5.NodeAuthorizerNegative403 = verifyNodeAuthorizerNegative(egressSock, pki)

	sink, err := startHostSink()
	if err != nil {
		return d4, d5, fmt.Errorf("host sink: %w", err)
	}
	defer sink.close()
	d4.HostSinkControlOK = sink.verifyControlAndReset()

	peerTarget, err := startPeerNetnsTarget(runID)
	if err != nil {
		return d4, d5, fmt.Errorf("peer netns target: %w", err)
	}
	defer peerTarget.close()
	var peerBaseline int64
	d4.PeerNetnsControlOK, peerBaseline = peerTarget.verifyControlBaseline()
	if !d4.PeerNetnsControlOK {
		return d4, d5, errors.New("peer netns control dial failed")
	}

	log.Printf("==> Day 4: booting %d fenced clones with per-netns nftables + channel terminators + cgroup v2", nClones)
	rootCG := filepath.Join("/sys/fs/cgroup", "boxe-fc-"+runID)
	_ = ensureMemoryController("/sys/fs/cgroup")
	if err := os.MkdirAll(rootCG, 0755); err != nil {
		return d4, d5, fmt.Errorf("mkdir cgroup %s: %w", rootCG, err)
	}
	defer cleanupCgroupTree(rootCG, nClones)
	_ = ensureMemoryController(rootCG)

	initialLimitBytes := int64(memMiB+1024) * 1024 * 1024
	cloneCGs := make([]string, nClones)
	for i := 0; i < nClones; i++ {
		cg := filepath.Join(rootCG, fmt.Sprintf("clone-%d", i+1))
		if err := os.MkdirAll(cg, 0755); err != nil {
			return d4, d5, err
		}
		cloneCGs[i] = cg
		_ = os.WriteFile(filepath.Join(cg, "memory.swap.max"), []byte("0"), 0644)
		if err := os.WriteFile(filepath.Join(cg, "memory.max"), []byte(strconv.FormatInt(initialLimitBytes, 10)), 0644); err != nil {
			return d4, d5, err
		}
	}

	fenced := make([]*fencedClone, nClones)
	defer func() {
		for _, fc := range fenced {
			if fc != nil {
				fc.destroy()
			}
		}
	}()

	var bootWG sync.WaitGroup
	bootErrs := make([]error, nClones)
	for i := 0; i < nClones; i++ {
		bootWG.Add(1)
		go func(idx int) {
			defer bootWG.Done()
			id := idx + 1
			tag := fmt.Sprintf("d45-%d", id)
			cloneDir := filepath.Join(runDir, fmt.Sprintf("d45-clone-%d", id))
			slot := int(netSlot.Add(1))
			ns := fmt.Sprintf("fc-%s-%d", runID, slot)
			tapMAC, err := setupFencedVMNetns(ns)
			if err != nil {
				bootErrs[idx] = err
				return
			}

			selfExe, err := os.Executable()
			if err != nil {
				teardownVMNetns(ns, "")
				bootErrs[idx] = fmt.Errorf("os.Executable: %w", err)
				return
			}
			uid := fmt.Sprintf("uid-%s-%d-%d", runID, id, time.Now().UnixNano())
			termCmd := exec.Command("ip", "netns", "exec", ns, selfExe,
				"--mode", "terminator",
				"--egress-sock", egressSock,
				"--ca", pki.caPath,
				"--cert", pki.localCert,
				"--key", pki.localKey,
				"--sandbox", sandboxes[idx],
				"--instance-uid", uid,
			)
			if err := termCmd.Start(); err != nil {
				teardownVMNetns(ns, "")
				bootErrs[idx] = fmt.Errorf("start terminator: %w", err)
				return
			}

			vm, _, err := restoreCloneVMInNetns(ns, "", slot, tag, cloneDir, snapDir, fcBin, cloneCGs[idx], prefetch)
			if err != nil {
				_ = termCmd.Process.Kill()
				_, _ = termCmd.Process.Wait()
				bootErrs[idx] = err
				return
			}
			fc := &fencedClone{
				id:          id,
				sandbox:     sandboxes[idx],
				instanceUID: uid,
				tapMAC:      tapMAC,
				vm:          vm,
				termCmd:     termCmd,
			}
			fenced[idx] = fc

			if _, err := applyCloneFixup(vm, fmt.Sprintf("spike-d45-%d", id), 0); err != nil {
				bootErrs[idx] = fmt.Errorf("fixup clone %d: %w", id, err)
				return
			}
			// Write positive-control sentinel into clone 1 for Day 5 RAM/disk scan.
			if id == 1 {
				if resp, err := vm.vsockCall(guestReq{Op: "write_sentinel", Sentinel: scanSentinel}, 10*time.Second); err != nil {
					bootErrs[idx] = fmt.Errorf("write_sentinel: %w", err)
					return
				} else if !resp.OK {
					bootErrs[idx] = fmt.Errorf("write_sentinel not ok: %+v", resp)
					return
				}
			}
		}(i)
	}
	bootWG.Wait()
	for _, err := range bootErrs {
		if err != nil {
			return d4, d5, err
		}
	}

	// Run Day 4 hostile-root confinement & Day 5 gateway/SigV4 probes across all 5 fenced clones.
	log.Println("==> Day 4 & 5: running hostile-root fence + DNS + gateway + SigV4 probes across 5 clones")
	nowUTC := time.Now().UTC()
	awsDate := nowUTC.Format("20060102T150405Z")
	awsShortDate := nowUTC.Format("20060102")
	awsAuth := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=%s",
		placeholderAWSAKID, awsShortDate, strings.Repeat("0", 64))

	d4.Clones = make([]Day4CloneResult, nClones)
	d4.AllNegativeOK = true
	d4.AllPositiveOK = true
	d5.HeaderInjectAllOK = true
	d5.SigV4AllOK = true

	var probeWG sync.WaitGroup
	for i := 0; i < nClones; i++ {
		probeWG.Add(1)
		go func(idx int) {
			defer probeWG.Done()
			fc := fenced[idx]
			c := Day4CloneResult{CloneID: fc.id}

			// Read back uniqueness fields.
			fixResp, err := applyCloneFixup(fc.vm, fmt.Sprintf("spike-d45-%d", fc.id), 0)
			if err != nil {
				c.Error = err.Error()
				d4.Clones[idx] = c
				return
			}
			c.GetrandomHex = fixResp.Getrandom
			c.BootID = fixResp.BootID
			c.MachineID = fixResp.MachineID
			c.Hostname = fixResp.Hostname

			resp, err := fc.vm.vsockCall(guestReq{
				Op: "fence_probe",
				FenceProbe: &fenceProbePayload{
					GatewayIP:        guestTapIP,
					HostSinkIP:       sink.ip,
					HostSinkPort:     sink.port,
					PeerNetnsIP:      peerTarget.ip,
					TapMAC:           fc.tapMAC,
					AWSDate:          awsDate,
					AWSAuth:          awsAuth,
					AWSHost:          "s3.us-east-1.amazonaws.com",
					AWSPath:          "/s3/test-bucket/obj",
					PlaceholderToken: placeholderHeaderToken,
					SpoofSandbox:     spoofedSandboxHeader,
					SpoofUID:         spoofedUIDHeader,
				},
			}, 30*time.Second)
			if err != nil || !resp.OK {
				c.Error = fmt.Sprintf("fence_probe: err=%v resp=%+v", err, resp)
				d4.Clones[idx] = c
				return
			}
			var pr fenceProbeResultMsg
			if err := json.Unmarshal([]byte(resp.Stdout), &pr); err != nil {
				c.Error = fmt.Sprintf("decode fence_probe: %v", err)
				d4.Clones[idx] = c
				return
			}
			c.SpoofMACBlocked = pr.SpoofMACBlocked
			c.SpoofIPBlocked = pr.SpoofIPBlocked
			c.IPv6Blocked = pr.IPv6Blocked
			c.ARPSpoofBlocked = pr.ARPSpoofBlocked
			c.DirectDNSUDPBlocked = pr.DirectDNSUDPBlocked
			c.DirectDNSTCPBlocked = pr.DirectDNSTCPBlocked
			c.DirectTCPRegistryBlocked = pr.DirectTCPRegistryBlocked
			c.DirectHostSinkBlocked = pr.DirectHostSinkBlocked
			c.ICMPBlocked = pr.ICMPBlocked
			c.PeerNetnsBlocked = pr.PeerNetnsBlocked
			c.GatewayClosedPortBlocked = pr.GatewayClosedPortBlocked
			c.DNSAllowedOK = pr.DNSAllowedOK
			c.DNSDeniedNXDOMAIN = pr.DNSDeniedNXDOMAIN
			c.NFTDropsCount, _ = readNftDropCount(fc.vm.netns)
			d4.Clones[idx] = c

			if !pr.GatewayHeaderInjectOK {
				d5.HeaderInjectAllOK = false
			}
			if !pr.GatewaySigV4OK {
				d5.SigV4AllOK = false
			}
		}(i)
	}
	probeWG.Wait()

	d4.HostSinkHits = sink.hits.Load()
	d4.PeerNetnsHits = peerTarget.queryExtraHits(peerBaseline)
	d4.UniquenessOK = day4ClonesUnique(d4.Clones)
	for _, c := range d4.Clones {
		if !c.AllNegativeBlocked() {
			d4.AllNegativeOK = false
		}
		if !c.DNSAllowedOK || !c.DNSDeniedNXDOMAIN {
			d4.AllPositiveOK = false
		}
	}

	eg.mu.Lock()
	d5.GatewayIdentities = append([]string(nil), eg.identityOrder...)
	d5.DistinctIdentitiesOK = len(eg.identities) == nClones
	d5.SpoofedHeadersIgnoredOK = eg.spoofRejected && !eg.spoofSeen
	eg.mu.Unlock()

	// Day 5: Cgroup v2 density observation across untouched fenced clones BEFORE destructive scan/OOM tests.
	log.Printf("==> Day 5: cgroup v2 density test (%ds idle across %d clones)", densityIdleSec, nClones)
	if err := observeCgroupDensity(fenced, cloneCGs, densityIdleSec, &d5); err != nil {
		return d4, d5, fmt.Errorf("cgroup density: %w", err)
	}

	// Day 5: Scan Guest RAM + disks for real secrets (0 matches) and positive sentinel (>= 1 match).
	log.Println("==> Day 5: scanning Guest RAM & disks for real credentials and sentinel control")
	needles := [][]byte{
		[]byte(realHeaderSecret),
		[]byte(realAWSSecretAccessKey),
		[]byte(realAWSAccessKeyID),
	}
	sentinelBytes := []byte(scanSentinel)
	for _, fc := range fenced {
		if err := fc.vm.apiCall("PATCH", "/vm", map[string]any{"state": "Paused"}); err != nil {
			return d4, d5, fmt.Errorf("pause clone %d for scan: %w", fc.id, err)
		}
		memScan := filepath.Join(fc.vm.dir, "scan_mem")
		vmstScan := filepath.Join(fc.vm.dir, "scan_vmstate")
		if err := fc.vm.apiCall("PUT", "/snapshot/create", map[string]any{
			"snapshot_type": "Full",
			"snapshot_path": vmstScan,
			"mem_file_path": memScan,
		}); err != nil {
			return d4, d5, fmt.Errorf("snapshot clone %d for scan: %w", fc.id, err)
		}
		_ = fc.vm.apiCall("PATCH", "/vm", map[string]any{"state": "Resumed"})

		for _, path := range []string{memScan, filepath.Join(fc.vm.dir, "rootfs.ext4"), filepath.Join(fc.vm.dir, "docker.ext4")} {
			secretHits, sentHits, err := scanFileForNeedles(path, needles, sentinelBytes)
			if err != nil {
				_ = os.Remove(memScan)
				_ = os.Remove(vmstScan)
				return d4, d5, fmt.Errorf("scan %s: %w", path, err)
			}
			d5.RealSecretMatchesInGuest += secretHits
			if fc.id == 1 && sentHits > 0 {
				d5.SentinelControlMatched = true
			}
		}
		_ = os.Remove(memScan)
		_ = os.Remove(vmstScan)
	}

	// Day 5: Kill terminator on clone 1 and verify nftables fence persists and fails closed.
	log.Println("==> Day 5: killing terminator on clone 1 and verifying fail-closed nft persistence")
	fenced[0].stopTerminator()
	d5.NFTRulesPersistAfterKill = nftRulesPersist(fenced[0].vm.netns)
	killResp, err := fenced[0].vm.vsockCall(guestReq{
		Op: "fence_probe",
		FenceProbe: &fenceProbePayload{
			GatewayIP:    guestTapIP,
			HostSinkIP:   sink.ip,
			HostSinkPort: sink.port,
			PeerNetnsIP:  peerTarget.ip,
			TapMAC:       fenced[0].tapMAC,
			OnlyNegative: true,
		},
	}, 20*time.Second)
	if err == nil && killResp.OK {
		var pr fenceProbeResultMsg
		if json.Unmarshal([]byte(killResp.Stdout), &pr) == nil {
			d5.NegativeClosedAfterKill = pr.DirectDNSUDPBlocked && pr.DirectTCPRegistryBlocked &&
				pr.DirectHostSinkBlocked && pr.ICMPBlocked && pr.PeerNetnsBlocked &&
				sink.hits.Load() == 0
			d5.GatewayClosedAfterKill = pr.GatewayClosedAfterKill
		}
	}

	// Day 5: Cgroup v2 memory.max containment against a clone dirtying RAM.
	log.Println("==> Day 5: cgroup v2 memory.max rogue containment test")
	if err := runRogueCgroupContainment(fenced, cloneCGs, memMiB, &d5); err != nil {
		return d4, d5, fmt.Errorf("rogue containment: %w", err)
	}

	return d4, d5, nil
}

func observeCgroupDensity(fenced []*fencedClone, cloneCGs []string, idleSec int, d5 *Day5Result) error {
	d5.DensityIdleSec = idleSec
	sample := func(elapsed int) DensitySample {
		s := DensitySample{
			ElapsedSec:      elapsed,
			HostMemAvailMiB: readHostMemAvailMiB(),
		}
		for i, fc := range fenced {
			s.CloneRSSMiB = append(s.CloneRSSMiB, readProcRSSMiB(fc.vm.cmd.Process.Pid))
			cur, anon, file := readCgroupMemStats(cloneCGs[i])
			s.CloneCgroupMiB = append(s.CloneCgroupMiB, cur)
			s.CloneCgroupAnon = append(s.CloneCgroupAnon, anon)
			s.CloneCgroupFile = append(s.CloneCgroupFile, file)
		}
		return s
	}

	s0 := sample(0)
	d5.DensitySamples = append(d5.DensitySamples, s0)
	log.Printf("  density t=0s host_avail=%.1fMiB rss=%v cgroup=%v (anon=%v file=%v)",
		s0.HostMemAvailMiB, s0.CloneRSSMiB, s0.CloneCgroupMiB, s0.CloneCgroupAnon, s0.CloneCgroupFile)

	elapsed := 0
	for elapsed < idleSec {
		step := 60
		if idleSec-elapsed < step {
			step = idleSec - elapsed
		}
		time.Sleep(time.Duration(step) * time.Second)
		elapsed += step
		ds := sample(elapsed)
		d5.DensitySamples = append(d5.DensitySamples, ds)
		log.Printf("  density t=%ds host_avail=%.1fMiB rss=%v cgroup=%v (anon=%v file=%v)",
			elapsed, ds.HostMemAvailMiB, ds.CloneRSSMiB, ds.CloneCgroupMiB, ds.CloneCgroupAnon, ds.CloneCgroupFile)
		if ds.HostMemAvailMiB > 0 && ds.HostMemAvailMiB < 3072 {
			return fmt.Errorf("host MemAvailable dropped to %.1f MiB (< 3072 MiB safety floor)", ds.HostMemAvailMiB)
		}
	}
	return nil
}

func runRogueCgroupContainment(fenced []*fencedClone, cloneCGs []string, memMiB int, d5 *Day5Result) error {

	// Now cap clone 5 strictly above its idle baseline and attempt to dirty beyond memory.max.
	rogueIdx := len(fenced) - 1
	rogueCG := cloneCGs[rogueIdx]
	curMiB, _, _ := readCgroupMemStats(rogueCG)
	rogueLimitMiB := int(curMiB) + 512
	if rogueLimitMiB < 1024 {
		rogueLimitMiB = 1024
	}
	if rogueLimitMiB >= memMiB {
		rogueLimitMiB = memMiB - 256
	}
	d5.RogueLimitMiB = rogueLimitMiB
	limitBytes := int64(rogueLimitMiB) * 1024 * 1024
	_ = os.WriteFile(filepath.Join(rogueCG, "memory.swap.max"), []byte("0"), 0644)
	if err := os.WriteFile(filepath.Join(rogueCG, "memory.max"), []byte(strconv.FormatInt(limitBytes, 10)), 0644); err != nil {
		return fmt.Errorf("set rogue memory.max: %w", err)
	}
	// Linux 6.12+ tracks memory.peak resets per open O_RDWR file descriptor while it stays open.
	var peakFD *os.File
	if f, err := os.OpenFile(filepath.Join(rogueCG, "memory.peak"), os.O_RDWR, 0); err == nil {
		if _, werr := f.WriteString("0\n"); werr == nil {
			peakFD = f
			defer func() { _ = peakFD.Close() }()
		} else {
			_ = f.Close()
		}
	}

	dirtyTargetMiB := rogueLimitMiB + 1024
	log.Printf("  rogue containment: clone-%d idle=%.1fMiB memory.max=%dMiB, dirtying %dMiB inside Guest", fenced[rogueIdx].id, curMiB, rogueLimitMiB, dirtyTargetMiB)
	var polledPeak float64
	stopPoll := make(chan struct{})
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		t := time.NewTicker(25 * time.Millisecond)
		defer t.Stop()
		for {
			cur, _, _ := readCgroupMemStats(rogueCG)
			if cur > polledPeak {
				polledPeak = cur
			}
			select {
			case <-stopPoll:
				return
			case <-t.C:
			}
		}
	}()
	_, _ = fenced[rogueIdx].vm.vsockCall(guestReq{Op: "dirty_mem", SizeMiB: dirtyTargetMiB}, 15*time.Second)

	// Allow kernel OOM reaper a brief moment to settle.
	time.Sleep(500 * time.Millisecond)
	close(stopPoll)
	<-pollDone
	if peakFD != nil {
		if _, err := peakFD.Seek(0, io.SeekStart); err == nil {
			if b, rerr := io.ReadAll(peakFD); rerr == nil {
				if v, perr := strconv.ParseFloat(strings.TrimSpace(string(b)), 64); perr == nil {
					d5.RoguePeakMiB = v / (1024 * 1024)
				}
			}
		}
	}
	if d5.RoguePeakMiB == 0 {
		// On kernels < 6.12 (where memory.peak is read-only and retains pre-limit scan_mem spikes),
		// use the sampled memory.current peak during the rogue phase.
		d5.RoguePeakMiB = polledPeak
	}
	d5.RogueOOMKills = readCgroupEvent(filepath.Join(rogueCG, "memory.events"), "oom_kill")
	procAlive := fenced[rogueIdx].vm.cmd.ProcessState == nil && syscall.Kill(fenced[rogueIdx].vm.cmd.Process.Pid, 0) == nil
	d5.RogueContainedOK = (d5.RogueOOMKills >= 1 || !procAlive) && d5.RoguePeakMiB <= float64(rogueLimitMiB+64)

	peersOK := true
	for i := 0; i < rogueIdx; i++ {
		if err := fenced[i].vm.waitVsockPing(3 * time.Second); err != nil {
			peersOK = false
		}
	}
	d5.PeersHealthyAfterRogue = peersOK
	return nil
}

func ensureMemoryController(cg string) error {
	b, err := os.ReadFile(filepath.Join(cg, "cgroup.subtree_control"))
	if err == nil && strings.Contains(string(b), "memory") {
		return nil
	}
	return os.WriteFile(filepath.Join(cg, "cgroup.subtree_control"), []byte("+memory"), 0644)
}

func cleanupCgroupTree(rootCG string, n int) {
	for i := 1; i <= n; i++ {
		_ = os.Remove(filepath.Join(rootCG, fmt.Sprintf("clone-%d", i)))
	}
	_ = os.Remove(rootCG)
}

func readHostMemAvailMiB() float64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemAvailable:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, _ := strconv.ParseFloat(fields[1], 64)
				return mathRound1(kb / 1024.0)
			}
		}
	}
	return 0
}

func readProcRSSMiB(pid int) float64 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, _ := strconv.ParseFloat(fields[1], 64)
				return mathRound1(kb / 1024.0)
			}
		}
	}
	return 0
}

func readCgroupMemStats(cg string) (curMiB, anonMiB, fileMiB float64) {
	curMiB = readCgroupSingleMiB(filepath.Join(cg, "memory.current"))
	b, err := os.ReadFile(filepath.Join(cg, "memory.stat"))
	if err != nil {
		return curMiB, 0, 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		v, _ := strconv.ParseFloat(fields[1], 64)
		switch fields[0] {
		case "anon":
			anonMiB = mathRound1(v / (1024 * 1024))
		case "file":
			fileMiB = mathRound1(v / (1024 * 1024))
		}
	}
	return curMiB, anonMiB, fileMiB
}

func readCgroupSingleMiB(path string) float64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	v, _ := strconv.ParseFloat(strings.TrimSpace(string(b)), 64)
	return mathRound1(v / (1024 * 1024))
}

func readCgroupEvent(path, key string) int64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == key {
			v, _ := strconv.ParseInt(fields[1], 10, 64)
			return v
		}
	}
	return 0
}

func mathRound1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10
}

func scanFileForNeedles(path string, needles [][]byte, sentinel []byte) (secretHits, sentinelHits int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = f.Close() }()

	const chunkSize = 16 * 1024 * 1024
	const overlap = 256
	buf := make([]byte, chunkSize+overlap)
	carry := 0

	br := bufio.NewReaderSize(f, 1024*1024)
	for {
		n, readErr := io.ReadFull(br, buf[carry:carry+chunkSize])
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return secretHits, sentinelHits, readErr
		}
		total := carry + n
		if total == 0 {
			break
		}
		window := buf[:total]
		for _, needle := range needles {
			if bytes.Contains(window, needle) {
				secretHits++
			}
		}
		if len(sentinel) > 0 && bytes.Contains(window, sentinel) {
			sentinelHits++
		}
		if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
			break
		}
		if total > overlap {
			copy(buf[:overlap], buf[total-overlap:total])
			carry = overlap
		} else {
			carry = 0
		}
	}
	return secretHits, sentinelHits, nil
}

func day4ClonesUnique(clones []Day4CloneResult) bool {
	converted := make([]CloneResult, len(clones))
	for i, c := range clones {
		converted[i] = CloneResult{
			CloneID:      c.CloneID,
			GetrandomHex: c.GetrandomHex,
			BootID:       c.BootID,
			MachineID:    c.MachineID,
			Hostname:     c.Hostname,
		}
	}
	return ClonesUnique(converted)
}
