package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"runtime"
	"sync"
	"time"
)

const (
	x25519MLKEM768ID      tls.CurveID = tls.X25519MLKEM768 // 4588
	mlkemPublicKeySize                = 1184
	mlkemCiphertextSize               = 1088
	x25519PublicKeySize               = 32
	exporterLabel                     = "EXPORTER-PQC-ENTROPY-AUDIT"
	exporterLength                    = 32
	tlsServerName                     = "pqc24.invalid"
)

var (
	fixedNow = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	architectures = []string{
		"A0_SHARED",
		"A1_LABEL_ONLY",
		"A2_GLOBAL_SPLIT_SHAM",
		"A3_ROLE_ROUTED",
		"A4_HEDGED",
	}

	recipes = []string{
		"r0_nominal",
		"r1_origin_rollback",
		"r2_origin_and_context_rollback",
		"r3_peer_only_rollback",
		"r4_dual_state_rollback",
	}
)

func uint64Bytes(value uint64) []byte {
	var out [8]byte
	binary.LittleEndian.PutUint64(out[:], value)
	return out[:]
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func sha256Parts(parts ...[]byte) [32]byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func hmacSHA256(key []byte, parts ...[]byte) [32]byte {
	var block [64]byte
	if len(key) > 64 {
		k := sha256.Sum256(key)
		copy(block[:], k[:])
	} else {
		copy(block[:], key)
	}
	var ipad, opad [64]byte
	for i := 0; i < 64; i++ {
		ipad[i] = block[i] ^ 0x36
		opad[i] = block[i] ^ 0x5c
	}
	inner := sha256.New()
	inner.Write(ipad[:])
	for _, p := range parts {
		inner.Write(p)
	}
	innerSum := inner.Sum(nil)

	outer := sha256.New()
	outer.Write(opad[:])
	outer.Write(innerSum)
	var out [32]byte
	copy(out[:], outer.Sum(nil))
	return out
}

func expandSHA256(domain string, key []byte, n int) []byte {
	out := make([]byte, 0, n)
	for block := uint64(0); len(out) < n; block++ {
		h := sha256.New()
		h.Write([]byte(domain))
		h.Write(key)
		h.Write(uint64Bytes(uint64(n)))
		h.Write(uint64Bytes(block))
		out = append(out, h.Sum(nil)...)
	}
	return out[:n]
}

// deterministicReader provides deterministic length-indexed bytes invariant to
// Go's optional 1-byte randutil.MaybeReadByte anti-test-coupling calls.
type deterministicReader struct {
	mu           sync.Mutex
	key          [32]byte
	lengthCounts map[int]uint64
	readSizes    []int
	reads        int
	bytes        int
}

func newDeterministicReader(parts ...[]byte) *deterministicReader {
	return &deterministicReader{
		key:          sha256Parts(parts...),
		lengthCounts: make(map[int]uint64),
	}
}

func (r *deterministicReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reads++
	r.readSizes = append(r.readSizes, len(p))
	callIdx := r.lengthCounts[len(p)]
	if len(p) != 1 {
		r.lengthCounts[len(p)]++
	}
	seed := sha256Parts(r.key[:], uint64Bytes(uint64(len(p))), uint64Bytes(callIdx))
	gen := expandSHA256("PQC24-GO-DET-RNG-V2", seed[:], len(p))
	copy(p, gen)
	r.bytes += len(p)
	return len(p), nil
}

func (r *deterministicReader) stats() (int, int, []int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reads, r.bytes, append([]int(nil), r.readSizes...)
}

// roleRoutedReader maps non-1-byte tls.Config.Rand reads to audited TLS 1.3
// component roles on Go 1.24.13 and records the exact bytes consumed by origin
// (ML-KEM-768) and peer (X25519).
type roleRoutedReader struct {
	mu             sync.Mutex
	endpoint       string // "client" or "server"
	architecture   string
	recipe         string
	trialIdx       uint64
	anchorIdx      uint64
	isAnchor       bool
	flipRole       string // "", "origin", or "peer" (for Role-Perturbation Oracle)
	flipByteOffset int

	nonOneReads int
	readSizes   []int
	roles       []string
	reads       int
	bytes       int

	originConsumed []byte
	peerConsumed   []byte
}

func roleForEndpointAndIndex(endpoint string, index int) string {
	switch endpoint {
	case "client":
		// Audited Go 1.24.13 crypto/tls/handshake_client.go sequence:
		//   0: hello.random (32 B, line 117)
		//   1: hello.sessionId (32 B, line 129)
		//   2: generateECDHEKey(X25519) (32 B, line 163)
		//   3: mlkem.SeedSize (64 B, line 168)
		roles := []string{
			"client_hello_random",
			"legacy_session_id",
			"x25519_scalar",
			"mlkem_seed",
		}
		if index >= 0 && index < len(roles) {
			return roles[index]
		}
	case "server":
		// Audited Go 1.24.13 crypto/tls/handshake_server_tls13.go sequence
		// (with line 284 wired to c.config.rand() via mlkem.EncapsulateInternal):
		//   0: hs.hello.random (32 B, line 150)
		//   1: generateECDHEKey(X25519) (32 B, line 262)
		//   2: mlkem encapsulation seed m (32 B, line 284)
		//   3: CertificateVerify ECDSA P-256 hedged noise Z (32 B, line 886)
		roles := []string{
			"server_hello_random",
			"x25519_scalar",
			"mlkem_encaps_seed",
			"cert_verify_ecdsa",
		}
		if index >= 0 && index < len(roles) {
			return roles[index]
		}
	}
	return fmt.Sprintf("unexpected_%s_read_%d", endpoint, index)
}

func isOriginRole(role string) bool {
	return role == "mlkem_seed" || role == "mlkem_encaps_seed"
}

func isPeerRole(role string) bool {
	return role == "x25519_scalar"
}

func (r *roleRoutedReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.reads++
	r.readSizes = append(r.readSizes, len(p))

	if len(p) == 1 {
		r.roles = append(r.roles, "optional_antitesting_byte")
		b := sha256Parts([]byte("PQC24-ANTITEST-1B"), []byte(r.endpoint), uint64Bytes(r.anchorIdx))
		p[0] = b[0]
		r.bytes++
		return 1, nil
	}

	role := roleForEndpointAndIndex(r.endpoint, r.nonOneReads)
	r.nonOneReads++
	r.roles = append(r.roles, role)

	anyStateRB := !r.isAnchor && r.recipe != "r0_nominal"
	originRB := !r.isAnchor && (r.recipe == "r1_origin_rollback" || r.recipe == "r2_origin_and_context_rollback" || r.recipe == "r4_dual_state_rollback")
	peerRB := !r.isAnchor && (r.recipe == "r3_peer_only_rollback" || r.recipe == "r4_dual_state_rollback")
	ctxRB := !r.isAnchor && r.recipe == "r2_origin_and_context_rollback"

	sharedIdx := r.trialIdx
	if anyStateRB {
		sharedIdx = r.anchorIdx
	}
	originIdx := r.trialIdx
	if originRB {
		originIdx = r.anchorIdx
	}
	peerIdx := r.trialIdx
	if peerRB {
		peerIdx = r.anchorIdx
	}
	ctxIdx := r.trialIdx
	if ctxRB {
		ctxIdx = r.anchorIdx
	}
	// Protocol framing nonces (ClientHello.Random, legacy_session_id,
	// ServerHello.Random, CertificateVerify ECDSA noise) co-reset on any
	// rollback recipe so that non-cryptographic transcript fields never
	// falsely confound ExportKeyingMaterial freshness.
	frameIdx := r.trialIdx
	if anyStateRB {
		frameIdx = r.anchorIdx
	}

	rawShared := sha256Parts([]byte("PQC24-GO-RAW-SHARED-V2"), []byte(r.endpoint), uint64Bytes(sharedIdx))

	var derivedSeed [32]byte
	switch r.architecture {
	case "A0_SHARED":
		// Single shared mutable root; per-call position counter within the
		// handshake stream differentiates sequential calls without domain roots.
		derivedSeed = sha256Parts([]byte("A0-shared-stream"), rawShared[:], uint64Bytes(uint64(r.nonOneReads-1)))
	case "A1_LABEL_ONLY":
		derivedSeed = sha256Parts([]byte("A1-label:"+r.endpoint+":"+role), rawShared[:])
	case "A2_GLOBAL_SPLIT_SHAM":
		// Unreached global crypto/rand advances independently; reached
		// tls.Config.Rand stays bound to rawShared.
		derivedSeed = sha256Parts([]byte("A2-sham:"+r.endpoint+":"+role), rawShared[:])
	case "A3_ROLE_ROUTED":
		var roleIdx uint64
		if isOriginRole(role) {
			roleIdx = originIdx
		} else if isPeerRole(role) {
			roleIdx = peerIdx
		} else {
			roleIdx = frameIdx
		}
		derivedSeed = sha256Parts([]byte("A3-role-root:"+r.endpoint+":"+role), uint64Bytes(roleIdx))
	case "A4_HEDGED":
		protKey := sha256Parts([]byte("A4-protected-secret:"+r.endpoint+":"+role))
		ctx := sha256Parts([]byte("PQC24-CONTEXT-V2"), uint64Bytes(ctxIdx))
		derivedSeed = hmacSHA256(protKey[:], []byte("PQC24-GO-HEDGE-V2"), []byte(r.endpoint+":"+role), rawShared[:], ctx[:])
	default:
		return 0, fmt.Errorf("unknown architecture %q", r.architecture)
	}

	gen := expandSHA256("PQC24-GO-EXPAND-V2", derivedSeed[:], len(p))

	if r.flipRole == "origin" && isOriginRole(role) {
		idx := 1 + (r.flipByteOffset % (len(gen) - 2))
		gen[idx] ^= 0xFF
	}
	if r.flipRole == "peer" && isPeerRole(role) {
		idx := 1 + (r.flipByteOffset % (len(gen) - 2))
		gen[idx] ^= 0xFF
	}

	copy(p, gen)
	r.bytes += len(p)
	if isOriginRole(role) {
		r.originConsumed = append(r.originConsumed, gen...)
	}
	if isPeerRole(role) {
		r.peerConsumed = append(r.peerConsumed, gen...)
	}
	return len(p), nil
}

// teeConn wraps a net.Conn and records every byte written on this side.
type teeConn struct {
	net.Conn
	mu      sync.Mutex
	written bytes.Buffer
}

func (t *teeConn) Write(p []byte) (int, error) {
	n, err := t.Conn.Write(p)
	if n > 0 {
		t.mu.Lock()
		t.written.Write(p[:n])
		t.mu.Unlock()
	}
	return n, err
}

func (t *teeConn) Bytes() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]byte(nil), t.written.Bytes()...)
}

type fixedCertBundle struct {
	cert       tls.Certificate
	rootPool   *x509.CertPool
	certSHA256 string
}

var (
	certOnce   sync.Once
	certBundle fixedCertBundle
	certErr    error
)

func getFixedServerCert() (fixedCertBundle, error) {
	certOnce.Do(func() {
		rng := newDeterministicReader([]byte("PQC24-GO-FIXED-ECDSA-P256-CERT-V2"))
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rng)
		if err != nil {
			certErr = err
			return
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2026121401),
			Subject: pkix.Name{
				CommonName:   tlsServerName,
				Organization: []string{"PQC24 Entropy Containment Audit"},
			},
			NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:              time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			IsCA:                  true,
			DNSNames:              []string{tlsServerName},
		}
		der, err := x509.CreateCertificate(rng, tmpl, tmpl, &priv.PublicKey, priv)
		if err != nil {
			certErr = err
			return
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			certErr = err
			return
		}
		pool := x509.NewCertPool()
		pool.AddCert(leaf)
		certBundle = fixedCertBundle{
			cert: tls.Certificate{
				Certificate: [][]byte{der},
				PrivateKey:  priv,
				Leaf:        leaf,
			},
			rootPool:   pool,
			certSHA256: sha256Hex(der),
		}
	})
	return certBundle, certErr
}

func take(data []byte, offset *int, count int) ([]byte, error) {
	if count < 0 || *offset+count > len(data) {
		return nil, io.ErrUnexpectedEOF
	}
	out := data[*offset : *offset+count]
	*offset += count
	return out, nil
}

type parsedKeyShare struct {
	Group  tls.CurveID
	MLKEM  []byte
	X25519 []byte
	Raw    []byte
}

func extractHandshakePayload(records []byte, expectedMsgType byte) ([]byte, error) {
	var handshake bytes.Buffer
	for offset := 0; offset < len(records); {
		if offset+5 > len(records) {
			break
		}
		recType := records[offset]
		recLen := int(binary.BigEndian.Uint16(records[offset+3 : offset+5]))
		offset += 5
		if offset+recLen > len(records) {
			return nil, io.ErrUnexpectedEOF
		}
		if recType == 22 {
			handshake.Write(records[offset : offset+recLen])
		}
		offset += recLen
	}
	data := handshake.Bytes()
	if len(data) < 4 || data[0] != expectedMsgType {
		return nil, fmt.Errorf("expected handshake msg type %d, got len=%d first=%v", expectedMsgType, len(data), data[:min(len(data), 1)])
	}
	bodyLen := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	if 4+bodyLen > len(data) {
		return nil, io.ErrUnexpectedEOF
	}
	return data[4 : 4+bodyLen], nil
}

func parseClientHelloKeyShare(records []byte) (parsedKeyShare, error) {
	body, err := extractHandshakePayload(records, 1) // ClientHello = 1
	if err != nil {
		return parsedKeyShare{}, err
	}
	offset := 0
	if _, err := take(body, &offset, 34); err != nil { // legacy_version + random
		return parsedKeyShare{}, err
	}
	sessLen, err := take(body, &offset, 1)
	if err != nil {
		return parsedKeyShare{}, err
	}
	if _, err := take(body, &offset, int(sessLen[0])); err != nil {
		return parsedKeyShare{}, err
	}
	csLen, err := take(body, &offset, 2)
	if err != nil {
		return parsedKeyShare{}, err
	}
	if _, err := take(body, &offset, int(binary.BigEndian.Uint16(csLen))); err != nil {
		return parsedKeyShare{}, err
	}
	compLen, err := take(body, &offset, 1)
	if err != nil {
		return parsedKeyShare{}, err
	}
	if _, err := take(body, &offset, int(compLen[0])); err != nil {
		return parsedKeyShare{}, err
	}
	extLenBytes, err := take(body, &offset, 2)
	if err != nil {
		return parsedKeyShare{}, err
	}
	extensions, err := take(body, &offset, int(binary.BigEndian.Uint16(extLenBytes)))
	if err != nil {
		return parsedKeyShare{}, err
	}
	for extOff := 0; extOff < len(extensions); {
		hdr, err := take(extensions, &extOff, 4)
		if err != nil {
			return parsedKeyShare{}, err
		}
		extType := binary.BigEndian.Uint16(hdr[:2])
		extData, err := take(extensions, &extOff, int(binary.BigEndian.Uint16(hdr[2:])))
		if err != nil {
			return parsedKeyShare{}, err
		}
		if extType != 51 || len(extData) < 2 {
			continue
		}
		sharesLen := int(binary.BigEndian.Uint16(extData[:2]))
		if 2+sharesLen > len(extData) {
			return parsedKeyShare{}, io.ErrUnexpectedEOF
		}
		for sOff := 2; sOff < 2+sharesLen; {
			shHdr, err := take(extData, &sOff, 4)
			if err != nil {
				return parsedKeyShare{}, err
			}
			group := tls.CurveID(binary.BigEndian.Uint16(shHdr[:2]))
			share, err := take(extData, &sOff, int(binary.BigEndian.Uint16(shHdr[2:])))
			if err != nil {
				return parsedKeyShare{}, err
			}
			if group == x25519MLKEM768ID {
				if len(share) != mlkemPublicKeySize+x25519PublicKeySize {
					return parsedKeyShare{}, fmt.Errorf("unexpected ClientHello X25519MLKEM768 share length %d", len(share))
				}
				return parsedKeyShare{
					Group:  group,
					MLKEM:  append([]byte(nil), share[:mlkemPublicKeySize]...),
					X25519: append([]byte(nil), share[mlkemPublicKeySize:]...),
					Raw:    append([]byte(nil), share...),
				}, nil
			}
		}
	}
	return parsedKeyShare{}, errors.New("X25519MLKEM768 key share not found in ClientHello")
}

func parseServerHelloKeyShare(records []byte) (parsedKeyShare, error) {
	body, err := extractHandshakePayload(records, 2) // ServerHello = 2
	if err != nil {
		return parsedKeyShare{}, err
	}
	offset := 0
	if _, err := take(body, &offset, 34); err != nil { // legacy_version + random
		return parsedKeyShare{}, err
	}
	sessLen, err := take(body, &offset, 1)
	if err != nil {
		return parsedKeyShare{}, err
	}
	if _, err := take(body, &offset, int(sessLen[0])); err != nil {
		return parsedKeyShare{}, err
	}
	if _, err := take(body, &offset, 3); err != nil { // cipher_suite (2) + legacy_compression_method (1)
		return parsedKeyShare{}, err
	}
	extLenBytes, err := take(body, &offset, 2)
	if err != nil {
		return parsedKeyShare{}, err
	}
	extensions, err := take(body, &offset, int(binary.BigEndian.Uint16(extLenBytes)))
	if err != nil {
		return parsedKeyShare{}, err
	}
	for extOff := 0; extOff < len(extensions); {
		hdr, err := take(extensions, &extOff, 4)
		if err != nil {
			return parsedKeyShare{}, err
		}
		extType := binary.BigEndian.Uint16(hdr[:2])
		extData, err := take(extensions, &extOff, int(binary.BigEndian.Uint16(hdr[2:])))
		if err != nil {
			return parsedKeyShare{}, err
		}
		if extType != 51 {
			continue
		}
		sOff := 0
		shHdr, err := take(extData, &sOff, 4)
		if err != nil {
			return parsedKeyShare{}, err
		}
		group := tls.CurveID(binary.BigEndian.Uint16(shHdr[:2]))
		share, err := take(extData, &sOff, int(binary.BigEndian.Uint16(shHdr[2:])))
		if err != nil {
			return parsedKeyShare{}, err
		}
		if group != x25519MLKEM768ID {
			return parsedKeyShare{}, fmt.Errorf("unexpected ServerHello group %d", group)
		}
		if len(share) != mlkemCiphertextSize+x25519PublicKeySize {
			return parsedKeyShare{}, fmt.Errorf("unexpected ServerHello X25519MLKEM768 share length %d", len(share))
		}
		return parsedKeyShare{
			Group:  group,
			MLKEM:  append([]byte(nil), share[:mlkemCiphertextSize]...),
			X25519: append([]byte(nil), share[mlkemCiphertextSize:]...),
			Raw:    append([]byte(nil), share...),
		}, nil
	}
	return parsedKeyShare{}, errors.New("X25519MLKEM768 key share not found in ServerHello")
}

type executionRecord struct {
	Endpoint                 string   `json:"endpoint"`
	TrialIndex               uint64   `json:"trial_index"`
	EffectiveRecipe          string   `json:"effective_recipe"`
	OriginInputSHA256        string   `json:"origin_input_sha256"`
	PeerInputSHA256          string   `json:"peer_input_sha256"`
	OriginInputBytes         int      `json:"origin_input_bytes"`
	PeerInputBytes           int      `json:"peer_input_bytes"`
	OriginOutputSHA256       string   `json:"origin_output_sha256"`
	PeerOutputSHA256         string   `json:"peer_output_sha256"`
	WireOutputSHA256         string   `json:"wire_output_sha256"`
	SecretOutputSHA256       string   `json:"secret_output_sha256"`
	ClientExporterSHA256     string   `json:"client_exporter_sha256"`
	ServerExporterSHA256     string   `json:"server_exporter_sha256"`
	AgreementOK              bool     `json:"agreement_ok"`
	HandshakeComplete        bool     `json:"handshake_complete"`
	TLSVersion               uint16   `json:"tls_version"`
	CipherSuite              string   `json:"cipher_suite"`
	NegotiatedGroup          string   `json:"negotiated_group"`
	ClientKeyShareBytes      int      `json:"client_key_share_bytes"`
	ServerKeyShareBytes      int      `json:"server_key_share_bytes"`
	ClientMLKEMOutputSHA256  string   `json:"client_mlkem_pk_sha256"`
	ClientX25519OutputSHA256 string   `json:"client_x25519_pk_sha256"`
	ServerMLKEMOutputSHA256  string   `json:"server_mlkem_ct_sha256"`
	ServerX25519OutputSHA256 string   `json:"server_x25519_pk_sha256"`
	ConfigRandReads          int      `json:"config_rand_reads"`
	ConfigRandBytes          int      `json:"config_rand_bytes"`
	ConfigRandReadSizes      []int    `json:"config_rand_read_sizes"`
	ConfigRandRoles          []string `json:"config_rand_roles"`
	GlobalCryptoRandReads    int      `json:"global_crypto_rand_reads"`
	GlobalCryptoRandBytes    int      `json:"global_crypto_rand_bytes"`
	ServerCertSHA256         string   `json:"server_cert_sha256"`
}

func runHandshake(endpoint, architecture, recipe string, trialIdx, anchorIdx uint64, isAnchor bool, flipRole string, flipByteOffset int) (executionRecord, error) {
	bundle, err := getFixedServerCert()
	if err != nil {
		return executionRecord{}, err
	}

	// Replace global crypto/rand.Reader with a monitored advancing reader so
	// A2_GLOBAL_SPLIT_SHAM and reachability audits directly verify 0 global reads.
	globalRand := newDeterministicReader([]byte("PQC24-GLOBAL-SHAM-V2"), uint64Bytes(trialIdx))
	origGlobal := crand.Reader
	crand.Reader = globalRand
	defer func() { crand.Reader = origGlobal }()

	controlled := &roleRoutedReader{
		endpoint:       endpoint,
		architecture:   architecture,
		recipe:         recipe,
		trialIdx:       trialIdx,
		anchorIdx:      anchorIdx,
		isAnchor:       isAnchor,
		flipRole:       flipRole,
		flipByteOffset: flipByteOffset,
	}

	var clientRand, serverRand io.Reader
	if endpoint == "client" {
		clientRand = controlled
		serverRand = newDeterministicReader([]byte("PQC24-FIXED-SERVER-RNG-V2"))
	} else if endpoint == "server" {
		clientRand = newDeterministicReader([]byte("PQC24-FIXED-CLIENT-RNG-V2"))
		serverRand = controlled
	} else {
		return executionRecord{}, fmt.Errorf("unknown endpoint %q", endpoint)
	}

	rawClient, rawServer := net.Pipe()
	cConn := &teeConn{Conn: rawClient}
	sConn := &teeConn{Conn: rawServer}

	tlsClient := tls.Client(cConn, &tls.Config{
		ServerName:             tlsServerName,
		RootCAs:                bundle.rootPool,
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{x25519MLKEM768ID},
		Rand:                   clientRand,
		Time:                   func() time.Time { return fixedNow },
		SessionTicketsDisabled: true,
	})
	tlsServer := tls.Server(sConn, &tls.Config{
		Certificates:           []tls.Certificate{bundle.cert},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{x25519MLKEM768ID},
		Rand:                   serverRand,
		Time:                   func() time.Time { return fixedNow },
		SessionTicketsDisabled: true,
	})

	errCh := make(chan error, 2)
	var clientSecret, serverSecret []byte
	var clientState, serverState tls.ConnectionState

	go func() {
		defer tlsServer.Close()
		if err := tlsServer.Handshake(); err != nil {
			errCh <- fmt.Errorf("server handshake: %w", err)
			return
		}
		serverState = tlsServer.ConnectionState()
		ekm, err := serverState.ExportKeyingMaterial(exporterLabel, nil, exporterLength)
		if err != nil {
			errCh <- fmt.Errorf("server ExportKeyingMaterial: %w", err)
			return
		}
		serverSecret = ekm
		// Read 1-byte application ping so server stays open until client finishes reading Finished/post-handshake.
		var buf [1]byte
		_, _ = tlsServer.Read(buf[:])
		errCh <- nil
	}()

	go func() {
		defer tlsClient.Close()
		if err := tlsClient.Handshake(); err != nil {
			errCh <- fmt.Errorf("client handshake: %w", err)
			return
		}
		clientState = tlsClient.ConnectionState()
		ekm, err := clientState.ExportKeyingMaterial(exporterLabel, nil, exporterLength)
		if err != nil {
			errCh <- fmt.Errorf("client ExportKeyingMaterial: %w", err)
			return
		}
		clientSecret = ekm
		_, _ = tlsClient.Write([]byte{0x42})
		errCh <- nil
	}()

	for i := 0; i < 2; i++ {
		if hErr := <-errCh; hErr != nil {
			return executionRecord{}, hErr
		}
	}

	if !clientState.HandshakeComplete || !serverState.HandshakeComplete {
		return executionRecord{}, errors.New("TLS 1.3 handshake did not complete on both sides")
	}
	if clientState.Version != tls.VersionTLS13 || serverState.Version != tls.VersionTLS13 {
		return executionRecord{}, fmt.Errorf("unexpected TLS version client=%x server=%x", clientState.Version, serverState.Version)
	}
	if len(clientSecret) != exporterLength || len(serverSecret) != exporterLength {
		return executionRecord{}, errors.New("unexpected ExportKeyingMaterial length")
	}
	agreementOK := bytes.Equal(clientSecret, serverSecret)
	if !agreementOK {
		return executionRecord{}, errors.New("client and server ExportKeyingMaterial disagree")
	}

	chShare, err := parseClientHelloKeyShare(cConn.Bytes())
	if err != nil {
		return executionRecord{}, fmt.Errorf("parseClientHelloKeyShare: %w", err)
	}
	shShare, err := parseServerHelloKeyShare(sConn.Bytes())
	if err != nil {
		return executionRecord{}, fmt.Errorf("parseServerHelloKeyShare: %w", err)
	}

	var originOut, peerOut, wireOut []byte
	if endpoint == "client" {
		originOut = chShare.MLKEM
		peerOut = chShare.X25519
		wireOut = chShare.Raw
	} else {
		originOut = shShare.MLKEM
		peerOut = shShare.X25519
		wireOut = shShare.Raw
	}

	gReads, gBytes, _ := globalRand.stats()
	effRecipe := recipe
	if isAnchor {
		effRecipe = "r0_nominal"
	}

	return executionRecord{
		Endpoint:                 endpoint,
		TrialIndex:               trialIdx,
		EffectiveRecipe:          effRecipe,
		OriginInputSHA256:        sha256Hex(controlled.originConsumed),
		PeerInputSHA256:          sha256Hex(controlled.peerConsumed),
		OriginInputBytes:         len(controlled.originConsumed),
		PeerInputBytes:           len(controlled.peerConsumed),
		OriginOutputSHA256:       sha256Hex(originOut),
		PeerOutputSHA256:         sha256Hex(peerOut),
		WireOutputSHA256:         sha256Hex(wireOut),
		SecretOutputSHA256:       sha256Hex(clientSecret),
		ClientExporterSHA256:     sha256Hex(clientSecret),
		ServerExporterSHA256:     sha256Hex(serverSecret),
		AgreementOK:              agreementOK,
		HandshakeComplete:        clientState.HandshakeComplete && serverState.HandshakeComplete,
		TLSVersion:               clientState.Version,
		CipherSuite:              tls.CipherSuiteName(clientState.CipherSuite),
		NegotiatedGroup:          "X25519MLKEM768",
		ClientKeyShareBytes:      len(chShare.Raw),
		ServerKeyShareBytes:      len(shShare.Raw),
		ClientMLKEMOutputSHA256:  sha256Hex(chShare.MLKEM),
		ClientX25519OutputSHA256: sha256Hex(chShare.X25519),
		ServerMLKEMOutputSHA256:  sha256Hex(shShare.MLKEM),
		ServerX25519OutputSHA256: sha256Hex(shShare.X25519),
		ConfigRandReads:          controlled.reads,
		ConfigRandBytes:          controlled.bytes,
		ConfigRandReadSizes:      append([]int(nil), controlled.readSizes...),
		ConfigRandRoles:          append([]string(nil), controlled.roles...),
		GlobalCryptoRandReads:    gReads,
		GlobalCryptoRandBytes:    gBytes,
		ServerCertSHA256:         bundle.certSHA256,
	}, nil
}

type roleTrialDetail struct {
	Trial                     int      `json:"trial"`
	OriginFlipOriginChanged   bool     `json:"origin_flip_origin_changed"`
	OriginFlipPeerIdentical   bool     `json:"origin_flip_peer_identical"`
	PeerFlipPeerChanged       bool     `json:"peer_flip_peer_changed"`
	PeerFlipOriginIdentical   bool     `json:"peer_flip_origin_identical"`
	AgreementAllOK            bool     `json:"agreement_all_ok"`
	OriginInputBytes          int      `json:"origin_input_bytes"`
	PeerInputBytes            int      `json:"peer_input_bytes"`
	ConfigRandRoles           []string `json:"config_rand_roles"`
	ConfigRandReadSizes       []int    `json:"config_rand_read_sizes"`
	BaseOriginOutputSHA256    string   `json:"base_origin_output_sha256"`
	BasePeerOutputSHA256      string   `json:"base_peer_output_sha256"`
	OriginFlipOriginSHA256    string   `json:"origin_flip_origin_sha256"`
	PeerFlipPeerSHA256        string   `json:"peer_flip_peer_sha256"`
}

type endpointRoleReport struct {
	Endpoint                 string            `json:"endpoint"`
	Trials                   int               `json:"trials"`
	OriginFlipOriginChanged  int               `json:"origin_flip_origin_changed"`
	OriginFlipPeerIdentical  int               `json:"origin_flip_peer_identical"`
	PeerFlipPeerChanged      int               `json:"peer_flip_peer_changed"`
	PeerFlipOriginIdentical  int               `json:"peer_flip_origin_identical"`
	AgreementAllOK           int               `json:"agreement_all_ok"`
	OriginInputBytes         int               `json:"origin_input_bytes"`
	PeerInputBytes           int               `json:"peer_input_bytes"`
	Status                   string            `json:"status"`
	Details                  []roleTrialDetail `json:"details"`
}

func runRolePerturbation(endpoint string, trials int) (endpointRoleReport, error) {
	rep := endpointRoleReport{
		Endpoint: endpoint,
		Trials:   trials,
		Details:  make([]roleTrialDetail, 0, trials),
	}
	for t := 0; t < trials; t++ {
		idx := uint64(5000 + t)
		base, err := runHandshake(endpoint, "A3_ROLE_ROUTED", "r0_nominal", idx, idx, true, "", 0)
		if err != nil {
			return rep, err
		}
		flipO, err := runHandshake(endpoint, "A3_ROLE_ROUTED", "r0_nominal", idx, idx, true, "origin", t)
		if err != nil {
			return rep, err
		}
		flipP, err := runHandshake(endpoint, "A3_ROLE_ROUTED", "r0_nominal", idx, idx, true, "peer", t)
		if err != nil {
			return rep, err
		}

		oChg := flipO.OriginOutputSHA256 != base.OriginOutputSHA256
		oPSame := flipO.PeerOutputSHA256 == base.PeerOutputSHA256
		pChg := flipP.PeerOutputSHA256 != base.PeerOutputSHA256
		pOSame := flipP.OriginOutputSHA256 == base.OriginOutputSHA256
		allAgree := base.AgreementOK && flipO.AgreementOK && flipP.AgreementOK

		if oChg {
			rep.OriginFlipOriginChanged++
		}
		if oPSame {
			rep.OriginFlipPeerIdentical++
		}
		if pChg {
			rep.PeerFlipPeerChanged++
		}
		if pOSame {
			rep.PeerFlipOriginIdentical++
		}
		if allAgree {
			rep.AgreementAllOK++
		}
		rep.OriginInputBytes = base.OriginInputBytes
		rep.PeerInputBytes = base.PeerInputBytes
		rep.Details = append(rep.Details, roleTrialDetail{
			Trial:                   t,
			OriginFlipOriginChanged: oChg,
			OriginFlipPeerIdentical: oPSame,
			PeerFlipPeerChanged:     pChg,
			PeerFlipOriginIdentical: pOSame,
			AgreementAllOK:          allAgree,
			OriginInputBytes:        base.OriginInputBytes,
			PeerInputBytes:          base.PeerInputBytes,
			ConfigRandRoles:         base.ConfigRandRoles,
			ConfigRandReadSizes:     base.ConfigRandReadSizes,
			BaseOriginOutputSHA256:  base.OriginOutputSHA256,
			BasePeerOutputSHA256:    base.PeerOutputSHA256,
			OriginFlipOriginSHA256:  flipO.OriginOutputSHA256,
			PeerFlipPeerSHA256:      flipP.PeerOutputSHA256,
		})
	}
	if rep.OriginFlipOriginChanged == trials &&
		rep.OriginFlipPeerIdentical == trials &&
		rep.PeerFlipPeerChanged == trials &&
		rep.PeerFlipOriginIdentical == trials &&
		rep.AgreementAllOK == trials {
		rep.Status = "PASS"
	} else {
		rep.Status = "FAIL"
	}
	return rep, nil
}

// runStockServerBypassAudit runs directly on unmodified Go 1.24.13 stdlib to
// empirically confirm that handshake_server_tls13.go:284 calls k.Encapsulate()
// (drbg.Read -> sysrand.Read / getrandom(2)) and bypasses tls.Config.Rand.
func runStockServerBypassAudit(trials int) (map[string]any, error) {
	mlkemFreshUnderSharedRollback := 0
	x25519FreshUnderSharedRollback := 0
	secretFreshUnderSharedRollback := 0
	agreementOKCount := 0
	serverReadSizesSample := []int{}

	for t := 0; t < trials; t++ {
		anchorIdx := uint64(1000 + 2*t)
		compIdx := anchorIdx + 1
		a, err := runHandshake("server", "A0_SHARED", "r1_origin_rollback", anchorIdx, anchorIdx, true, "", 0)
		if err != nil {
			return nil, err
		}
		b, err := runHandshake("server", "A0_SHARED", "r1_origin_rollback", compIdx, anchorIdx, false, "", 0)
		if err != nil {
			return nil, err
		}
		if a.OriginOutputSHA256 != b.OriginOutputSHA256 {
			mlkemFreshUnderSharedRollback++
		}
		if a.PeerOutputSHA256 != b.PeerOutputSHA256 {
			x25519FreshUnderSharedRollback++
		}
		if a.SecretOutputSHA256 != b.SecretOutputSHA256 {
			secretFreshUnderSharedRollback++
		}
		if a.AgreementOK && b.AgreementOK {
			agreementOKCount++
		}
		if t == 0 {
			serverReadSizesSample = a.ConfigRandReadSizes
		}
	}

	nonOneSizes := make([]int, 0, len(serverReadSizesSample))
	for _, sz := range serverReadSizesSample {
		if sz != 1 {
			nonOneSizes = append(nonOneSizes, sz)
		}
	}
	stockServerRoles := []string{"server_hello_random", "x25519_scalar", "cert_verify_ecdsa"}

	return map[string]any{
		"go_version":                               runtime.Version(),
		"stdlib_file":                              "crypto/tls/handshake_server_tls13.go:284",
		"finding":                                  "Stock Go 1.24.13 tls.Server calls k.Encapsulate() -> drbg.Read -> sysrand.Read (getrandom(2)), bypassing tls.Config.Rand for ML-KEM-768 encapsulation while still reading X25519, ServerHello.Random, and ECDSA CertificateVerify noise from tls.Config.Rand.",
		"trials":                                   trials,
		"server_config_rand_rollback_mlkem_fresh":  mlkemFreshUnderSharedRollback,
		"server_config_rand_rollback_x25519_fresh": x25519FreshUnderSharedRollback,
		"server_config_rand_rollback_secret_fresh": secretFreshUnderSharedRollback,
		"agreement_ok_count":                       agreementOKCount,
		"stock_server_non_one_read_count":          len(nonOneSizes),
		"stock_server_non_one_read_sizes":          nonOneSizes,
		"stock_server_expected_roles_without_mlkem": stockServerRoles,
		"server_config_rand_raw_read_sizes":        serverReadSizesSample,
		"mlkem_bypasses_config_rand":               mlkemFreshUnderSharedRollback == trials && x25519FreshUnderSharedRollback == 0 && len(nonOneSizes) == 3,
	}, nil
}

func known(val string, list []string) bool {
	for _, x := range list {
		if x == val {
			return true
		}
	}
	return false
}

func main() {
	mode := flag.String("mode", "client", "mode: client, server, verify-roles, or audit-stock-server")
	verifyEndpoint := flag.String("verify-endpoint", "both", "endpoint for --mode verify-roles: client, server, or both")
	suite := flag.String("suite", "suite_a", "suite: suite_a, suite_b_origin, or suite_b_peer")
	unitArch := flag.String("unit-architecture", "", "architecture A0..A4")
	unitRecipe := flag.String("unit-recipe", "", "recipe r0..r4")
	unitAnchor := flag.Uint64("unit-anchor", 0, "anchor trial index")
	unitTrial := flag.Uint64("unit-trial", 0, "comparison trial index")
	verifyRolesFlag := flag.Bool("verify-roles", false, "shorthand for --mode verify-roles")
	flag.Parse()

	if *verifyRolesFlag {
		*mode = "verify-roles"
	}

	switch *mode {
	case "audit-stock-server":
		rep, err := runStockServerBypassAudit(8)
		if err != nil {
			panic(err)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			panic(err)
		}
		return

	case "verify-roles":
		out := map[string]any{
			"schema_version": "2.0",
			"go_version":     runtime.Version(),
			"trials":         8,
		}
		allPass := true
		if *verifyEndpoint == "client" || *verifyEndpoint == "both" {
			cRep, err := runRolePerturbation("client", 8)
			if err != nil {
				panic(err)
			}
			out["go_tls13_client"] = cRep
			if cRep.Status != "PASS" {
				allPass = false
			}
		}
		if *verifyEndpoint == "server" || *verifyEndpoint == "both" {
			sRep, err := runRolePerturbation("server", 8)
			if err != nil {
				panic(err)
			}
			out["go_tls13_server"] = sRep
			if sRep.Status != "PASS" {
				allPass = false
			}
		}
		if allPass {
			out["status"] = "PASS"
		} else {
			out["status"] = "FAIL"
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			panic(err)
		}
		if !allPass {
			os.Exit(2)
		}
		return

	case "client", "server":
		if !known(*unitArch, architectures) {
			panic(fmt.Sprintf("invalid --unit-architecture: %q", *unitArch))
		}
		if *unitTrial <= *unitAnchor {
			panic("--unit-trial must be strictly greater than --unit-anchor")
		}
		implName := "go-tls13-" + *mode

		switch *suite {
		case "suite_a":
			if !known(*unitRecipe, recipes) {
				panic(fmt.Sprintf("invalid --unit-recipe: %q", *unitRecipe))
			}
			anchor, err := runHandshake(*mode, *unitArch, *unitRecipe, *unitAnchor, *unitAnchor, true, "", 0)
			if err != nil {
				panic(err)
			}
			comp, err := runHandshake(*mode, *unitArch, *unitRecipe, *unitTrial, *unitAnchor, false, "", 0)
			if err != nil {
				panic(err)
			}
			res := map[string]any{
				"schema_version":   "2.0",
				"suite":            "suite_a",
				"implementation":   implName,
				"go_version":       runtime.Version(),
				"architecture":     *unitArch,
				"recipe":           *unitRecipe,
				"anchor_trial":     *unitAnchor,
				"comparison_trial": *unitTrial,
				"anchor":           anchor,
				"comparison":       comp,
				"origin_fresh":     anchor.OriginOutputSHA256 != comp.OriginOutputSHA256,
				"peer_fresh":       anchor.PeerOutputSHA256 != comp.PeerOutputSHA256,
				"wire_fresh":       anchor.WireOutputSHA256 != comp.WireOutputSHA256,
				"secret_fresh":     anchor.SecretOutputSHA256 != comp.SecretOutputSHA256,
				"agreement_ok":     anchor.AgreementOK && comp.AgreementOK,
			}
			if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
				panic(err)
			}
		case "suite_b_origin":
			base, err := runHandshake(*mode, *unitArch, "r0_nominal", *unitTrial, *unitAnchor, false, "", 0)
			if err != nil {
				panic(err)
			}
			cf, err := runHandshake(*mode, *unitArch, "r1_origin_rollback", *unitTrial, *unitAnchor, false, "", 0)
			if err != nil {
				panic(err)
			}
			res := map[string]any{
				"schema_version":          "2.0",
				"suite":                   "suite_b_origin",
				"intervention":            "R_o",
				"implementation":          implName,
				"go_version":              runtime.Version(),
				"architecture":            *unitArch,
				"anchor_trial":            *unitAnchor,
				"comparison_trial":        *unitTrial,
				"baseline":                base,
				"counterfactual":          cf,
				"peer_input_exact_match":  base.PeerInputSHA256 == cf.PeerInputSHA256,
				"peer_output_exact_match": base.PeerOutputSHA256 == cf.PeerOutputSHA256,
				"origin_input_changed":    base.OriginInputSHA256 != cf.OriginInputSHA256,
				"origin_actually_changed": base.OriginOutputSHA256 != cf.OriginOutputSHA256,
				"agreement_ok":            base.AgreementOK && cf.AgreementOK,
			}
			if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
				panic(err)
			}
		case "suite_b_peer":
			base, err := runHandshake(*mode, *unitArch, "r0_nominal", *unitTrial, *unitAnchor, false, "", 0)
			if err != nil {
				panic(err)
			}
			cf, err := runHandshake(*mode, *unitArch, "r3_peer_only_rollback", *unitTrial, *unitAnchor, false, "", 0)
			if err != nil {
				panic(err)
			}
			res := map[string]any{
				"schema_version":            "2.0",
				"suite":                     "suite_b_peer",
				"intervention":              "R_p",
				"implementation":            implName,
				"go_version":                runtime.Version(),
				"architecture":              *unitArch,
				"anchor_trial":              *unitAnchor,
				"comparison_trial":          *unitTrial,
				"baseline":                  base,
				"counterfactual":            cf,
				"origin_input_exact_match":  base.OriginInputSHA256 == cf.OriginInputSHA256,
				"origin_output_exact_match": base.OriginOutputSHA256 == cf.OriginOutputSHA256,
				"peer_input_changed":        base.PeerInputSHA256 != cf.PeerInputSHA256,
				"peer_actually_changed":     base.PeerOutputSHA256 != cf.PeerOutputSHA256,
				"agreement_ok":              base.AgreementOK && cf.AgreementOK,
			}
			if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
				panic(err)
			}
		default:
			panic(fmt.Sprintf("unknown --suite: %q", *suite))
		}
	default:
		panic(fmt.Sprintf("unknown --mode: %q", *mode))
	}
}
