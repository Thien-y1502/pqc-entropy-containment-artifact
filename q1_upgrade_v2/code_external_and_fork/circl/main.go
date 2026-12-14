package main

import (
	"bytes"
	"crypto/hmac"
	cryptoRand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/hybrid"
	"github.com/cloudflare/circl/kem/xwing"
)

const (
	numPairs       = 8
	mlkem768CtSize = 1088
	x25519CtSize   = 32
	hybridCtSize   = mlkem768CtSize + x25519CtSize
)

func must(err error, msg string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "FATAL: %s: %v\n", msg, err)
		os.Exit(1)
	}
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Deterministic HMAC-SHA256 counter DRBG implementing io.Reader with exact read byte tracking.
type CountingDetDRBG struct {
	key       [32]byte
	counter   uint64
	buf       []byte
	bytesRead int64
}

func newCountingDetDRBG(domain, role string, pairIdx, stateID int) *CountingDetDRBG {
	label := fmt.Sprintf("pqc24-tifs-circl|%s|%s|pair=%d|state=%d", domain, role, pairIdx, stateID)
	k := sha256.Sum256([]byte(label))
	return &CountingDetDRBG{key: k}
}

func (d *CountingDetDRBG) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if len(d.buf) == 0 {
			mac := hmac.New(sha256.New, d.key[:])
			var ctr [8]byte
			binary.BigEndian.PutUint64(ctr[:], d.counter)
			d.counter++
			_, _ = mac.Write(ctr[:])
			d.buf = mac.Sum(nil)
		}
		k := copy(p[n:], d.buf)
		d.buf = d.buf[k:]
		n += k
	}
	d.bytesRead += int64(n)
	return n, nil
}

func (d *CountingDetDRBG) ReadExact(n int) []byte {
	out := make([]byte, n)
	_, err := io.ReadFull(d, out)
	must(err, "CountingDetDRBG.ReadExact")
	return out
}

// Realistic wrapper demonstrating static-vs-runtime divergence:
// Caller constructs separate OriginRand and PeerRand fields on the client config,
// yet upstream circl/kem/hybrid.Scheme.Encapsulate(pk) ignores PeerRand and silently
// consumes package-global crypto/rand.Reader!
type UnreachedHybridClient struct {
	Scheme     kem.Scheme
	OriginRand *CountingDetDRBG
	PeerRand   *CountingDetDRBG
}

func (c *UnreachedHybridClient) Encapsulate(pk kem.PublicKey) ([]byte, []byte, error) {
	origGlobal := cryptoRand.Reader
	cryptoRand.Reader = c.OriginRand
	defer func() { cryptoRand.Reader = origGlobal }()
	// c.PeerRand is configured on the struct but never passed into upstream Scheme.Encapsulate
	return c.Scheme.Encapsulate(pk)
}

type BytePerturbationEntry struct {
	ByteIndex         int    `json:"byte_index"`
	OriginChanged     bool   `json:"origin_ct_changed"`
	PeerChanged       bool   `json:"peer_ct_changed"`
	SharedKeyChanged  bool   `json:"shared_key_changed"`
	Classification    string `json:"classification"`
}

type SchemePerturbationReport struct {
	Scheme                string                  `json:"scheme"`
	PerturbationXorMask   string                  `json:"perturbation_xor_mask"`
	EncapsulationSeedSize int                     `json:"encapsulation_seed_size"`
	CiphertextSize        int                     `json:"ciphertext_size"`
	SharedKeySize         int                     `json:"shared_key_size"`
	OriginOnlyIndices     []int                   `json:"origin_only_seed_indices"`
	PeerOnlyIndices       []int                   `json:"peer_only_seed_indices"`
	BothCoupledIndices    []int                   `json:"both_coupled_seed_indices"`
	NoEffectIndices       []int                   `json:"no_effect_seed_indices"`
	IsolatableBySeedSlice bool                    `json:"isolatable_by_seed_slice"`
	Note                  string                  `json:"note,omitempty"`
	ByteMap               []BytePerturbationEntry `json:"byte_map"`
}

type PerturbationReport struct {
	CirclModuleVersion string                   `json:"circl_module_version"`
	GoVersion          string                   `json:"go_version"`
	HybridX25519MLKEM  SchemePerturbationReport `json:"circl_kem_hybrid_X25519MLKEM768"`
	XWing              SchemePerturbationReport `json:"circl_kem_xwing"`
}

func runPerturbationProbe(circlVer string) PerturbationReport {
	// 1. Probe circl/kem/hybrid.X25519MLKEM768().EncapsulateDeterministically
	hScheme := hybrid.X25519MLKEM768()
	hKeySeed := newCountingDetDRBG("perturb", "hybrid_kp", 0, 1).ReadExact(hScheme.SeedSize())
	hPK, hSK := hScheme.DeriveKeyPair(hKeySeed)

	hBaseSeed := newCountingDetDRBG("perturb", "hybrid_enc", 0, 2).ReadExact(hScheme.EncapsulationSeedSize())
	hBaseCT, hBaseSS, err := hScheme.EncapsulateDeterministically(hPK, hBaseSeed)
	must(err, "hybrid base EncapsulateDeterministically")
	hBaseDec, err := hScheme.Decapsulate(hSK, hBaseCT)
	must(err, "hybrid base Decapsulate")
	if !bytes.Equal(hBaseSS, hBaseDec) {
		must(fmt.Errorf("mismatch"), "hybrid base decaps check")
	}

	const xorMask byte = 0x38 // bits 3..5: avoids RFC 7748 X25519 scalar clamping (byte 0 bits 0..2, byte 31 bits 6..7)

	hRep := SchemePerturbationReport{
		Scheme:                "circl/kem/hybrid.X25519MLKEM768",
		PerturbationXorMask:   "0x38",
		EncapsulationSeedSize: hScheme.EncapsulationSeedSize(),
		CiphertextSize:        hScheme.CiphertextSize(),
		SharedKeySize:         hScheme.SharedKeySize(),
		OriginOnlyIndices:     []int{},
		PeerOnlyIndices:       []int{},
		BothCoupledIndices:    []int{},
		NoEffectIndices:       []int{},
		Note:                  "Upstream circl/kem/hybrid expands the 32B encapsulation seed via SHAKE256 into both ML-KEM-768 and X25519, coupling all 32/32 bytes.",
		ByteMap:               make([]BytePerturbationEntry, 0, hScheme.EncapsulationSeedSize()),
	}

	for idx := 0; idx < hScheme.EncapsulationSeedSize(); idx++ {
		seed := append([]byte(nil), hBaseSeed...)
		seed[idx] ^= xorMask
		ct, ss, err := hScheme.EncapsulateDeterministically(hPK, seed)
		must(err, "hybrid perturbed EncapsulateDeterministically")
		oChg := !bytes.Equal(ct[:mlkem768CtSize], hBaseCT[:mlkem768CtSize])
		pChg := !bytes.Equal(ct[mlkem768CtSize:], hBaseCT[mlkem768CtSize:])
		sChg := !bytes.Equal(ss, hBaseSS)
		cls := classifyPerturbation(oChg, pChg)
		switch cls {
		case "origin_only":
			hRep.OriginOnlyIndices = append(hRep.OriginOnlyIndices, idx)
		case "peer_only":
			hRep.PeerOnlyIndices = append(hRep.PeerOnlyIndices, idx)
		case "both_coupled":
			hRep.BothCoupledIndices = append(hRep.BothCoupledIndices, idx)
		default:
			hRep.NoEffectIndices = append(hRep.NoEffectIndices, idx)
		}
		hRep.ByteMap = append(hRep.ByteMap, BytePerturbationEntry{
			ByteIndex: idx, OriginChanged: oChg, PeerChanged: pChg, SharedKeyChanged: sChg, Classification: cls,
		})
	}
	hRep.IsolatableBySeedSlice = (len(hRep.OriginOnlyIndices) > 0 && len(hRep.PeerOnlyIndices) > 0 && len(hRep.BothCoupledIndices) == 0)

	// 2. Probe circl/kem/xwing.Encapsulate(pk, seed64)
	xKeySeed := newCountingDetDRBG("perturb", "xwing_kp", 0, 1).ReadExact(xwing.SeedSize)
	xSK, xPK := xwing.DeriveKeyPairPacked(xKeySeed)

	xBaseSeed := newCountingDetDRBG("perturb", "xwing_enc", 0, 2).ReadExact(xwing.EncapsulationSeedSize)
	xBaseSS, xBaseCT, err := xwing.Encapsulate(xPK, xBaseSeed)
	must(err, "xwing base Encapsulate")
	xBaseDec := xwing.Decapsulate(xBaseCT, xSK)
	if !bytes.Equal(xBaseSS, xBaseDec) {
		must(fmt.Errorf("mismatch"), "xwing base decaps check")
	}

	xRep := SchemePerturbationReport{
		Scheme:                "circl/kem/xwing",
		PerturbationXorMask:   "0x38",
		EncapsulationSeedSize: xwing.EncapsulationSeedSize,
		CiphertextSize:        xwing.CiphertextSize,
		SharedKeySize:         xwing.SharedKeySize,
		OriginOnlyIndices:     []int{},
		PeerOnlyIndices:       []int{},
		BothCoupledIndices:    []int{},
		NoEffectIndices:       []int{},
		Note:                  "Using 0x38 (bits 3..5) avoids RFC 7748 clamping on X25519 scalar byte 0 (seed[32], bits 0..2) and byte 31 (seed[63], bits 6..7); cleanly partitions seed[0..31]->ML-KEM-768 and seed[32..63]->X25519.",
		ByteMap:               make([]BytePerturbationEntry, 0, xwing.EncapsulationSeedSize),
	}

	for idx := 0; idx < xwing.EncapsulationSeedSize; idx++ {
		seed := append([]byte(nil), xBaseSeed...)
		seed[idx] ^= xorMask
		ss, ct, err := xwing.Encapsulate(xPK, seed)
		must(err, "xwing perturbed Encapsulate")
		oChg := !bytes.Equal(ct[:mlkem768CtSize], xBaseCT[:mlkem768CtSize])
		pChg := !bytes.Equal(ct[mlkem768CtSize:], xBaseCT[mlkem768CtSize:])
		sChg := !bytes.Equal(ss, xBaseSS)
		cls := classifyPerturbation(oChg, pChg)
		switch cls {
		case "origin_only":
			xRep.OriginOnlyIndices = append(xRep.OriginOnlyIndices, idx)
		case "peer_only":
			xRep.PeerOnlyIndices = append(xRep.PeerOnlyIndices, idx)
		case "both_coupled":
			xRep.BothCoupledIndices = append(xRep.BothCoupledIndices, idx)
		default:
			xRep.NoEffectIndices = append(xRep.NoEffectIndices, idx)
		}
		xRep.ByteMap = append(xRep.ByteMap, BytePerturbationEntry{
			ByteIndex: idx, OriginChanged: oChg, PeerChanged: pChg, SharedKeyChanged: sChg, Classification: cls,
		})
	}
	xRep.IsolatableBySeedSlice = (len(xRep.OriginOnlyIndices) > 0 && len(xRep.PeerOnlyIndices) > 0 && len(xRep.BothCoupledIndices) == 0)

	// Fail-closed verification that xwing's empirically discovered slices partition [0..63] cleanly
	if !xRep.IsolatableBySeedSlice || len(xRep.OriginOnlyIndices) != 32 || len(xRep.PeerOnlyIndices) != 32 {
		must(fmt.Errorf("unexpected xwing perturbation partition: origin=%d peer=%d both=%d",
			len(xRep.OriginOnlyIndices), len(xRep.PeerOnlyIndices), len(xRep.BothCoupledIndices)),
			"xwing perturbation assertion")
	}

	return PerturbationReport{
		CirclModuleVersion: circlVer,
		GoVersion:          runtime.Version(),
		HybridX25519MLKEM:  hRep,
		XWing:              xRep,
	}
}

func classifyPerturbation(oChg, pChg bool) string {
	switch {
	case oChg && pChg:
		return "both_coupled"
	case oChg && !pChg:
		return "origin_only"
	case !oChg && pChg:
		return "peer_only"
	default:
		return "no_effect"
	}
}

type RecipientKeys struct {
	hybridPK kem.PublicKey
	hybridSK kem.PrivateKey
	xwingPK  []byte
	xwingSK  []byte
}

type TraceResult struct {
	shaOrigin       string
	shaPeer         string
	shaWire         string
	shaSecret       string
	originBytesRead int64
	peerBytesRead   int64
	decapsOK        int
	secretBytes     int
}

type ConfigSpec struct {
	name   string
	scheme string
}

func runSingleTrace(
	cfg ConfigSpec,
	rec RecipientKeys,
	pairIdx, stateOrigin, statePeer int,
	originIndices, peerIndices []int,
) TraceResult {
	drbgO := newCountingDetDRBG(cfg.name, "origin", pairIdx, stateOrigin)
	drbgP := newCountingDetDRBG(cfg.name, "peer", pairIdx, statePeer)

	hScheme := hybrid.X25519MLKEM768()
	var ct, ss []byte
	var err error
	var decOK int

	switch cfg.name {
	case "CIRCL-SharedRand":
		origGlobal := cryptoRand.Reader
		cryptoRand.Reader = drbgO
		ct, ss, err = hScheme.Encapsulate(rec.hybridPK)
		cryptoRand.Reader = origGlobal
		must(err, "CIRCL-SharedRand Encapsulate")
		decSS, decErr := hScheme.Decapsulate(rec.hybridSK, ct)
		must(decErr, "CIRCL-SharedRand Decapsulate")
		if bytes.Equal(ss, decSS) {
			decOK = 1
		}

	case "CIRCL-UnreachedWrapper":
		client := &UnreachedHybridClient{
			Scheme:     hScheme,
			OriginRand: drbgO,
			PeerRand:   drbgP,
		}
		ct, ss, err = client.Encapsulate(rec.hybridPK)
		must(err, "CIRCL-UnreachedWrapper Encapsulate")
		decSS, decErr := hScheme.Decapsulate(rec.hybridSK, ct)
		must(decErr, "CIRCL-UnreachedWrapper Decapsulate")
		if bytes.Equal(ss, decSS) {
			decOK = 1
		}

	case "CIRCL-HybridShakeCoupled":
		// Caller places 16B from Origin DRBG and 16B from Peer DRBG into hybrid.EncapsulateDeterministically's 32B seed,
		// unaware that upstream circl/kem/hybrid expands the entire 32B seed through a single SHAKE256 sponge.
		seed := make([]byte, hScheme.EncapsulationSeedSize())
		copy(seed[:16], drbgO.ReadExact(16))
		copy(seed[16:], drbgP.ReadExact(16))
		ct, ss, err = hScheme.EncapsulateDeterministically(rec.hybridPK, seed)
		must(err, "CIRCL-HybridShakeCoupled EncapsulateDeterministically")
		decSS, decErr := hScheme.Decapsulate(rec.hybridSK, ct)
		must(decErr, "CIRCL-HybridShakeCoupled Decapsulate")
		if bytes.Equal(ss, decSS) {
			decOK = 1
		}

	case "CIRCL-XWingSharedRand":
		// Matched shared-root baseline for circl/kem/xwing using nil seed -> global crypto/rand.Reader
		origGlobal := cryptoRand.Reader
		cryptoRand.Reader = drbgO
		ss, ct, err = xwing.Encapsulate(rec.xwingPK, nil)
		cryptoRand.Reader = origGlobal
		must(err, "CIRCL-XWingSharedRand Encapsulate")
		decSS := xwing.Decapsulate(ct, rec.xwingSK)
		if bytes.Equal(ss, decSS) {
			decOK = 1
		}

	case "CIRCL-RoleSplitSeed":
		// Populate upstream circl/kem/xwing's 64-byte encapsulation seed strictly using the
		// byte indices empirically proven by the 1-byte perturbation probe!
		seed := make([]byte, xwing.EncapsulationSeedSize)
		oBytes := drbgO.ReadExact(len(originIndices))
		pBytes := drbgP.ReadExact(len(peerIndices))
		for k, pos := range originIndices {
			seed[pos] = oBytes[k]
		}
		for k, pos := range peerIndices {
			seed[pos] = pBytes[k]
		}
		ss, ct, err = xwing.Encapsulate(rec.xwingPK, seed)
		must(err, "CIRCL-RoleSplitSeed Encapsulate")
		decSS := xwing.Decapsulate(ct, rec.xwingSK)
		if bytes.Equal(ss, decSS) {
			decOK = 1
		}

	default:
		must(fmt.Errorf("unknown config %s", cfg.name), "runSingleTrace")
	}

	if decOK != 1 {
		must(fmt.Errorf("decapsulation mismatch in %s pair=%d", cfg.name, pairIdx), "decaps assertion")
	}
	if len(ct) != hybridCtSize {
		must(fmt.Errorf("unexpected ct length %d != %d", len(ct), hybridCtSize), "ct length assertion")
	}

	return TraceResult{
		shaOrigin:       sha256Hex(ct[:mlkem768CtSize]),
		shaPeer:         sha256Hex(ct[mlkem768CtSize:]),
		shaWire:         sha256Hex(ct),
		shaSecret:       sha256Hex(ss),
		originBytesRead: drbgO.bytesRead,
		peerBytesRead:   drbgP.bytesRead,
		decapsOK:        decOK,
		secretBytes:     len(ss),
	}
}

func getCirclVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	for _, dep := range info.Deps {
		if dep.Path == "github.com/cloudflare/circl" {
			return dep.Version
		}
	}
	return "unknown"
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintf(os.Stderr, "Usage: %s <output_dir>\n", os.Args[0])
		os.Exit(1)
	}
	outDir := os.Args[1]
	circlVer := getCirclVersion()

	// Step 1: 1-byte differential perturbation probe on both upstream CIRCL hybrid APIs
	perturb := runPerturbationProbe(circlVer)
	perturbBytes, err := json.MarshalIndent(perturb, "", "  ")
	must(err, "marshal perturbation report")
	must(os.WriteFile(filepath.Join(outDir, "circl_perturbation_check.json"), perturbBytes, 0644),
		"write circl_perturbation_check.json")

	// Pre-generate fixed recipient keys per pair 1..8
	hScheme := hybrid.X25519MLKEM768()
	recipients := make([]RecipientKeys, numPairs)
	for i := 0; i < numPairs; i++ {
		pairIdx := i + 1
		hSeed := newCountingDetDRBG("recipient", "hybrid", pairIdx, 9000+pairIdx).ReadExact(hScheme.SeedSize())
		hPK, hSK := hScheme.DeriveKeyPair(hSeed)
		xSeed := newCountingDetDRBG("recipient", "xwing", pairIdx, 9500+pairIdx).ReadExact(xwing.SeedSize)
		xSK, xPK := xwing.DeriveKeyPairPacked(xSeed)
		recipients[i] = RecipientKeys{hybridPK: hPK, hybridSK: hSK, xwingPK: xPK, xwingSK: xSK}
	}

	configs := []ConfigSpec{
		{name: "CIRCL-SharedRand", scheme: "circl/kem/hybrid.X25519MLKEM768"},
		{name: "CIRCL-UnreachedWrapper", scheme: "circl/kem/hybrid.X25519MLKEM768"},
		{name: "CIRCL-HybridShakeCoupled", scheme: "circl/kem/hybrid.X25519MLKEM768"},
		{name: "CIRCL-XWingSharedRand", scheme: "circl/kem/xwing"},
		{name: "CIRCL-RoleSplitSeed", scheme: "circl/kem/xwing"},
	}

	recipes := []string{"r0_nominal", "r1_origin_rollback", "r3_peer_rollback", "r4_dual_rollback"}

	ft, err := os.Create(filepath.Join(outDir, "circl_diagnostic_trials.csv"))
	must(err, "create circl_diagnostic_trials.csv")
	defer ft.Close()
	wt := csv.NewWriter(ft)

	fs, err := os.Create(filepath.Join(outDir, "circl_summary.csv"))
	must(err, "create circl_summary.csv")
	defer fs.Close()
	ws := csv.NewWriter(fs)

	must(wt.Write([]string{
		"library", "circl_version", "circl_scheme", "config", "recipe", "pair_idx",
		"origin_fresh", "peer_fresh", "wire_fresh", "secret_fresh",
		"direct_peer_invariance", "direct_origin_invariance",
		"origin_intervention_effective", "peer_intervention_effective",
		"origin_reader_bytes_anchor", "peer_reader_bytes_anchor",
		"decaps_ok_anchor", "decaps_ok_comp",
		"origin_ct_bytes", "peer_ct_bytes", "wire_bytes", "secret_bytes",
		"sha256_origin_a", "sha256_origin_b", "sha256_peer_a", "sha256_peer_b",
		"sha256_wire_a", "sha256_wire_b", "sha256_secret_a", "sha256_secret_b",
	}), "write trial header")

	must(ws.Write([]string{
		"library", "circl_version", "circl_scheme", "config", "recipe", "n_pairs",
		"origin_fresh_n", "peer_fresh_n", "wire_fresh_n", "secret_fresh_n",
		"direct_peer_invariance_n", "direct_origin_invariance_n",
		"origin_intervention_effective_n", "peer_intervention_effective_n",
		"origin_reader_reached_n", "peer_reader_reached_n",
		"decaps_ok_n", "decaps_total_n",
	}), "write summary header")

	for _, cfg := range configs {
		nominalComp := make([]TraceResult, numPairs)

		for _, rec := range recipes {
			var sumOF, sumPF, sumWF, sumSF int
			var sumDPI, sumDOI, sumOIE, sumPIE int
			var sumOR, sumPR, sumDec int

			for i := 0; i < numPairs; i++ {
				pairIdx := i + 1
				sOA := 100 + pairIdx*10 + 1
				sPA := 200 + pairIdx*10 + 1
				sOB := 100 + pairIdx*10 + 2
				sPB := 200 + pairIdx*10 + 2

				switch rec {
				case "r1_origin_rollback":
					sOB = sOA
				case "r3_peer_rollback":
					sPB = sPA
				case "r4_dual_rollback":
					sOB = sOA
					sPB = sPA
				}

				ta := runSingleTrace(cfg, recipients[i], pairIdx, sOA, sPA,
					perturb.XWing.OriginOnlyIndices, perturb.XWing.PeerOnlyIndices)
				tb := runSingleTrace(cfg, recipients[i], pairIdx, sOB, sPB,
					perturb.XWing.OriginOnlyIndices, perturb.XWing.PeerOnlyIndices)

				if rec == "r0_nominal" {
					nominalComp[i] = tb
				}

				of := boolInt(ta.shaOrigin != tb.shaOrigin)
				pf := boolInt(ta.shaPeer != tb.shaPeer)
				wf := boolInt(ta.shaWire != tb.shaWire)
				sf := boolInt(ta.shaSecret != tb.shaSecret)

				dpiS, doiS, oieS, pieS := "NA", "NA", "NA", "NA"
				if rec == "r1_origin_rollback" {
					dpi := boolInt(tb.shaPeer == nominalComp[i].shaPeer)
					oie := boolInt(tb.shaOrigin == ta.shaOrigin && tb.shaOrigin != nominalComp[i].shaOrigin)
					dpiS, oieS = strconv.Itoa(dpi), strconv.Itoa(oie)
					sumDPI += dpi
					sumOIE += oie
				} else if rec == "r3_peer_rollback" {
					doi := boolInt(tb.shaOrigin == nominalComp[i].shaOrigin)
					pie := boolInt(tb.shaPeer == ta.shaPeer && tb.shaPeer != nominalComp[i].shaPeer)
					doiS, pieS = strconv.Itoa(doi), strconv.Itoa(pie)
					sumDOI += doi
					sumPIE += pie
				}

				oReached := boolInt(ta.originBytesRead > 0 && tb.originBytesRead > 0)
				pReached := boolInt(ta.peerBytesRead > 0 && tb.peerBytesRead > 0)

				sumOF += of
				sumPF += pf
				sumWF += wf
				sumSF += sf
				sumOR += oReached
				sumPR += pReached
				sumDec += ta.decapsOK + tb.decapsOK

				must(wt.Write([]string{
					"cloudflare-circl", circlVer, cfg.scheme, cfg.name, rec, strconv.Itoa(pairIdx),
					strconv.Itoa(of), strconv.Itoa(pf), strconv.Itoa(wf), strconv.Itoa(sf),
					dpiS, doiS, oieS, pieS,
					strconv.FormatInt(ta.originBytesRead, 10), strconv.FormatInt(ta.peerBytesRead, 10),
					strconv.Itoa(ta.decapsOK), strconv.Itoa(tb.decapsOK),
					strconv.Itoa(mlkem768CtSize), strconv.Itoa(x25519CtSize),
					strconv.Itoa(hybridCtSize), strconv.Itoa(ta.secretBytes),
					ta.shaOrigin, tb.shaOrigin, ta.shaPeer, tb.shaPeer,
					ta.shaWire, tb.shaWire, ta.shaSecret, tb.shaSecret,
				}), "write trial row")
			}

			dpiSum, doiSum, oieSum, pieSum := "NA", "NA", "NA", "NA"
			if rec == "r1_origin_rollback" {
				dpiSum, oieSum = strconv.Itoa(sumDPI), strconv.Itoa(sumOIE)
			} else if rec == "r3_peer_rollback" {
				doiSum, pieSum = strconv.Itoa(sumDOI), strconv.Itoa(sumPIE)
			}

			must(ws.Write([]string{
				"cloudflare-circl", circlVer, cfg.scheme, cfg.name, rec, strconv.Itoa(numPairs),
				strconv.Itoa(sumOF), strconv.Itoa(sumPF), strconv.Itoa(sumWF), strconv.Itoa(sumSF),
				dpiSum, doiSum, oieSum, pieSum,
				strconv.Itoa(sumOR), strconv.Itoa(sumPR),
				strconv.Itoa(sumDec), strconv.Itoa(numPairs * 2),
			}), "write summary row")
		}
	}

	wt.Flush()
	must(wt.Error(), "flush trials csv")
	ws.Flush()
	must(ws.Error(), "flush summary csv")

	fmt.Printf("Cloudflare CIRCL %s diagnostic completed successfully. hybrid_coupled_bytes=%d/32, xwing_origin_bytes=%d/64, xwing_peer_bytes=%d/64\n",
		circlVer, len(perturb.HybridX25519MLKEM.BothCoupledIndices),
		len(perturb.XWing.OriginOnlyIndices), len(perturb.XWing.PeerOnlyIndices))
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
