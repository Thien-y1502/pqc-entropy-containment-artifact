package main

import "testing"

func TestRolePerturbationClientAndServer(t *testing.T) {
	for _, ep := range []string{"client", "server"} {
		rep, err := runRolePerturbation(ep, 8)
		if err != nil {
			t.Fatalf("role perturbation %s failed: %v", ep, err)
		}
		if rep.Status != "PASS" {
			t.Fatalf("role perturbation %s did not PASS: %+v", ep, rep)
		}
	}
}

func TestFullMatrixAndCounterfactualClientAndServer(t *testing.T) {
	for _, ep := range []string{"client", "server"} {
		for _, arch := range architectures {
			for _, recipe := range recipes {
				a, err := runHandshake(ep, arch, recipe, 1000, 1000, true, "", 0)
				if err != nil {
					t.Fatalf("%s %s %s anchor failed: %v", ep, arch, recipe, err)
				}
				b, err := runHandshake(ep, arch, recipe, 1001, 1000, false, "", 0)
				if err != nil {
					t.Fatalf("%s %s %s comp failed: %v", ep, arch, recipe, err)
				}
				if !a.AgreementOK || !b.AgreementOK {
					t.Fatalf("%s %s %s exporter agreement failed", ep, arch, recipe)
				}
				if a.GlobalCryptoRandReads != 0 || b.GlobalCryptoRandReads != 0 {
					t.Fatalf("%s %s %s touched global crypto/rand (%d, %d)", ep, arch, recipe, a.GlobalCryptoRandReads, b.GlobalCryptoRandReads)
				}
				got := [4]bool{
					a.OriginOutputSHA256 != b.OriginOutputSHA256,
					a.PeerOutputSHA256 != b.PeerOutputSHA256,
					a.WireOutputSHA256 != b.WireOutputSHA256,
					a.SecretOutputSHA256 != b.SecretOutputSHA256,
				}
				var want [4]bool
				if recipe == "r0_nominal" {
					want = [4]bool{true, true, true, true}
				} else if arch == "A0_SHARED" || arch == "A1_LABEL_ONLY" || arch == "A2_GLOBAL_SPLIT_SHAM" {
					want = [4]bool{false, false, false, false}
				} else if arch == "A3_ROLE_ROUTED" {
					switch recipe {
					case "r1_origin_rollback", "r2_origin_and_context_rollback":
						want = [4]bool{false, true, true, true}
					case "r3_peer_only_rollback":
						want = [4]bool{true, false, true, true}
					case "r4_dual_state_rollback":
						want = [4]bool{false, false, false, false}
					}
				} else if arch == "A4_HEDGED" {
					if recipe == "r2_origin_and_context_rollback" {
						want = [4]bool{false, false, false, false}
					} else {
						want = [4]bool{true, true, true, true}
					}
				}
				if got != want {
					t.Fatalf("%s %s %s got %v want %v", ep, arch, recipe, got, want)
				}
			}

			// Suite B: Direct Counterfactual Noninterference under R_o and R_p
			base, err := runHandshake(ep, arch, "r0_nominal", 1001, 1000, false, "", 0)
			if err != nil {
				t.Fatalf("%s %s suite B base failed: %v", ep, arch, err)
			}
			cfO, err := runHandshake(ep, arch, "r1_origin_rollback", 1001, 1000, false, "", 0)
			if err != nil {
				t.Fatalf("%s %s suite B cfO failed: %v", ep, arch, err)
			}
			if base.OriginOutputSHA256 == cfO.OriginOutputSHA256 {
				t.Fatalf("%s %s R_o did not change origin", ep, arch)
			}
			peerMatch := base.PeerInputSHA256 == cfO.PeerInputSHA256 && base.PeerOutputSHA256 == cfO.PeerOutputSHA256
			if (arch == "A3_ROLE_ROUTED") != peerMatch {
				t.Fatalf("%s %s R_o peer noninterference mismatch: got %v", ep, arch, peerMatch)
			}

			cfP, err := runHandshake(ep, arch, "r3_peer_only_rollback", 1001, 1000, false, "", 0)
			if err != nil {
				t.Fatalf("%s %s suite B cfP failed: %v", ep, arch, err)
			}
			if base.PeerOutputSHA256 == cfP.PeerOutputSHA256 {
				t.Fatalf("%s %s R_p did not change peer", ep, arch)
			}
			originMatch := base.OriginInputSHA256 == cfP.OriginInputSHA256 && base.OriginOutputSHA256 == cfP.OriginOutputSHA256
			if (arch == "A3_ROLE_ROUTED") != originMatch {
				t.Fatalf("%s %s R_p origin noninterference mismatch: got %v", ep, arch, originMatch)
			}
		}
	}
}
